<?php

declare(strict_types=1);

/*
 * glpi-chatbridge — Bidirectional Teams, Mattermost & Slack bridge for GLPI 11 & 12.
 * License: GPL-3.0-or-later
 */

namespace GlpiPlugin\Chatbridge;

/**
 * Reliable outbound delivery queue with:
 *  - Configurable max retries, exponential backoff + jitter
 *  - HTTP 429 `Retry-After` header respect (delta-seconds and HTTP-date)
 *  - Dead-letter queue (DLQ) inspection and safe manual replay
 *  - Mandatory secret/PII redaction on queued outbound payloads
 */
final class DeliveryQueue
{
    public const STATUS_PENDING     = 'pending';
    public const STATUS_DELIVERED   = 'delivered';
    public const STATUS_DEAD_LETTER = 'dead_letter';

    public const DEFAULT_MAX_RETRIES          = 5;
    public const DEFAULT_BASE_BACKOFF_SECONDS = 2;
    public const DEFAULT_MAX_BACKOFF_SECONDS  = 300;
    public const DEFAULT_MAX_RETRY_AFTER      = 3600;

    /** @var array<string, array<string, mixed>> */
    private array $jobs = [];

    private int $sequence = 0;

    /** @var callable(int): int */
    private $jitterProvider;

    private readonly SecretFilter $secretFilter;

    /**
     * @param null|callable(int): int $jitterProvider Receives max jitter in seconds, returns 0..maxJitter.
     */
    public function __construct(
        private readonly int $maxRetries = self::DEFAULT_MAX_RETRIES,
        private readonly int $baseBackoffSeconds = self::DEFAULT_BASE_BACKOFF_SECONDS,
        private readonly int $maxBackoffSeconds = self::DEFAULT_MAX_BACKOFF_SECONDS,
        ?callable $jitterProvider = null,
        ?SecretFilter $secretFilter = null,
    ) {
        if ($maxRetries < 1) {
            throw new \InvalidArgumentException('maxRetries must be >= 1.');
        }
        if ($baseBackoffSeconds < 1) {
            throw new \InvalidArgumentException('baseBackoffSeconds must be >= 1.');
        }
        if ($maxBackoffSeconds < $baseBackoffSeconds) {
            throw new \InvalidArgumentException('maxBackoffSeconds must be >= baseBackoffSeconds.');
        }

        $this->jitterProvider = $jitterProvider ?? static fn(int $maxJitter): int => $maxJitter > 0 ? random_int(0, $maxJitter) : 0;
        $this->secretFilter   = $secretFilter ?? new SecretFilter();
    }

    /**
     * Enqueue an outbound chat payload after passing all string fields through `SecretFilter`.
     *
     * @param array<string, mixed> $payload
     */
    public function enqueue(
        string $provider,
        string $channelId,
        array $payload,
        ?int $now = null,
        ?string $id = null,
    ): string {
        $now ??= time();
        $jobId = ($id !== null && trim($id) !== '') ? trim($id) : sprintf('job_%d_%d', $now, ++$this->sequence);

        $this->jobs[$jobId] = [
            'id'              => $jobId,
            'provider'        => strtolower(trim($provider)),
            'channel_id'      => trim($channelId),
            'payload'         => $this->redactRecursive($payload),
            'status'          => self::STATUS_PENDING,
            'attempts'        => 0,
            'max_retries'     => $this->maxRetries,
            'next_attempt_at' => $now,
            'created_at'      => $now,
            'updated_at'      => $now,
            'last_http_code'  => null,
            'last_error'      => null,
            'replayed_count'  => 0,
        ];

        return $jobId;
    }

    /**
     * Process all pending jobs whose `next_attempt_at <= $now`.
     *
     * The sender callable returns:
     *   `['ok' => bool, 'http_code' => int, 'retry_after' => ?string, 'error' => ?string]`
     *
     * @param callable(array<string, mixed>): array{ok: bool, http_code?: int, retry_after?: ?string, error?: ?string} $sender
     *
     * @return array{processed: int, delivered: int, retried: int, dead_lettered: int}
     */
    public function processDue(callable $sender, ?int $now = null): array
    {
        $now ??= time();
        $summary = [
            'processed'     => 0,
            'delivered'     => 0,
            'retried'       => 0,
            'dead_lettered' => 0,
        ];

        foreach ($this->jobs as $jobId => $job) {
            if ($job['status'] !== self::STATUS_PENDING) {
                continue;
            }
            if ((int) $job['next_attempt_at'] > $now) {
                continue;
            }

            $summary['processed']++;
            $this->jobs[$jobId]['attempts']   = (int) $job['attempts'] + 1;
            $this->jobs[$jobId]['updated_at'] = $now;

            try {
                $result = $sender($this->jobs[$jobId]);
            } catch (\Throwable $e) {
                $result = [
                    'ok'        => false,
                    'http_code' => 0,
                    'error'     => $e->getMessage(),
                ];
            }

            $ok       = (bool) ($result['ok'] ?? false);
            $httpCode = (int) ($result['http_code'] ?? ($ok ? 200 : 0));
            $error    = isset($result['error']) && is_string($result['error'])
                ? $this->secretFilter->filter($result['error'])['text']
                : null;

            $this->jobs[$jobId]['last_http_code'] = $httpCode;

            if ($ok) {
                $this->jobs[$jobId]['status']     = self::STATUS_DELIVERED;
                $this->jobs[$jobId]['last_error'] = null;
                $summary['delivered']++;
                continue;
            }

            $this->jobs[$jobId]['last_error'] = $error ?? ('HTTP ' . $httpCode);
            $attempts                         = (int) $this->jobs[$jobId]['attempts'];
            $isPermanentClientError           = $httpCode >= 400 && $httpCode < 500 && $httpCode !== 429 && $httpCode !== 408;

            if ($isPermanentClientError || $attempts >= $this->maxRetries) {
                $this->jobs[$jobId]['status'] = self::STATUS_DEAD_LETTER;
                $summary['dead_lettered']++;
                continue;
            }

            $delay = $this->computeRetryDelay($attempts, $httpCode, $result['retry_after'] ?? null, $now);
            $this->jobs[$jobId]['next_attempt_at'] = $now + $delay;
            $summary['retried']++;
        }

        return $summary;
    }

    /**
     * Compute retry delay in seconds, honoring HTTP 429 `Retry-After` when present,
     * otherwise using exponential backoff + jitter.
     */
    public function computeRetryDelay(int $attempt, int $httpCode, ?string $retryAfterHeader, int $now): int
    {
        if ($httpCode === 429 && $retryAfterHeader !== null) {
            $parsed = self::parseRetryAfter($retryAfterHeader, $now);
            if ($parsed !== null) {
                return $parsed;
            }
        }

        $exponent = max(0, $attempt - 1);
        $base     = (int) min($this->maxBackoffSeconds, $this->baseBackoffSeconds * (2 ** $exponent));
        $maxJit   = max(1, (int) floor($base * 0.25));
        $jitter   = max(0, min($maxJit, (int) ($this->jitterProvider)($maxJit)));

        return min($this->maxBackoffSeconds, $base + $jitter);
    }

    /**
     * Parse RFC 9110 `Retry-After` header (delta-seconds or HTTP-date).
     */
    public static function parseRetryAfter(string $headerValue, int $now): ?int
    {
        $trimmed = trim($headerValue);
        if ($trimmed === '') {
            return null;
        }

        if (ctype_digit($trimmed)) {
            return max(1, min(self::DEFAULT_MAX_RETRY_AFTER, (int) $trimmed));
        }

        $timestamp = strtotime($trimmed);
        if ($timestamp === false) {
            return null;
        }

        $delta = $timestamp - $now;
        return max(1, min(self::DEFAULT_MAX_RETRY_AFTER, $delta));
    }

    /**
     * Inspect all dead-letter jobs.
     *
     * @return list<array<string, mixed>>
     */
    public function getDeadLetters(): array
    {
        $out = [];
        foreach ($this->jobs as $job) {
            if ($job['status'] === self::STATUS_DEAD_LETTER) {
                $out[] = $job;
            }
        }
        return $out;
    }

    public function getDeadLetterCount(): int
    {
        return count($this->getDeadLetters());
    }

    /**
     * Manually replay a single dead-letter job by resetting its status to pending.
     */
    public function replayDeadLetter(string $jobId, ?int $now = null): bool
    {
        if (!isset($this->jobs[$jobId]) || $this->jobs[$jobId]['status'] !== self::STATUS_DEAD_LETTER) {
            return false;
        }

        $now ??= time();
        $this->jobs[$jobId]['status']          = self::STATUS_PENDING;
        $this->jobs[$jobId]['attempts']        = 0;
        $this->jobs[$jobId]['next_attempt_at'] = $now;
        $this->jobs[$jobId]['updated_at']      = $now;
        $this->jobs[$jobId]['last_error']      = null;
        $this->jobs[$jobId]['replayed_count']  = (int) $this->jobs[$jobId]['replayed_count'] + 1;

        return true;
    }

    /**
     * Replay all dead-letter jobs; returns the number of jobs re-queued.
     */
    public function replayAllDeadLetters(?int $now = null): int
    {
        $now ??= time();
        $count = 0;
        foreach ($this->jobs as $jobId => $job) {
            if ($job['status'] === self::STATUS_DEAD_LETTER && $this->replayDeadLetter($jobId, $now)) {
                $count++;
            }
        }
        return $count;
    }

    /**
     * @return null|array<string, mixed>
     */
    public function getJob(string $jobId): ?array
    {
        return $this->jobs[$jobId] ?? null;
    }

    /**
     * @return array{pending: int, delivered: int, dead_letter: int, total: int}
     */
    public function getStats(): array
    {
        $stats = [
            'pending'     => 0,
            'delivered'   => 0,
            'dead_letter' => 0,
            'total'       => count($this->jobs),
        ];

        foreach ($this->jobs as $job) {
            $status = (string) $job['status'];
            if (isset($stats[$status])) {
                $stats[$status]++;
            }
        }

        return $stats;
    }

    /**
     * @param array<mixed> $data
     *
     * @return array<mixed>
     */
    private function redactRecursive(array $data): array
    {
        $clean = [];
        foreach ($data as $k => $v) {
            if (is_string($v)) {
                $clean[$k] = $this->secretFilter->filter($v)['text'];
            } elseif (is_array($v)) {
                $clean[$k] = $this->redactRecursive($v);
            } else {
                $clean[$k] = $v;
            }
        }
        return $clean;
    }
}
