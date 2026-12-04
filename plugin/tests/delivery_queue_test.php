<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Chatbridge\DeliveryQueue;

// Deterministic jitter provider: always returns +1s
$queue = new DeliveryQueue(
    maxRetries: 3,
    baseBackoffSeconds: 2,
    maxBackoffSeconds: 60,
    jitterProvider: static fn(int $maxJitter): int => min(1, $maxJitter),
);

$now = 1700000000;

// 1. Enqueue redacts secrets in outbound payloads
$jobId = $queue->enqueue('slack', 'C-OPS', [
    'text' => 'Alert with password=QueueSecret123!',
], $now, 'job-1');

$job = $queue->getJob($jobId);
assert_true(is_array($job), 'Enqueued job exists');
assert_true(
    !str_contains((string) $job['payload']['text'], 'QueueSecret123!'),
    'DeliveryQueue redacts secrets on enqueue',
);

// 2. Exponential backoff + jitter on 503 failure
$res1 = $queue->processDue(
    static fn(): array => ['ok' => false, 'http_code' => 503, 'error' => 'Service Unavailable'],
    $now,
);
assert_same(1, $res1['retried'], 'First 503 attempt schedules retry');
$jobAfter1 = $queue->getJob($jobId);
// Attempt 1: base 2 * 2^0 = 2, jitter +1 => +3s
assert_same($now + 3, $jobAfter1['next_attempt_at'], 'Attempt 1 uses exponential backoff + jitter (+3s)');

// Not due yet at $now + 2
$notDue = $queue->processDue(static fn(): array => ['ok' => true, 'http_code' => 200], $now + 2);
assert_same(0, $notDue['processed'], 'Job is not processed before next_attempt_at');

// 3. HTTP 429 Retry-After header takes precedence over exponential backoff
$t2   = $now + 3;
$res2 = $queue->processDue(
    static fn(): array => ['ok' => false, 'http_code' => 429, 'retry_after' => '45', 'error' => 'Rate limited'],
    $t2,
);
assert_same(1, $res2['retried'], 'HTTP 429 schedules retry');
$jobAfter2 = $queue->getJob($jobId);
assert_same($t2 + 45, $jobAfter2['next_attempt_at'], 'HTTP 429 respects Retry-After delta-seconds (45s)');

// Also test HTTP-date Retry-After parsing
$httpDate = gmdate('D, d M Y H:i:s', $now + 90) . ' GMT';
assert_same(90, DeliveryQueue::parseRetryAfter($httpDate, $now), 'parseRetryAfter supports HTTP-date');

// 4. Exhausting maxRetries transitions job to dead-letter queue (DLQ)
$t3   = $t2 + 45;
$res3 = $queue->processDue(
    static fn(): array => ['ok' => false, 'http_code' => 502, 'error' => 'Bad Gateway'],
    $t3,
);
assert_same(1, $res3['dead_lettered'], '3rd failed attempt moves job to dead-letter queue');
assert_same(1, $queue->getDeadLetterCount(), 'DLQ count is 1');
$dlq = $queue->getDeadLetters();
assert_same('job-1', $dlq[0]['id'], 'DLQ inspection returns failed job');
assert_same(DeliveryQueue::STATUS_DEAD_LETTER, $dlq[0]['status'], 'Job status is dead_letter');

// 5. Manual DLQ replay resets status & attempts and delivers successfully
assert_true($queue->replayDeadLetter('job-1', $t3 + 10), 'replayDeadLetter returns true for DLQ job');
assert_same(0, $queue->getDeadLetterCount(), 'DLQ count drops to 0 after replay');
$replayedJob = $queue->getJob('job-1');
assert_same(DeliveryQueue::STATUS_PENDING, $replayedJob['status'], 'Replayed job is pending');
assert_same(0, $replayedJob['attempts'], 'Replayed job attempts reset to 0');
assert_same(1, $replayedJob['replayed_count'], 'Replayed counter incremented');

$res4 = $queue->processDue(
    static fn(): array => ['ok' => true, 'http_code' => 200],
    $t3 + 10,
);
assert_same(1, $res4['delivered'], 'Replayed job delivers cleanly');
assert_same(DeliveryQueue::STATUS_DELIVERED, $queue->getJob('job-1')['status'], 'Job status is delivered');

// 6. Permanent 4xx (e.g., 400 Bad Request) dead-letters immediately without wasting retries
$badJob = $queue->enqueue('teams', 'teams-ch', ['text' => 'Bad payload'], $now, 'job-400');
$res400 = $queue->processDue(
    static fn(): array => ['ok' => false, 'http_code' => 400, 'error' => 'Invalid card schema'],
    $now,
);
assert_same(1, $res400['dead_lettered'], 'HTTP 400 dead-letters immediately');
assert_same(1, $queue->replayAllDeadLetters($now + 5), 'replayAllDeadLetters re-queues all DLQ jobs');

$stats = $queue->getStats();
assert_same(1, $stats['delivered'], 'Stats delivered count is 1');
assert_same(1, $stats['pending'], 'Stats pending count is 1');
assert_same(0, $stats['dead_letter'], 'Stats dead_letter count is 0');

echo "All 21 DeliveryQueue tests passed.\n";
