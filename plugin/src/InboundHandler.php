<?php

declare(strict_types=1);

/*
 * glpi-chatbridge — Bidirectional Teams, Mattermost & Slack bridge for GLPI 11 & 12.
 * License: GPL-3.0-or-later
 */

namespace GlpiPlugin\Chatbridge;

use GlpiPlugin\Chatbridge\Provider\ProviderInterface;

/**
 * Processes verified inbound chat webhooks:
 *  1. Verifies cryptographic signature / token + replay window.
 *  2. Resolves binding `(provider, channel_id, thread_id)` -> GLPI item.
 *  3. Maps chat user -> GLPI user and checks ticket `READ`/`UPDATE` rights.
 *  4. Filters credentials and GDPR/PII via `SecretFilter` (redact or block).
 *  5. Creates GLPI followup (or executes 1-click validation approval).
 *  6. Forwards `@IA` mentions to `glpi-hive` (`ai:jobs`) and notifies `glpi-realtime` (fail-open).
 */
final class InboundHandler
{
    /** @var callable(string, string, string): ?Binding */
    private $findBinding;

    /** @var callable(string, string): ?int */
    private $mapUser;

    /** @var callable(int, string, int, string): bool */
    private $checkRight;

    /** @var callable(Binding, int, string, bool): bool */
    private $createFollowup;

    /** @var callable(Binding, int, int, string): bool */
    private $decideApproval;

    /** @var null|callable(Binding, int, string): void */
    private $forwardToHive;

    /** @var null|callable(Binding, int): void */
    private $notifyRealtime;

    /**
     * @param callable(string, string, string): ?Binding      $findBinding     (provider, channelId, threadId) => ?Binding
     * @param callable(string, string): ?int                  $mapUser         (provider, chatUser) => ?glpiUserId
     * @param callable(int, string, int, string): bool        $checkRight      (glpiUserId, itemtype, itemsId, right) => bool
     * @param callable(Binding, int, string, bool): bool      $createFollowup  (binding, glpiUserId, content, isPrivate) => bool
     * @param callable(Binding, int, int, string): bool       $decideApproval  (binding, glpiUserId, validationId, decision) => bool
     * @param null|callable(Binding, int, string): void       $forwardToHive   (binding, glpiUserId, prompt) => void
     * @param null|callable(Binding, int): void               $notifyRealtime  (binding, glpiUserId) => void
     */
    public function __construct(
        private readonly SecretFilter $secretFilter,
        callable $findBinding,
        callable $mapUser,
        callable $checkRight,
        callable $createFollowup,
        callable $decideApproval,
        ?callable $forwardToHive = null,
        ?callable $notifyRealtime = null,
        private readonly string $inboundSecretPolicy = Config::INBOUND_POLICY_REDACT,
    ) {
        $this->findBinding    = $findBinding;
        $this->mapUser        = $mapUser;
        $this->checkRight     = $checkRight;
        $this->createFollowup = $createFollowup;
        $this->decideApproval = $decideApproval;
        $this->forwardToHive  = $forwardToHive;
        $this->notifyRealtime = $notifyRealtime;
    }

    /**
     * @param array<string, string> $headers lowercased HTTP headers
     *
     * @return array{
     *     ok: bool,
     *     status: int,
     *     action: string,
     *     detected_types?: list<string>,
     *     hive_forwarded?: bool,
     *     challenge?: string,
     * }
     */
    public function handle(
        ProviderInterface $provider,
        string $rawBody,
        array $headers,
        ?int $now = null,
    ): array {
        if (!$provider->verifyInbound($rawBody, $headers, $now)) {
            return ['ok' => false, 'status' => 401, 'action' => 'invalid_signature'];
        }

        $event = $provider->parseInbound($rawBody);
        if ($event['type'] === 'challenge') {
            return [
                'ok'        => true,
                'status'    => 200,
                'action'    => 'challenge',
                'challenge' => $event['challenge'] ?? '',
            ];
        }

        if ($event['type'] === 'ignore') {
            return ['ok' => true, 'status' => 200, 'action' => 'ignored'];
        }

        $binding = ($this->findBinding)($provider->getName(), $event['channel_id'], $event['thread_id']);
        if (!$binding instanceof Binding) {
            return ['ok' => false, 'status' => 404, 'action' => 'binding_not_found'];
        }

        $glpiUserId = ($this->mapUser)($provider->getName(), $event['chat_user']);
        if ($glpiUserId === null || $glpiUserId <= 0) {
            return ['ok' => false, 'status' => 403, 'action' => 'unmapped_user'];
        }

        if ($event['type'] === 'approval') {
            if (!($this->checkRight)($glpiUserId, $binding->itemtype, $binding->itemsId, 'update')) {
                return ['ok' => false, 'status' => 403, 'action' => 'forbidden'];
            }

            $decision     = $event['approval_action'] ?? 'refuse';
            $validationId = $event['validation_id'] ?? 0;
            $ok           = ($this->decideApproval)($binding, $glpiUserId, $validationId, $decision);
            if ($ok) {
                $this->notifyRealtimeFailOpen($binding, $glpiUserId);
            }

            return [
                'ok'     => $ok,
                'status' => $ok ? 200 : 422,
                'action' => $ok ? ('approval_' . $decision) : 'approval_failed',
            ];
        }

        // Standard chat message -> GLPI followup.
        if (
            !($this->checkRight)($glpiUserId, $binding->itemtype, $binding->itemsId, 'read')
            || !($this->checkRight)($glpiUserId, $binding->itemtype, $binding->itemsId, 'update')
        ) {
            return ['ok' => false, 'status' => 403, 'action' => 'forbidden'];
        }

        $filtered = $this->secretFilter->filter($event['text']);
        if ($filtered['detected'] !== [] && $this->inboundSecretPolicy === Config::INBOUND_POLICY_BLOCK) {
            return [
                'ok'             => false,
                'status'         => 422,
                'action'         => 'blocked_sensitive_content',
                'detected_types' => $filtered['detected'],
            ];
        }

        $safeText = $filtered['text'];
        $created  = ($this->createFollowup)($binding, $glpiUserId, $safeText, $binding->isPrivate);
        if (!$created) {
            return ['ok' => false, 'status' => 500, 'action' => 'followup_failed'];
        }

        $hiveForwarded = false;
        if (self::containsAiMention($safeText) && $this->forwardToHive !== null) {
            try {
                ($this->forwardToHive)($binding, $glpiUserId, $safeText);
                $hiveForwarded = true;
            } catch (\Throwable) {
                // Fail-open: Hive outage never fails the inbound followup.
                $hiveForwarded = false;
            }
        }

        $this->notifyRealtimeFailOpen($binding, $glpiUserId);

        return [
            'ok'             => true,
            'status'         => 200,
            'action'         => 'followup_created',
            'detected_types' => $filtered['detected'],
            'hive_forwarded' => $hiveForwarded,
        ];
    }

    public static function containsAiMention(string $text): bool
    {
        return preg_match('/(?:^|\s)@IA\b/i', $text) === 1;
    }

    private function notifyRealtimeFailOpen(Binding $binding, int $glpiUserId): void
    {
        if ($this->notifyRealtime === null) {
            return;
        }

        try {
            ($this->notifyRealtime)($binding, $glpiUserId);
        } catch (\Throwable) {
            // Fail-open: realtime outage never breaks chatbridge.
        }
    }
}
