<?php

declare(strict_types=1);

/*
 * glpi-chatbridge — Bidirectional Teams, Mattermost & Slack bridge for GLPI 11 & 12.
 * License: GPL-3.0-or-later
 */

namespace GlpiPlugin\Chatbridge;

use GlpiPlugin\Chatbridge\Provider\ProviderInterface;

/**
 * ACL-gated bidirectional slash command router for `/glpi ...` commands:
 *  - `/glpi status <ticket_id>`           -> redacted status card (requires GLPI READ)
 *  - `/glpi claim <ticket_id>`            -> assigns ticket to mapped technician (requires GLPI UPDATE)
 *  - `/glpi warroom <ticket_id> <sev1|sev2>` -> fail-open trigger to `glpi-warroom` (requires incident_commander)
 *  - `/glpi vault <ticket_id>`            -> one-time `glpi-vault` handoff link (requires READ; NEVER posts raw secrets)
 *  - `/glpi ai <question>`                -> fail-open forward to `glpi-hive` with user's GLPI ACL context
 *
 * Security invariants:
 *  - Inbound webhooks MUST verify HMAC signature + replay timestamp via `handleWebhook()`.
 *  - Unmapped chat users are strictly rejected (HTTP 403 `unmapped_user`), never elevated.
 *  - Every outbound card/text passes through `SecretFilter`.
 *  - Private ticket content never leaks to public channels.
 */
final class SlashCommandRouter
{
    /** @var callable(string, string): ?int */
    private $mapUser;

    /** @var callable(int, string, int, string): bool */
    private $checkRight;

    /** @var callable(int): ?array<string, mixed> */
    private $loadTicket;

    /** @var callable(int, int): bool */
    private $claimTicket;

    /** @var null|callable(int, string, int): array<string, mixed> */
    private $triggerWarroom;

    /** @var null|callable(int, int): ?string */
    private $createVaultHandoff;

    /** @var null|callable(int, string, array<string, mixed>): array<string, mixed> */
    private $forwardToHive;

    /** @var null|callable(int): array<string, mixed> */
    private $resolveAclContext;

    private readonly SecretFilter $secretFilter;
    private readonly CardBuilder $cardBuilder;

    /**
     * @param callable(string, string): ?int                                         $mapUser            (provider, chatUser) => ?glpiUserId
     * @param callable(int, string, int, string): bool                               $checkRight         (glpiUserId, itemtype, itemsId, right) => bool
     * @param callable(int): ?array<string, mixed>                                   $loadTicket         (ticketId) => ?ticketData
     * @param callable(int, int): bool                                               $claimTicket        (ticketId, glpiUserId) => bool
     * @param null|callable(int, string, int): array<string, mixed>                  $triggerWarroom     (ticketId, severity, glpiUserId) => result
     * @param null|callable(int, int): ?string                                       $createVaultHandoff (ticketId, glpiUserId) => ?oneTimeHttpsUrl
     * @param null|callable(int, string, array<string, mixed>): array<string, mixed> $forwardToHive      (glpiUserId, question, aclContext) => result
     * @param null|callable(int): array<string, mixed>                               $resolveAclContext  (glpiUserId) => aclContext
     */
    public function __construct(
        callable $mapUser,
        callable $checkRight,
        callable $loadTicket,
        callable $claimTicket,
        ?callable $triggerWarroom = null,
        ?callable $createVaultHandoff = null,
        ?callable $forwardToHive = null,
        ?callable $resolveAclContext = null,
        ?SecretFilter $secretFilter = null,
        ?CardBuilder $cardBuilder = null,
    ) {
        $this->mapUser            = $mapUser;
        $this->checkRight         = $checkRight;
        $this->loadTicket         = $loadTicket;
        $this->claimTicket        = $claimTicket;
        $this->triggerWarroom     = $triggerWarroom;
        $this->createVaultHandoff = $createVaultHandoff;
        $this->forwardToHive      = $forwardToHive;
        $this->resolveAclContext  = $resolveAclContext;
        $this->secretFilter       = $secretFilter ?? new SecretFilter();
        $this->cardBuilder        = $cardBuilder ?? new CardBuilder($this->secretFilter);
    }

    /**
     * Parse a raw slash command string into its normalized subcommand and arguments.
     *
     * @return null|array{
     *     subcommand: 'status'|'claim'|'warroom'|'vault'|'ai',
     *     ticket_id?: int,
     *     severity?: 'sev1'|'sev2',
     *     question?: string,
     * }
     */
    public static function parse(string $commandText): ?array
    {
        $trimmed = trim($commandText);
        if ($trimmed === '') {
            return null;
        }

        if (preg_match('/^\/glpi\s+status\s+#?(\d+)$/i', $trimmed, $m) === 1) {
            $id = (int) $m[1];
            return $id > 0 ? ['subcommand' => 'status', 'ticket_id' => $id] : null;
        }

        if (preg_match('/^\/glpi\s+claim\s+#?(\d+)$/i', $trimmed, $m) === 1) {
            $id = (int) $m[1];
            return $id > 0 ? ['subcommand' => 'claim', 'ticket_id' => $id] : null;
        }

        if (preg_match('/^\/glpi\s+warroom\s+#?(\d+)\s+(sev1|sev2)$/i', $trimmed, $m) === 1) {
            $id = (int) $m[1];
            /** @var 'sev1'|'sev2' $sev */
            $sev = strtolower($m[2]);
            return $id > 0 ? ['subcommand' => 'warroom', 'ticket_id' => $id, 'severity' => $sev] : null;
        }

        if (preg_match('/^\/glpi\s+vault\s+#?(\d+)$/i', $trimmed, $m) === 1) {
            $id = (int) $m[1];
            return $id > 0 ? ['subcommand' => 'vault', 'ticket_id' => $id] : null;
        }

        if (preg_match('/^\/glpi\s+ai\s+(.+)$/is', $trimmed, $m) === 1) {
            $question = trim($m[1]);
            return $question !== '' ? ['subcommand' => 'ai', 'question' => $question] : null;
        }

        return null;
    }

    /**
     * Verify HMAC signature + replay timestamp before dispatching a slash command webhook.
     *
     * @param array<string, string> $headers lowercased HTTP headers
     *
     * @return array<string, mixed>
     */
    public function handleWebhook(
        ProviderInterface $provider,
        string $rawBody,
        array $headers,
        string $channelId,
        string $threadId,
        string $chatUser,
        string $commandText,
        bool $isPrivateChannel = false,
        ?int $now = null,
    ): array {
        if (!$provider->verifyInbound($rawBody, $headers, $now)) {
            return [
                'ok'      => false,
                'status'  => 401,
                'action'  => 'invalid_signature',
                'message' => 'Webhook signature or replay timestamp verification failed.',
            ];
        }

        return $this->dispatch(
            $provider->getName(),
            $channelId,
            $threadId,
            $chatUser,
            $commandText,
            $isPrivateChannel,
        );
    }

    /**
     * Authorize and execute an already signature-verified `/glpi` slash command.
     *
     * @return array<string, mixed>
     */
    public function dispatch(
        string $providerName,
        string $channelId,
        string $threadId,
        string $chatUser,
        string $commandText,
        bool $isPrivateChannel = false,
    ): array {
        $parsed = self::parse($commandText);
        if ($parsed === null) {
            return [
                'ok'      => false,
                'status'  => 400,
                'action'  => 'invalid_command',
                'message' => 'Usage: /glpi <status|claim|warroom <id> <sev1|sev2>|vault|ai> ...',
            ];
        }

        // Strict user-mapping check: unmapped chat users are NEVER elevated.
        $glpiUserId = ($this->mapUser)($providerName, $chatUser);
        if ($glpiUserId === null || $glpiUserId <= 0) {
            return [
                'ok'      => false,
                'status'  => 403,
                'action'  => 'unmapped_user',
                'message' => 'Your chat account is not mapped to a GLPI user.',
            ];
        }

        return match ($parsed['subcommand']) {
            'status'  => $this->handleStatus($providerName, $channelId, $threadId, $glpiUserId, (int) $parsed['ticket_id'], $isPrivateChannel),
            'claim'   => $this->handleClaim($glpiUserId, (int) $parsed['ticket_id']),
            'warroom' => $this->handleWarroom($glpiUserId, (int) $parsed['ticket_id'], (string) $parsed['severity']),
            'vault'   => $this->handleVault($glpiUserId, (int) $parsed['ticket_id']),
            'ai'      => $this->handleAi($providerName, $channelId, $glpiUserId, (string) $parsed['question']),
        };
    }

    /**
     * @return array<string, mixed>
     */
    private function handleStatus(
        string $providerName,
        string $channelId,
        string $threadId,
        int $glpiUserId,
        int $ticketId,
        bool $isPrivateChannel,
    ): array {
        if (!($this->checkRight)($glpiUserId, 'Ticket', $ticketId, 'read')) {
            return ['ok' => false, 'status' => 403, 'action' => 'forbidden', 'message' => 'Missing GLPI READ right on ticket.'];
        }

        $ticket = ($this->loadTicket)($ticketId);
        if (!is_array($ticket)) {
            return ['ok' => false, 'status' => 404, 'action' => 'ticket_not_found', 'message' => 'Ticket not found.'];
        }

        $ticketIsPrivate = (bool) ($ticket['is_private'] ?? false);
        if ($ticketIsPrivate && !$isPrivateChannel) {
            return [
                'ok'      => false,
                'status'  => 403,
                'action'  => 'private_isolation_blocked',
                'message' => 'Private ticket details cannot be posted to a public chat channel.',
            ];
        }

        $binding = new Binding(
            'Ticket',
            $ticketId,
            (int) ($ticket['entities_id'] ?? 0),
            $providerName,
            $channelId,
            $threadId,
            $isPrivateChannel,
        );

        $card = $this->cardBuilder->build($binding, [
            'ticket_id'  => $ticketId,
            'title'      => (string) ($ticket['title'] ?? ('Ticket #' . $ticketId)),
            'summary'    => (string) ($ticket['summary'] ?? ''),
            'severity'   => (string) ($ticket['severity'] ?? 'medium'),
            'status'     => (string) ($ticket['status'] ?? 'New'),
            'assignee'   => (string) ($ticket['assignee'] ?? 'Unassigned'),
            'sla_state'  => (string) ($ticket['sla_state'] ?? 'none'),
            'sla_label'  => (string) ($ticket['sla_label'] ?? ''),
            'glpi_url'   => (string) ($ticket['glpi_url'] ?? ''),
            'is_private' => $ticketIsPrivate,
        ]);

        return [
            'ok'        => true,
            'status'    => 200,
            'action'    => 'status_card',
            'ticket_id' => $ticketId,
            'card'      => $card,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function handleClaim(int $glpiUserId, int $ticketId): array
    {
        if (!($this->checkRight)($glpiUserId, 'Ticket', $ticketId, 'update')) {
            return ['ok' => false, 'status' => 403, 'action' => 'forbidden', 'message' => 'Missing GLPI UPDATE right on ticket.'];
        }

        $claimed = ($this->claimTicket)($ticketId, $glpiUserId);
        if (!$claimed) {
            return ['ok' => false, 'status' => 422, 'action' => 'claim_failed', 'message' => 'Unable to assign ticket.'];
        }

        return [
            'ok'           => true,
            'status'       => 200,
            'action'       => 'ticket_claimed',
            'ticket_id'    => $ticketId,
            'glpi_user_id' => $glpiUserId,
            'message'      => sprintf('Ticket #%d assigned to GLPI user #%d.', $ticketId, $glpiUserId),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function handleWarroom(int $glpiUserId, int $ticketId, string $severity): array
    {
        if (!($this->checkRight)($glpiUserId, 'Ticket', $ticketId, 'incident_commander')) {
            return [
                'ok'      => false,
                'status'  => 403,
                'action'  => 'forbidden',
                'message' => 'Incident Commander right is required to open a warroom.',
            ];
        }

        if ($this->triggerWarroom === null) {
            return [
                'ok'        => true,
                'status'    => 202,
                'action'    => 'warroom_unavailable',
                'fail_open' => true,
                'ticket_id' => $ticketId,
                'severity'  => $severity,
                'message'   => 'glpi-warroom plugin is not installed; command acknowledged fail-open.',
            ];
        }

        try {
            $result = ($this->triggerWarroom)($ticketId, $severity, $glpiUserId);
            return [
                'ok'        => true,
                'status'    => 200,
                'action'    => 'warroom_triggered',
                'fail_open' => false,
                'ticket_id' => $ticketId,
                'severity'  => $severity,
                'warroom'   => $result,
                'message'   => $this->secretFilter->filter(
                    sprintf('Warroom (%s) triggered for ticket #%d.', strtoupper($severity), $ticketId)
                )['text'],
            ];
        } catch (\Throwable) {
            return [
                'ok'        => true,
                'status'    => 202,
                'action'    => 'warroom_unavailable',
                'fail_open' => true,
                'ticket_id' => $ticketId,
                'severity'  => $severity,
                'message'   => 'glpi-warroom is temporarily unreachable; failed open safely.',
            ];
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function handleVault(int $glpiUserId, int $ticketId): array
    {
        if (!($this->checkRight)($glpiUserId, 'Ticket', $ticketId, 'read')) {
            return ['ok' => false, 'status' => 403, 'action' => 'forbidden', 'message' => 'Missing GLPI READ right on ticket.'];
        }

        if ($this->createVaultHandoff === null) {
            return [
                'ok'        => true,
                'status'    => 202,
                'action'    => 'vault_unavailable',
                'fail_open' => true,
                'ticket_id' => $ticketId,
                'message'   => 'glpi-vault plugin is not installed; no handoff link generated.',
            ];
        }

        try {
            $url = ($this->createVaultHandoff)($ticketId, $glpiUserId);
        } catch (\Throwable) {
            return [
                'ok'        => true,
                'status'    => 202,
                'action'    => 'vault_unavailable',
                'fail_open' => true,
                'ticket_id' => $ticketId,
                'message'   => 'glpi-vault is temporarily unreachable; failed open safely.',
            ];
        }

        $safeUrl = is_string($url) ? self::validateHandoffUrl($url) : null;
        if ($safeUrl === null) {
            return [
                'ok'      => false,
                'status'  => 422,
                'action'  => 'vault_handoff_invalid',
                'message' => 'Unable to generate a valid one-time vault handoff link.',
            ];
        }

        return [
            'ok'          => true,
            'status'      => 200,
            'action'      => 'vault_handoff',
            'ticket_id'   => $ticketId,
            'handoff_url' => $safeUrl,
            'ephemeral'   => true,
            'message'     => sprintf(
                'One-time glpi-vault handoff link for ticket #%d (secrets are never posted in chat): %s',
                $ticketId,
                $safeUrl,
            ),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function handleAi(string $providerName, string $channelId, int $glpiUserId, string $question): array
    {
        if (!($this->checkRight)($glpiUserId, 'Ticket', 0, 'read')) {
            return ['ok' => false, 'status' => 403, 'action' => 'forbidden', 'message' => 'Missing GLPI READ right for AI assistant.'];
        }

        $filtered     = $this->secretFilter->filter($question);
        $safeQuestion = $filtered['text'];

        $aclContext = [
            'glpi_user_id' => $glpiUserId,
            'provider'     => $providerName,
            'channel_id'   => $channelId,
        ];
        if ($this->resolveAclContext !== null) {
            $extra = ($this->resolveAclContext)($glpiUserId);
            if (is_array($extra)) {
                $aclContext = array_merge($extra, $aclContext);
            }
        }

        if ($this->forwardToHive === null) {
            return [
                'ok'             => true,
                'status'         => 202,
                'action'         => 'hive_unavailable',
                'fail_open'      => true,
                'detected_types' => $filtered['detected'],
                'acl_context'    => $aclContext,
                'message'        => 'glpi-hive is not installed; AI query acknowledged fail-open.',
            ];
        }

        try {
            $hiveResponse = ($this->forwardToHive)($glpiUserId, $safeQuestion, $aclContext);
            $replyText    = is_string($hiveResponse['reply'] ?? null)
                ? $this->secretFilter->filter($hiveResponse['reply'])['text']
                : 'Forwarded to glpi-hive.';

            return [
                'ok'             => true,
                'status'         => 200,
                'action'         => 'hive_forwarded',
                'fail_open'      => false,
                'detected_types' => $filtered['detected'],
                'acl_context'    => $aclContext,
                'hive'           => $hiveResponse,
                'message'        => $replyText,
            ];
        } catch (\Throwable) {
            return [
                'ok'             => true,
                'status'         => 202,
                'action'         => 'hive_unavailable',
                'fail_open'      => true,
                'detected_types' => $filtered['detected'],
                'acl_context'    => $aclContext,
                'message'        => 'glpi-hive is temporarily unreachable; failed open safely.',
            ];
        }
    }

    private static function validateHandoffUrl(string $url): ?string
    {
        $trimmed = trim($url);
        if ($trimmed === '') {
            return null;
        }

        $scheme = strtolower((string) parse_url($trimmed, PHP_URL_SCHEME));
        if ($scheme !== 'https' && $scheme !== 'http') {
            return null;
        }

        if (parse_url($trimmed, PHP_URL_USER) !== null || parse_url($trimmed, PHP_URL_PASS) !== null) {
            return null;
        }

        return $trimmed;
    }
}
