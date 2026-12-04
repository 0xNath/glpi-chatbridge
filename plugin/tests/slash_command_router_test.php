<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Chatbridge\Provider\SlackProvider;
use GlpiPlugin\Chatbridge\SlashCommandRouter;

$userMap = [
    'slack:U-TECH'      => 10,
    'slack:U-COMMANDER' => 20,
    'slack:U-READONLY'  => 30,
];

$rights = [
    '10:read'               => true,
    '10:update'             => true,
    '10:incident_commander' => false,
    '20:read'               => true,
    '20:update'             => true,
    '20:incident_commander' => true,
    '30:read'               => true,
    '30:update'             => false,
    '30:incident_commander' => false,
];

$tickets = [
    100 => [
        'entities_id' => 1,
        'title'       => 'Mail server down',
        'summary'     => 'SMTP auth failed password=LeakMeNot99',
        'severity'    => 'sev1',
        'status'      => 'New',
        'assignee'    => 'Unassigned',
        'sla_state'   => 'warning',
        'sla_label'   => '10m',
        'glpi_url'    => 'https://glpi.example.org/front/ticket.form.php?id=100',
        'is_private'  => false,
    ],
    200 => [
        'entities_id' => 1,
        'title'       => 'Private security investigation',
        'summary'     => 'Confidential details',
        'severity'    => 'sev1',
        'status'      => 'Assigned',
        'is_private'  => true,
    ],
];

$claimedCalls = [];
$warroomCalls = [];
$hiveCalls    = [];

$router = new SlashCommandRouter(
    mapUser: static fn(string $p, string $u): ?int => $userMap[$p . ':' . $u] ?? null,
    checkRight: static fn(int $uid, string $type, int $id, string $right): bool => $rights[$uid . ':' . $right] ?? false,
    loadTicket: static fn(int $id): ?array => $tickets[$id] ?? null,
    claimTicket: static function (int $ticketId, int $uid) use (&$claimedCalls): bool {
        $claimedCalls[] = [$ticketId, $uid];
        return true;
    },
    triggerWarroom: static function (int $ticketId, string $sev, int $uid) use (&$warroomCalls): array {
        $warroomCalls[] = [$ticketId, $sev, $uid];
        return ['warroom_id' => 'WR-' . $ticketId];
    },
    createVaultHandoff: static fn(int $ticketId, int $uid): string => sprintf(
        'https://glpi.example.org/plugins/vault/front/handoff.php?ticket=%d&token=ot_abc123',
        $ticketId,
    ),
    forwardToHive: static function (int $uid, string $question, array $acl) use (&$hiveCalls): array {
        $hiveCalls[] = ['uid' => $uid, 'question' => $question, 'acl' => $acl];
        return ['job_id' => 'hive-1', 'reply' => 'Suggested runbook: restart postfix.'];
    },
    resolveAclContext: static fn(int $uid): array => ['entities_id' => 1, 'profile' => 'Technician', 'actor_id' => $uid],
);

// 1. Parser checks
assert_same(['subcommand' => 'status', 'ticket_id' => 100], SlashCommandRouter::parse('/glpi status 100'), 'Parse /glpi status');
assert_same(['subcommand' => 'claim', 'ticket_id' => 100], SlashCommandRouter::parse('/glpi claim #100'), 'Parse /glpi claim with #');
assert_same(['subcommand' => 'warroom', 'ticket_id' => 100, 'severity' => 'sev1'], SlashCommandRouter::parse('/glpi warroom 100 sev1'), 'Parse /glpi warroom sev1');
assert_same(null, SlashCommandRouter::parse('/glpi warroom 100 sev3'), 'Reject invalid warroom severity');
assert_same(['subcommand' => 'vault', 'ticket_id' => 100], SlashCommandRouter::parse('/glpi vault 100'), 'Parse /glpi vault');
assert_same(['subcommand' => 'ai', 'question' => 'Why is DNS slow?'], SlashCommandRouter::parse('/glpi ai Why is DNS slow?'), 'Parse /glpi ai');

// 2. Webhook HMAC + replay verification invariant
$slack   = new SlackProvider('signing-secret-v020', 300);
$now     = 1700000000;
$rawBody = 'command=/glpi&text=status+100';

$badSig = $router->handleWebhook($slack, $rawBody, [
    'x-slack-request-timestamp' => (string) $now,
    'x-slack-signature'         => 'v0=invalid',
], 'C-OPS', '', 'U-TECH', '/glpi status 100', false, $now);
assert_same(401, $badSig['status'], 'Invalid HMAC signature rejected with 401');

$oldTs  = $now - 600;
$oldSig = 'v0=' . hash_hmac('sha256', 'v0:' . $oldTs . ':' . $rawBody, 'signing-secret-v020');
$replay = $router->handleWebhook($slack, $rawBody, [
    'x-slack-request-timestamp' => (string) $oldTs,
    'x-slack-signature'         => $oldSig,
], 'C-OPS', '', 'U-TECH', '/glpi status 100', false, $now);
assert_same(401, $replay['status'], 'Stale replay timestamp rejected with 401');

$goodSig = 'v0=' . hash_hmac('sha256', 'v0:' . $now . ':' . $rawBody, 'signing-secret-v020');
$okStatus = $router->handleWebhook($slack, $rawBody, [
    'x-slack-request-timestamp' => (string) $now,
    'x-slack-signature'         => $goodSig,
], 'C-OPS', '', 'U-TECH', '/glpi status 100', false, $now);
assert_same(200, $okStatus['status'], 'Valid HMAC + timestamp returns 200 status card');
assert_same('status_card', $okStatus['action'], 'Action is status_card');
assert_true(
    !str_contains(json_encode($okStatus['card']) ?: '', 'LeakMeNot99'),
    '/glpi status card redacts secrets',
);

// 3. Strict unmapped user rejection (never elevated)
$unmapped = $router->dispatch('slack', 'C-OPS', '', 'U-STRANGER', '/glpi status 100');
assert_same(403, $unmapped['status'], 'Unmapped chat user rejected with 403');
assert_same('unmapped_user', $unmapped['action'], 'Unmapped user action reported');

// 4. Private ticket blocked in public channel
$privBlocked = $router->dispatch('slack', 'C-PUBLIC', '', 'U-TECH', '/glpi status 200', false);
assert_same(403, $privBlocked['status'], 'Private ticket blocked in public channel');
assert_same('private_isolation_blocked', $privBlocked['action'], 'Private isolation block action');

// 5. /glpi claim gated by UPDATE right
$claimDenied = $router->dispatch('slack', 'C-OPS', '', 'U-READONLY', '/glpi claim 100');
assert_same(403, $claimDenied['status'], 'Read-only user cannot claim ticket');
assert_same(0, count($claimedCalls), 'claimTicket not called on forbidden');

$claimOk = $router->dispatch('slack', 'C-OPS', '', 'U-TECH', '/glpi claim 100');
assert_same(200, $claimOk['status'], 'Technician with UPDATE right can claim ticket');
assert_same([[100, 10]], $claimedCalls, 'claimTicket invoked with mapped GLPI user ID');

// 6. /glpi warroom gated by incident_commander right + fail-open
$wrDenied = $router->dispatch('slack', 'C-OPS', '', 'U-TECH', '/glpi warroom 100 sev1');
assert_same(403, $wrDenied['status'], 'Non-commander cannot trigger warroom');

$wrOk = $router->dispatch('slack', 'C-OPS', '', 'U-COMMANDER', '/glpi warroom 100 sev1');
assert_same(200, $wrOk['status'], 'Incident commander triggers warroom');
assert_same([[100, 'sev1', 20]], $warroomCalls, 'Warroom callback received ticket, severity, and user');

// 7. /glpi vault returns one-time handoff link, never raw secrets
$vaultRes = $router->dispatch('slack', 'C-OPS', '', 'U-TECH', '/glpi vault 100');
assert_same(200, $vaultRes['status'], 'Vault handoff succeeds for authorized user');
assert_same('vault_handoff', $vaultRes['action'], 'Vault action is vault_handoff');
assert_true($vaultRes['ephemeral'] === true, 'Vault handoff marked ephemeral');
assert_true(str_starts_with((string) $vaultRes['handoff_url'], 'https://'), 'Vault handoff URL is HTTPS');

// 8. /glpi ai forwards redacted question + user ACL context to glpi-hive
$aiRes = $router->dispatch('slack', 'C-OPS', '', 'U-TECH', '/glpi ai Diagnose password=MySecret42 on mail server');
assert_same(200, $aiRes['status'], 'AI command succeeds');
assert_same('hive_forwarded', $aiRes['action'], 'AI forwarded to glpi-hive');
assert_same(1, count($hiveCalls), 'Hive callback invoked once');
assert_true(!str_contains($hiveCalls[0]['question'], 'MySecret42'), 'AI question redacted before forwarding to Hive');
assert_same(10, $hiveCalls[0]['acl']['glpi_user_id'], 'ACL context carries mapped GLPI user ID');

// 9. Fail-open when glpi-warroom / glpi-vault / glpi-hive are unavailable or throw
$failOpenRouter = new SlashCommandRouter(
    mapUser: static fn(): int => 20,
    checkRight: static fn(): bool => true,
    loadTicket: static fn(): ?array => null,
    claimTicket: static fn(): bool => true,
    triggerWarroom: static function (): array {
        throw new \RuntimeException('glpi-warroom offline');
    },
    createVaultHandoff: null,
    forwardToHive: static function (): array {
        throw new \RuntimeException('glpi-hive timeout');
    },
);

$wrFailOpen = $failOpenRouter->dispatch('slack', 'C-OPS', '', 'U-COMMANDER', '/glpi warroom 100 sev2');
assert_same(202, $wrFailOpen['status'], 'Warroom fails open with 202 on exception');
assert_true($wrFailOpen['fail_open'] === true, 'Warroom fail_open flag is true');

$vaultFailOpen = $failOpenRouter->dispatch('slack', 'C-OPS', '', 'U-COMMANDER', '/glpi vault 100');
assert_same(202, $vaultFailOpen['status'], 'Vault fails open when plugin absent');

$aiFailOpen = $failOpenRouter->dispatch('slack', 'C-OPS', '', 'U-COMMANDER', '/glpi ai Help?');
assert_same(202, $aiFailOpen['status'], 'Hive fails open with 202 on exception');

echo "All 28 SlashCommandRouter tests passed.\n";
