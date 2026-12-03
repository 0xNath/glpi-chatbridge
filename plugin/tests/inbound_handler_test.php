<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Chatbridge\Binding;
use GlpiPlugin\Chatbridge\Config;
use GlpiPlugin\Chatbridge\InboundHandler;
use GlpiPlugin\Chatbridge\Provider\SlackProvider;
use GlpiPlugin\Chatbridge\SecretFilter;

$now    = 1764800000;
$secret = 'slack-secret-test';
$slack  = new SlackProvider($secret, 300);

$binding   = new Binding('Ticket', 55, 0, 'slack', 'C55', '1700.55', false);
$followups = [];
$approvals = [];
$hiveJobs  = [];
$rtEvents  = [];

$makeSigned = static function (array $payload) use ($now, $secret): array {
    $raw = (string) json_encode($payload);
    $sig = 'v0=' . hash_hmac('sha256', "v0:{$now}:{$raw}", $secret);
    return [$raw, ['x-slack-request-timestamp' => (string) $now, 'x-slack-signature' => $sig]];
};

$handler = new InboundHandler(
    secretFilter: new SecretFilter(),
    findBinding: static fn(string $p, string $c, string $t): ?Binding => ($p === 'slack' && $c === 'C55') ? $binding : null,
    mapUser: static fn(string $p, string $u): ?int => $u === 'U-TECH' ? 7 : ($u === 'U-NOACCESS' ? 8 : null),
    checkRight: static fn(int $uid, string $it, int $id, string $r): bool => $uid === 7,
    createFollowup: static function (Binding $b, int $uid, string $content, bool $priv) use (&$followups): bool {
        $followups[] = ['ticket' => $b->itemsId, 'user' => $uid, 'content' => $content, 'private' => $priv];
        return true;
    },
    decideApproval: static function (Binding $b, int $uid, int $valId, string $decision) use (&$approvals): bool {
        $approvals[] = ['ticket' => $b->itemsId, 'user' => $uid, 'validation_id' => $valId, 'decision' => $decision];
        return true;
    },
    forwardToHive: static function (Binding $b, int $uid, string $prompt) use (&$hiveJobs): void {
        $hiveJobs[] = ['ticket' => $b->itemsId, 'user' => $uid, 'prompt' => $prompt];
    },
    notifyRealtime: static function (Binding $b, int $uid) use (&$rtEvents): void {
        $rtEvents[] = ['ticket' => $b->itemsId, 'user' => $uid];
    },
    inboundSecretPolicy: Config::INBOUND_POLICY_REDACT,
);

// 1. Secret in inbound message is redacted before creating followup, and @IA forwards to Hive.
[$raw, $hdrs] = $makeSigned([
    'type'  => 'event_callback',
    'event' => [
        'type'      => 'message',
        'channel'   => 'C55',
        'thread_ts' => '1700.55',
        'user'      => 'U-TECH',
        'text'      => '@IA check server, password: UltraSecret99',
    ],
]);
$res = $handler->handle($slack, $raw, $hdrs, $now);
assert_true($res['ok'], 'Authorized message with redact policy succeeds');
assert_same('followup_created', $res['action'], 'Followup created');
assert_true($res['hive_forwarded'] ?? false, '@IA forwarded to glpi-hive');
assert_same(1, count($followups), 'One followup written');
assert_true(!str_contains($followups[0]['content'], 'UltraSecret99'), 'Secret never written to GLPI followup');
assert_true(str_contains($followups[0]['content'], '[REDACTED:PASSWORD]'), 'Placeholder written');
assert_same(1, count($hiveJobs), 'Hive received redacted prompt');
assert_true(!str_contains($hiveJobs[0]['prompt'], 'UltraSecret99'), 'Secret never sent to Hive');
assert_same(1, count($rtEvents), 'Realtime notified');

// 2. User lacking ticket permissions is rejected (403).
[$rawDenied, $hdrsDenied] = $makeSigned([
    'type'  => 'event_callback',
    'event' => ['type' => 'message', 'channel' => 'C55', 'thread_ts' => '1700.55', 'user' => 'U-NOACCESS', 'text' => 'Hi'],
]);
$denied = $handler->handle($slack, $rawDenied, $hdrsDenied, $now);
assert_same(403, $denied['status'], 'User without ticket right rejected with 403');

// 3. Unmapped chat user is rejected (403).
[$rawUnknown, $hdrsUnknown] = $makeSigned([
    'type'  => 'event_callback',
    'event' => ['type' => 'message', 'channel' => 'C55', 'thread_ts' => '1700.55', 'user' => 'U-STRANGER', 'text' => 'Hi'],
]);
$unknown = $handler->handle($slack, $rawUnknown, $hdrsUnknown, $now);
assert_same(403, $unknown['status'], 'Unmapped user rejected with 403');

// 4. 1-click approval action from Slack interactive card.
[$rawApprove, $hdrsApprove] = $makeSigned([
    'type'    => 'block_actions',
    'channel' => ['id' => 'C55'],
    'message' => ['thread_ts' => '1700.55'],
    'user'    => ['id' => 'U-TECH'],
    'actions' => [['action_id' => 'glpi_approve', 'value' => '99']],
]);
$approveRes = $handler->handle($slack, $rawApprove, $hdrsApprove, $now);
assert_true($approveRes['ok'], '1-click approval succeeds');
assert_same('approval_approve', $approveRes['action'], 'Approval action recorded');
assert_same(99, $approvals[0]['validation_id'], 'Validation ID matches');

// 5. Block policy rejects inbound message with credentials (422) without creating followup.
$blockingHandler = new InboundHandler(
    secretFilter: new SecretFilter(),
    findBinding: static fn(): Binding => $binding,
    mapUser: static fn(): int => 7,
    checkRight: static fn(): bool => true,
    createFollowup: static function (): bool {
        throw new \LogicException('Must not create followup when blocked');
    },
    decideApproval: static fn(): bool => true,
    inboundSecretPolicy: Config::INBOUND_POLICY_BLOCK,
);
$blockRes = $blockingHandler->handle($slack, $raw, $hdrs, $now);
assert_same(422, $blockRes['status'], 'Block policy rejects secret with 422');
assert_same('blocked_sensitive_content', $blockRes['action'], 'Blocked action reported');

echo "All 15 inbound handler tests passed.\n";
