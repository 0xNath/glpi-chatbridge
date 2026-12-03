<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Chatbridge\Binding;
use GlpiPlugin\Chatbridge\BridgeService;
use GlpiPlugin\Chatbridge\Provider\SlackProvider;

$sent      = [];
$transport = static function (string $provider, array $payload) use (&$sent): bool {
    $sent[] = ['provider' => $provider, 'payload' => $payload];
    return true;
};

$bridge = new BridgeService([new SlackProvider('secret')], $transport);

$publicBinding  = new Binding('Ticket', 100, 0, 'slack', 'C-PUBLIC', '1700.1', false);
$privateBinding = new Binding('Ticket', 100, 0, 'slack', 'C-PRIVATE', '1700.2', true);

// 1. CRITICAL INVARIANT: private followup MUST NEVER leak to a public channel.
assert_true(!$bridge->shouldForward($publicBinding, true), 'Private followup blocked on public binding');
assert_true(
    !$bridge->forward($publicBinding, [
        'title'      => 'Ticket #100',
        'author'     => 'Tech',
        'body'       => 'Internal technician note',
        'is_private' => true,
    ]),
    'forward() refuses private followup to public channel',
);
assert_same(0, count($sent), 'Zero payloads sent for private followup on public channel');

// 2. Public followup IS forwarded to public channel.
assert_true(
    $bridge->forward($publicBinding, [
        'title'      => 'Ticket #100',
        'author'     => 'Tech',
        'body'       => 'Public response',
        'is_private' => false,
    ]),
    'Public followup forwarded to public channel',
);
assert_same(1, count($sent), 'One payload sent for public followup');

// 3. Private followup IS forwarded to restricted private channel.
assert_true(
    $bridge->forward($privateBinding, [
        'title'      => 'Ticket #100',
        'author'     => 'Tech',
        'body'       => 'Technician-only note',
        'is_private' => true,
    ]),
    'Private followup forwarded to private channel',
);
assert_same(2, count($sent), 'Second payload sent to private channel');

// 4. Fail-open: transport exception never crashes GLPI.
$failingBridge = new BridgeService(
    [new SlackProvider('secret')],
    static function (): bool {
        throw new \RuntimeException('Slack API timeout');
    },
);
assert_true(
    !$failingBridge->forward($publicBinding, [
        'title'  => 'Ticket #100',
        'author' => 'Tech',
        'body'   => 'Test fail-open',
    ]),
    'Fail-open returns false on transport exception',
);

echo "All 7 bridge privacy & fail-open tests passed.\n";
