<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Chatbridge\Binding;
use GlpiPlugin\Chatbridge\Provider\MattermostProvider;
use GlpiPlugin\Chatbridge\Provider\SlackProvider;
use GlpiPlugin\Chatbridge\Provider\TeamsProvider;

$now = 1764800000;

// 1. Slack HMAC-SHA256 + replay window + challenge + outbound formatting.
$slackSecret = 'slack-signing-secret-xyz';
$slack       = new SlackProvider($slackSecret, 300);
$slackBody   = (string) json_encode([
    'type'  => 'event_callback',
    'event' => ['type' => 'message', 'channel' => 'C123', 'thread_ts' => '1700.1', 'user' => 'U1', 'text' => 'Hello GLPI'],
]);
$slackSig = 'v0=' . hash_hmac('sha256', "v0:{$now}:{$slackBody}", $slackSecret);

assert_true(
    $slack->verifyInbound($slackBody, ['x-slack-request-timestamp' => (string) $now, 'x-slack-signature' => $slackSig], $now),
    'Slack valid HMAC signature passes',
);
assert_true(
    !$slack->verifyInbound($slackBody . 'tampered', ['x-slack-request-timestamp' => (string) $now, 'x-slack-signature' => $slackSig], $now),
    'Slack tampered body fails',
);
$oldTs = $now - 600;
$oldSig = 'v0=' . hash_hmac('sha256', "v0:{$oldTs}:{$slackBody}", $slackSecret);
assert_true(
    !$slack->verifyInbound($slackBody, ['x-slack-request-timestamp' => (string) $oldTs, 'x-slack-signature' => $oldSig], $now),
    'Slack expired timestamp fails replay check',
);

$challengeBody = (string) json_encode(['type' => 'url_verification', 'challenge' => 'abc123']);
$challengeEv   = $slack->parseInbound($challengeBody);
assert_same('challenge', $challengeEv['type'], 'Slack challenge parsed');
assert_same('abc123', $challengeEv['challenge'] ?? '', 'Slack challenge value');

// 2. Mattermost constant-time token + replay window.
$mmToken = 'mm-outgoing-token-999';
$mm      = new MattermostProvider($mmToken, 300);
$mmBody  = (string) json_encode([
    'token'      => $mmToken,
    'timestamp'  => $now * 1000,
    'channel_id' => 'chan-1',
    'root_id'    => 'root-1',
    'user_name'  => 'jdupont',
    'text'       => 'Followup from Mattermost',
]);
assert_true($mm->verifyInbound($mmBody, [], $now), 'Mattermost valid token and ms timestamp passes');

$mmBadToken = (string) json_encode(['token' => 'wrong', 'timestamp' => $now]);
assert_true(!$mm->verifyInbound($mmBadToken, [], $now), 'Mattermost wrong token rejected');

$mmReplay = (string) json_encode(['token' => $mmToken, 'timestamp' => $now - 500]);
assert_true(!$mm->verifyInbound($mmReplay, [], $now), 'Mattermost stale timestamp rejected');

// 3. Teams HMAC-SHA256 + replay window + Adaptive Card outbound.
$teamsKeyRaw = random_bytes(32);
$teamsKeyB64 = base64_encode($teamsKeyRaw);
$teams       = new TeamsProvider($teamsKeyB64, 300);
$teamsBody   = (string) json_encode([
    'timestamp'    => gmdate('Y-m-d\TH:i:s\Z', $now),
    'channelData'  => ['channel' => ['id' => '19:chan@thread']],
    'conversation' => ['id' => '19:thread@tacv2'],
    'from'         => ['aadObjectId' => 'aad-user-1'],
    'text'         => '<p>Reply from Teams</p>',
]);
$teamsHmac = 'HMAC ' . base64_encode(hash_hmac('sha256', $teamsBody, $teamsKeyRaw, true));
assert_true($teams->verifyInbound($teamsBody, ['authorization' => $teamsHmac], $now), 'Teams valid HMAC passes');
assert_true(!$teams->verifyInbound($teamsBody, ['authorization' => 'HMAC invalid=='], $now), 'Teams invalid HMAC fails');
assert_true(!$teams->verifyInbound($teamsBody, ['authorization' => $teamsHmac], $now + 900), 'Teams replay rejected');

$teamsEv = $teams->parseInbound($teamsBody);
assert_same('message', $teamsEv['type'], 'Teams message parsed');
assert_same('Reply from Teams', $teamsEv['text'], 'Teams HTML stripped');

$binding = new Binding('Ticket', 42, 0, 'teams', '19:chan@thread', '19:thread@tacv2', false);
$card    = $teams->formatOutbound($binding, [
    'title'         => 'Ticket #42',
    'author'        => 'Tech',
    'body'          => 'Please approve',
    'validation_id' => 7,
]);
assert_same('AdaptiveCard', $card['attachments'][0]['content']['type'], 'Teams Adaptive Card formatted');
assert_same('glpi_approve', $card['attachments'][0]['content']['actions'][0]['data']['action'], 'Teams Approve action present');

echo "All 13 provider tests passed.\n";
