<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Chatbridge\Binding;
use GlpiPlugin\Chatbridge\BridgeService;
use GlpiPlugin\Chatbridge\CardBuilder;
use GlpiPlugin\Chatbridge\Provider\SlackProvider;

$builder = new CardBuilder();

// 1. Microsoft Teams Adaptive Card 1.4 with secret redaction & safe actions
$teamsBinding = new Binding('Ticket', 42, 0, 'teams', 'teams-ch-1', 'teams-th-1', false);
$teamsCard    = $builder->build($teamsBinding, [
    'ticket_id'  => 42,
    'title'      => 'DB outage password=SuperSecret123!',
    'summary'    => 'Connection failed to postgres://admin:TopSecret99@db.internal:5432/prod',
    'severity'   => 'sev1',
    'status'     => 'Assigned',
    'assignee'   => 'Alice Ops',
    'sla_state'  => 'breached',
    'sla_label'  => '-15m',
    'glpi_url'   => 'https://glpi.example.org/front/ticket.form.php?id=42',
    'is_private' => false,
]);

assert_same('message', $teamsCard['type'], 'Teams card type is message');
$adaptive = $teamsCard['attachments'][0]['content'];
assert_same('AdaptiveCard', $adaptive['type'], 'Teams payload is AdaptiveCard');
assert_same('1.4', $adaptive['version'], 'Teams Adaptive Card version is 1.4');
assert_same('attention', $adaptive['body'][0]['style'], 'SEV1 maps to Teams attention style');
assert_same('#d63939', $teamsCard['meta']['severity_color'], 'SEV1 severity color strip is red');
assert_true(
    !str_contains(json_encode($teamsCard) ?: '', 'SuperSecret123!'),
    'Teams card redacts password in title',
);
assert_true(
    !str_contains(json_encode($teamsCard) ?: '', 'TopSecret99'),
    'Teams card redacts connection string credentials in summary',
);
assert_same(3, count($adaptive['actions']), 'Teams card has Acknowledge, Claim, and Open in GLPI actions');
assert_same('Acknowledge', $adaptive['actions'][0]['title'], 'Teams first action is Acknowledge');
assert_same('Claim', $adaptive['actions'][1]['title'], 'Teams second action is Claim');
assert_same('Open in GLPI', $adaptive['actions'][2]['title'], 'Teams third action is Open in GLPI');

// 2. Slack Block Kit card with severity strip, SLA badge, and secret redaction
$slackBinding = new Binding('Ticket', 77, 0, 'slack', 'C-INCIDENTS', '1700.99', false);
$slackCard    = $builder->build($slackBinding, [
    'ticket_id' => 77,
    'title'     => 'API gateway latency',
    'summary'   => 'Token ghp_abcdefghijklmnopqrstuvwxyz1234567890 seen in logs',
    'severity'  => 'sev2',
    'status'    => 'Processing',
    'assignee'  => 'Bob SRE',
    'sla_state' => 'warning',
    'sla_label' => '20m left',
    'glpi_url'  => 'https://glpi.example.org/front/ticket.form.php?id=77',
]);

assert_same('C-INCIDENTS', $slackCard['channel'], 'Slack card targets channel');
assert_same('1700.99', $slackCard['thread_ts'], 'Slack card preserves thread_ts');
assert_same('#f76707', $slackCard['attachments'][0]['color'], 'SEV2 Slack color strip is orange');
assert_true(
    !str_contains(json_encode($slackCard) ?: '', 'ghp_abcdefghijklmnopqrstuvwxyz1234567890'),
    'Slack card redacts GitHub API token',
);
assert_true(
    str_contains(json_encode($slackCard) ?: '', 'SLA AT RISK (20m left)'),
    'Slack card includes SLA badge',
);
assert_same(3, count($slackCard['attachments'][0]['blocks'][3]['elements']), 'Slack card has 3 action buttons');

// 3. Mattermost Message Attachment card
$mmBinding = new Binding('Ticket', 88, 0, 'mattermost', 'mm-ops', 'root-88', true);
$mmCard    = $builder->build($mmBinding, [
    'ticket_id'  => 88,
    'title'      => 'Backup failure',
    'summary'    => 'IBAN FR7630006000011234567890189 leaked in export',
    'severity'   => 'low',
    'status'     => 'New',
    'assignee'   => 'Unassigned',
    'sla_state'  => 'ok',
    'glpi_url'   => 'https://glpi.example.org/front/ticket.form.php?id=88',
    'is_private' => true,
]);

assert_same('mm-ops', $mmCard['channel_id'], 'Mattermost card targets channel');
assert_same('root-88', $mmCard['root_id'], 'Mattermost card preserves root_id');
$mmAtt = $mmCard['props']['attachments'][0];
assert_same('#206bc4', $mmAtt['color'], 'Low severity Mattermost color is blue');
assert_same('https://glpi.example.org/front/ticket.form.php?id=88', $mmAtt['title_link'], 'Mattermost title_link set');
assert_true(
    !str_contains(json_encode($mmCard) ?: '', 'FR7630006000011234567890189'),
    'Mattermost card redacts IBAN PII',
);
assert_same(2, count($mmAtt['actions']), 'Mattermost card has Acknowledge and Claim actions');

// 4. CRITICAL INVARIANT: private ticket card MUST NEVER render into a public binding
$privateBlocked = false;
try {
    $builder->build($slackBinding, [
        'ticket_id'  => 99,
        'title'      => 'Confidential HR note',
        'summary'    => 'Private details',
        'is_private' => true,
    ]);
} catch (\DomainException) {
    $privateBlocked = true;
}
assert_true($privateBlocked, 'CardBuilder rejects private content on public binding');

// 5. Malicious / credential-bearing URLs are stripped from Open in GLPI button
$unsafeUrlCard = $builder->build($teamsBinding, [
    'ticket_id' => 101,
    'title'     => 'XSS link test',
    'summary'   => 'Testing URL sanitization',
    'glpi_url'  => 'javascript:alert(1)',
]);
assert_same(2, count($unsafeUrlCard['attachments'][0]['content']['actions']), 'javascript: URL stripped from Teams actions');

$credUrlCard = $builder->build($teamsBinding, [
    'ticket_id' => 102,
    'title'     => 'Cred URL test',
    'summary'   => 'Testing userinfo stripping',
    'glpi_url'  => 'https://user:secret@glpi.example.org/ticket/102',
]);
assert_same(2, count($credUrlCard['attachments'][0]['content']['actions']), 'Credential-bearing URL stripped from Teams actions');

// 6. BridgeService outbound redaction invariant
$captured = [];
$bridge   = new BridgeService(
    [new SlackProvider('secret')],
    static function (string $provider, array $payload) use (&$captured): bool {
        $captured[] = $payload;
        return true;
    },
);
assert_true(
    $bridge->forward($slackBinding, [
        'title'  => 'Ticket #77',
        'author' => 'Tech',
        'body'   => 'Do not leak password=OutboundSecret99!',
    ]),
    'BridgeService forwards redacted outbound message',
);
assert_true(
    !str_contains(json_encode($captured) ?: '', 'OutboundSecret99!'),
    'BridgeService redacts secrets on outbound chat messages',
);

echo "All 22 CardBuilder & outbound redaction tests passed.\n";
