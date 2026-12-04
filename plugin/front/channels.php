<?php

declare(strict_types=1);

/*
 * glpi-chatbridge — Bidirectional Teams, Mattermost & Slack bridge for GLPI 11 & 12.
 * License: GPL-3.0-or-later
 */

use GlpiPlugin\Chatbridge\Config as ChatbridgeConfig;
use GlpiPlugin\Chatbridge\DeliveryQueue;

if (is_file(__DIR__ . '/../../../inc/includes.php')) {
    require_once __DIR__ . '/../../../inc/includes.php';
}

Session::checkRight(Config::$rightname, READ);

/** @var DBmysql|null $DB */
global $DB;

$canUpdate = Session::haveRight(Config::$rightname, UPDATE);

// Handle dead-letter replay POST actions (CSRF protected via GLPI Html::closeForm()).
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $canUpdate && isset($DB) && $DB instanceof DBmysql) {
    if (isset($_POST['replay_job_id']) && is_string($_POST['replay_job_id'])) {
        $jobId = trim($_POST['replay_job_id']);
        if ($jobId !== '' && $DB->tableExists('glpi_plugin_chatbridge_queue')) {
            $DB->update(
                'glpi_plugin_chatbridge_queue',
                [
                    'status'          => DeliveryQueue::STATUS_PENDING,
                    'attempts'        => 0,
                    'next_attempt_at' => date('Y-m-d H:i:s'),
                    'last_error'      => null,
                    'date_mod'        => date('Y-m-d H:i:s'),
                ],
                [
                    'job_uid' => $jobId,
                    'status'  => DeliveryQueue::STATUS_DEAD_LETTER,
                ],
            );
            Session::addMessageAfterRedirect(__('Dead-letter delivery queued for replay.', 'chatbridge'));
        }
        Html::back();
    }

    if (isset($_POST['replay_all_dlq'])) {
        if ($DB->tableExists('glpi_plugin_chatbridge_queue')) {
            $DB->update(
                'glpi_plugin_chatbridge_queue',
                [
                    'status'          => DeliveryQueue::STATUS_PENDING,
                    'attempts'        => 0,
                    'next_attempt_at' => date('Y-m-d H:i:s'),
                    'last_error'      => null,
                    'date_mod'        => date('Y-m-d H:i:s'),
                ],
                [
                    'status' => DeliveryQueue::STATUS_DEAD_LETTER,
                ],
            );
            Session::addMessageAfterRedirect(__('All dead-letter deliveries queued for replay.', 'chatbridge'));
        }
        Html::back();
    }
}

$cfg = ChatbridgeConfig::getAll();

$providersHealth = [
    [
        'id'         => 'teams',
        'name'       => 'Microsoft Teams',
        'icon'       => 'ti ti-brand-teams',
        'configured' => ((string) ($cfg['teams_webhook_url'] ?? '') !== '') && ((string) ($cfg['teams_signing_secret'] ?? '') !== ''),
    ],
    [
        'id'         => 'slack',
        'name'       => 'Slack',
        'icon'       => 'ti ti-brand-slack',
        'configured' => ((string) ($cfg['slack_bot_token'] ?? '') !== '') && ((string) ($cfg['slack_signing_secret'] ?? '') !== ''),
    ],
    [
        'id'         => 'mattermost',
        'name'       => 'Mattermost',
        'icon'       => 'ti ti-messages',
        'configured' => ((string) ($cfg['mattermost_bot_token'] ?? '') !== '') && ((string) ($cfg['mattermost_signing_token'] ?? '') !== ''),
    ],
];

/** @var list<array<string, mixed>> $bindings */
$bindings = [];
/** @var list<array<string, mixed>> $deadLetters */
$deadLetters = [];
$pendingCount = 0;

if (isset($DB) && $DB instanceof DBmysql) {
    if ($DB->tableExists('glpi_plugin_chatbridge_bindings')) {
        $iterator = $DB->request([
            'FROM'  => 'glpi_plugin_chatbridge_bindings',
            'ORDER' => ['entities_id ASC', 'provider ASC', 'id DESC'],
            'LIMIT' => 200,
        ]);
        foreach ($iterator as $row) {
            $bindings[] = $row;
        }
    }

    if ($DB->tableExists('glpi_plugin_chatbridge_queue')) {
        $dlqIter = $DB->request([
            'FROM'  => 'glpi_plugin_chatbridge_queue',
            'WHERE' => ['status' => DeliveryQueue::STATUS_DEAD_LETTER],
            'ORDER' => ['date_mod DESC', 'id DESC'],
            'LIMIT' => 100,
        ]);
        foreach ($dlqIter as $row) {
            $deadLetters[] = $row;
        }

        $pendingIter = $DB->request([
            'COUNT' => 'total',
            'FROM'  => 'glpi_plugin_chatbridge_queue',
            'WHERE' => ['status' => DeliveryQueue::STATUS_PENDING],
        ]);
        $pendingRow   = $pendingIter->current();
        $pendingCount = is_array($pendingRow) ? (int) ($pendingRow['total'] ?? 0) : 0;
    }
}

$dlqCount = count($deadLetters);
$esc = static fn(string $v): string => htmlspecialchars($v, ENT_QUOTES, 'UTF-8');

Html::header('Chatbridge — Channels & Delivery Queue', $_SERVER['PHP_SELF'], 'config', 'plugins');

echo '<link rel="stylesheet" href="../public/css/chatbridge.css">';
echo '<script src="../public/js/chatbridge.js" defer></script>';

echo '<div class="container-xl py-3 chatbridge-dashboard">';

// Header bar + private isolation indicator badge
echo '<div class="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">';
echo '<div>';
echo '<h2 class="page-title mb-1"><i class="ti ti-plug-connected me-2"></i>Chatbridge — Channels &amp; Delivery Queue</h2>';
echo '<p class="text-muted mb-0">Entity/Group-to-Channel routing matrix, provider health, and dead-letter queue replay.</p>';
echo '</div>';
echo '<div class="d-flex align-items-center gap-2">';
echo '<span class="badge bg-success-lt text-success"><i class="ti ti-shield-lock me-1"></i>Private Isolation: Enforced</span>';
echo '<a href="config.php" class="btn btn-outline-secondary btn-sm"><i class="ti ti-settings me-1"></i>Settings</a>';
echo '</div>';
echo '</div>';

// Private isolation callout
echo '<div class="card mb-3 chatbridge-isolation-banner"><div class="card-body py-2 px-3 d-flex align-items-center justify-content-between flex-wrap gap-2">';
echo '<div><i class="ti ti-lock-check text-success me-2"></i><strong>Private-to-Public Isolation Active:</strong> Private GLPI followups and tasks are strictly blocked from public chat channels, and all outbound payloads pass through secret/PII redaction.</div>';
echo '<span class="badge bg-azure-lt text-azure">Policy: ' . $esc((string) $cfg['inbound_secret_policy']) . '</span>';
echo '</div></div>';

// Provider Health + Dead-Letter Queue Summary Row
echo '<div class="row row-cards mb-3">';

echo '<div class="col-lg-8">';
echo '<div class="card h-100">';
echo '<div class="card-header"><h3 class="card-title"><i class="ti ti-heartbeat me-2"></i>Provider Health</h3></div>';
echo '<div class="card-body"><div class="chatbridge-provider-grid">';
foreach ($providersHealth as $p) {
    $badgeClass = $p['configured'] ? 'bg-success-lt text-success' : 'bg-warning-lt text-warning';
    $badgeIcon  = $p['configured'] ? 'ti ti-circle-check' : 'ti ti-alert-triangle';
    $badgeText  = $p['configured'] ? 'Healthy / Configured' : 'Not Configured';

    echo '<div class="chatbridge-provider-card">';
    echo '<div class="chatbridge-provider-meta">';
    echo '<i class="' . $esc($p['icon']) . ' chatbridge-provider-icon"></i>';
    echo '<div><div class="fw-bold">' . $esc($p['name']) . '</div><div class="text-muted small">HMAC + Replay Guard</div></div>';
    echo '</div>';
    echo '<span class="badge ' . $badgeClass . '"><i class="' . $badgeIcon . ' me-1"></i>' . $esc($badgeText) . '</span>';
    echo '</div>';
}
echo '</div></div></div></div>';

echo '<div class="col-lg-4">';
echo '<div class="card h-100">';
echo '<div class="card-header d-flex align-items-center justify-content-between">';
echo '<h3 class="card-title"><i class="ti ti-mail-exclamation me-2"></i>Dead-Letter Queue</h3>';
echo '<span class="badge bg-secondary-lt">' . $pendingCount . ' pending</span>';
echo '</div>';
echo '<div class="card-body d-flex flex-column justify-content-between">';
$dlqClass = $dlqCount > 0 ? 'is-alert' : 'is-clean';
echo '<div class="d-flex align-items-baseline gap-2 mb-3">';
echo '<span class="chatbridge-dlq-counter ' . $dlqClass . '">' . $dlqCount . '</span>';
echo '<span class="text-muted">dead-lettered message(s)</span>';
echo '</div>';
if ($canUpdate && $dlqCount > 0) {
    echo '<form method="post" data-chatbridge-confirm="Replay all dead-lettered messages now?">';
    echo '<button type="submit" name="replay_all_dlq" value="1" class="btn btn-warning w-100"><i class="ti ti-refresh me-1"></i>Replay All Dead Letters</button>';
    Html::closeForm();
} else {
    echo '<div class="text-muted small"><i class="ti ti-check me-1"></i>No failed deliveries requiring manual replay.</div>';
}
echo '</div></div></div>';

echo '</div>'; // end row

// Entity/Group-to-Channel Routing Matrix Table
echo '<div class="card mb-3">';
echo '<div class="card-header chatbridge-filter-bar">';
echo '<h3 class="card-title mb-0"><i class="ti ti-route me-2"></i>Entity / Group-to-Channel Routing Matrix</h3>';
echo '<div class="d-flex flex-wrap gap-2">';
echo '<input type="search" id="chatbridge-routing-search" class="form-control form-control-sm chatbridge-search-input" placeholder="Filter by entity, channel, ticket...">';
echo '<select id="chatbridge-provider-filter" class="form-select form-select-sm">';
echo '<option value="">All providers</option>';
echo '<option value="teams">Microsoft Teams</option>';
echo '<option value="slack">Slack</option>';
echo '<option value="mattermost">Mattermost</option>';
echo '</select>';
echo '</div>';
echo '</div>';

echo '<div class="table-responsive">';
echo '<table class="table table-vcenter card-table table-striped">';
echo '<thead><tr>';
echo '<th>Entity ID</th><th>GLPI Object</th><th>Provider</th><th>Channel / Thread</th><th>Privacy Boundary</th>';
echo '</tr></thead>';
echo '<tbody id="chatbridge-routing-tbody">';
foreach ($bindings as $row) {
    $provider  = (string) ($row['provider'] ?? '');
    $isPrivate = !empty($row['is_private']);
    $privBadge = $isPrivate
        ? '<span class="badge bg-purple-lt text-purple"><i class="ti ti-lock me-1"></i>Restricted Private</span>'
        : '<span class="badge bg-green-lt text-green"><i class="ti ti-world me-1"></i>Public (Private Blocked)</span>';

    echo '<tr data-chatbridge-row="1" data-provider="' . $esc($provider) . '">';
    echo '<td>#' . (int) ($row['entities_id'] ?? 0) . '</td>';
    echo '<td>' . $esc((string) ($row['itemtype'] ?? 'Ticket')) . ' #' . (int) ($row['items_id'] ?? 0) . '</td>';
    echo '<td><span class="badge bg-blue-lt text-blue">' . $esc(strtoupper($provider)) . '</span></td>';
    echo '<td class="chatbridge-mono">' . $esc((string) ($row['channel_id'] ?? ''))
        . ((string) ($row['thread_id'] ?? '') !== '' ? (' / ' . $esc((string) $row['thread_id'])) : '') . '</td>';
    echo '<td>' . $privBadge . '</td>';
    echo '</tr>';
}
$emptyClass = count($bindings) > 0 ? 'chatbridge-row-hidden' : '';
echo '<tr id="chatbridge-routing-empty" class="' . $emptyClass . '"><td colspan="5" class="text-center text-muted py-4">No channel bindings match the current filter.</td></tr>';
echo '</tbody></table></div></div>';

// Dead-Letter Inspection & Per-Job Replay Table
if ($dlqCount > 0) {
    echo '<div class="card">';
    echo '<div class="card-header"><h3 class="card-title"><i class="ti ti-alert-octagon me-2 text-danger"></i>Dead-Letter Inspection</h3></div>';
    echo '<div class="table-responsive">';
    echo '<table class="table table-vcenter card-table">';
    echo '<thead><tr><th>Job ID</th><th>Provider</th><th>Channel</th><th>Attempts</th><th>Last Error</th><th>Action</th></tr></thead>';
    echo '<tbody>';
    foreach ($deadLetters as $job) {
        $jobUid = (string) ($job['job_uid'] ?? '');
        echo '<tr>';
        echo '<td class="chatbridge-mono">' . $esc($jobUid) . '</td>';
        echo '<td><span class="badge bg-red-lt text-red">' . $esc(strtoupper((string) ($job['provider'] ?? ''))) . '</span></td>';
        echo '<td class="chatbridge-mono">' . $esc((string) ($job['channel_id'] ?? '')) . '</td>';
        echo '<td>' . (int) ($job['attempts'] ?? 0) . '</td>';
        echo '<td class="text-muted small">' . $esc((string) ($job['last_error'] ?? 'Unknown error')) . '</td>';
        echo '<td>';
        if ($canUpdate) {
            echo '<form method="post" data-chatbridge-confirm="Replay this dead-lettered message?">';
            echo '<input type="hidden" name="replay_job_id" value="' . $esc($jobUid) . '">';
            echo '<button type="submit" class="btn btn-sm btn-outline-warning"><i class="ti ti-refresh me-1"></i>Replay</button>';
            Html::closeForm();
        } else {
            echo '<span class="text-muted small">Read-only</span>';
        }
        echo '</td>';
        echo '</tr>';
    }
    echo '</tbody></table></div></div>';
}

echo '</div>';

Html::footer();
