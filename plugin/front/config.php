<?php

declare(strict_types=1);

/*
 * glpi-chatbridge — Bidirectional Teams, Mattermost & Slack bridge for GLPI 11 & 12.
 * License: GPL-3.0-or-later
 */

use GlpiPlugin\Chatbridge\Config as ChatbridgeConfig;

if (is_file(__DIR__ . '/../../../inc/includes.php')) {
    require_once __DIR__ . '/../../../inc/includes.php';
}

Session::checkRight(Config::$rightname, UPDATE);

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['update'])) {
    $clean = ChatbridgeConfig::normalize($_POST);
    // Preserve existing SECURED_CONFIGS values when the form omits them or submits blank inputs.
    foreach (ChatbridgeConfig::SECURED_KEYS as $secretKey) {
        if (!isset($_POST[$secretKey]) || !is_string($_POST[$secretKey]) || trim($_POST[$secretKey]) === '') {
            unset($clean[$secretKey]);
        }
    }
    Config::setConfigurationValues(ChatbridgeConfig::CONTEXT, $clean);
    Session::addMessageAfterRedirect(__('Chatbridge settings saved.', 'chatbridge'));
    Html::back();
}

$cfg = ChatbridgeConfig::getAll();

Html::header('Chatbridge', $_SERVER['PHP_SELF'], 'config', 'plugins');
echo '<div class="container py-3"><div class="card"><div class="card-header d-flex align-items-center justify-content-between"><h3 class="card-title mb-0">Chatbridge configuration</h3><a href="channels.php" class="btn btn-outline-primary btn-sm"><i class="ti ti-route me-1"></i>Channels &amp; Delivery Queue</a></div><div class="card-body">';
echo '<form method="post">';
echo '<p class="text-muted">Secrets (bot tokens and signing secrets) are encrypted via GLPI SECURED_CONFIGS.</p>';
echo '<div class="mb-3"><label class="form-label">Inbound secret policy</label>';
echo '<select name="inbound_secret_policy" class="form-select">';
foreach ([ChatbridgeConfig::INBOUND_POLICY_REDACT => 'Redact ([REDACTED:<TYPE>])', ChatbridgeConfig::INBOUND_POLICY_BLOCK => 'Block message'] as $key => $label) {
    $sel = ($cfg['inbound_secret_policy'] === $key) ? ' selected' : '';
    echo '<option value="' . htmlspecialchars($key, ENT_QUOTES, 'UTF-8') . '"' . $sel . '>' . htmlspecialchars($label, ENT_QUOTES, 'UTF-8') . '</option>';
}
echo '</select></div>';
echo '<button type="submit" name="update" value="1" class="btn btn-primary">Save</button>';
Html::closeForm();
echo '</div></div></div>';
Html::footer();
