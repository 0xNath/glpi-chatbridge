<?php

declare(strict_types=1);

/*
 * glpi-chatbridge — Bidirectional Teams, Mattermost & Slack bridge for GLPI 11 & 12.
 * License: GPL-3.0-or-later
 */

use GlpiPlugin\Chatbridge\Config as ChatbridgeConfig;
use GlpiPlugin\Chatbridge\Provider\MattermostProvider;
use GlpiPlugin\Chatbridge\Provider\SlackProvider;
use GlpiPlugin\Chatbridge\Provider\TeamsProvider;

header('Content-Type: application/json; charset=utf-8');

$cfg          = ChatbridgeConfig::getAll();
$providerName = is_string($_GET['provider'] ?? null) ? strtolower(trim($_GET['provider'])) : '';
$window       = is_int($cfg['replay_window_seconds']) ? $cfg['replay_window_seconds'] : ChatbridgeConfig::DEFAULT_REPLAY_WINDOW_SECONDS;

$provider = match ($providerName) {
    'slack'      => new SlackProvider((string) $cfg['slack_signing_secret'], $window),
    'mattermost' => new MattermostProvider((string) $cfg['mattermost_signing_token'], $window),
    'teams'      => new TeamsProvider((string) $cfg['teams_signing_secret'], $window),
    default      => null,
};

if ($provider === null) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'unknown_provider']);
    exit;
}

$rawBody = (string) file_get_contents('php://input');
$headers = [];
foreach ($_SERVER as $key => $value) {
    if (str_starts_with($key, 'HTTP_') && is_string($value)) {
        $name           = strtolower(str_replace('_', '-', substr($key, 5)));
        $headers[$name] = $value;
    }
}

if (!$provider->verifyInbound($rawBody, $headers)) {
    http_response_code(401);
    echo json_encode(['ok' => false, 'error' => 'invalid_signature']);
    exit;
}

$event = $provider->parseInbound($rawBody);
if ($event['type'] === 'challenge') {
    echo json_encode(['challenge' => $event['challenge'] ?? '']);
    exit;
}

echo json_encode(['ok' => true, 'provider' => $provider->getName(), 'event_type' => $event['type']]);
