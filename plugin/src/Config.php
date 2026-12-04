<?php

declare(strict_types=1);

/*
 * glpi-chatbridge — Bidirectional Teams, Mattermost & Slack bridge for GLPI 11 & 12.
 * License: GPL-3.0-or-later
 */

namespace GlpiPlugin\Chatbridge;

final class Config
{
    public const CONTEXT = 'plugin:chatbridge';

    public const SECURED_KEYS = [
        'slack_bot_token',
        'slack_signing_secret',
        'mattermost_bot_token',
        'mattermost_signing_token',
        'teams_webhook_url',
        'teams_signing_secret',
    ];

    public const INBOUND_POLICY_REDACT = 'redact';
    public const INBOUND_POLICY_BLOCK  = 'block';

    public const DEFAULT_REPLAY_WINDOW_SECONDS = 300;

    /**
     * @return array<string, mixed>
     */
    public static function defaults(): array
    {
        return [
            'enabled'                  => true,
            'slack_bot_token'          => '',
            'slack_signing_secret'     => '',
            'mattermost_webhook_url'   => '',
            'mattermost_bot_token'     => '',
            'mattermost_signing_token' => '',
            'teams_webhook_url'        => '',
            'teams_signing_secret'     => '',
            'inbound_secret_policy'    => self::INBOUND_POLICY_REDACT,
            'replay_window_seconds'    => self::DEFAULT_REPLAY_WINDOW_SECONDS,
            'hive_forwarding_enabled'  => true,
            'queue_max_retries'        => DeliveryQueue::DEFAULT_MAX_RETRIES,
            'queue_base_backoff_sec'   => DeliveryQueue::DEFAULT_BASE_BACKOFF_SECONDS,
        ];
    }

    /**
     * @param array<string, mixed> $raw
     *
     * @return array<string, mixed>
     */
    public static function normalize(array $raw): array
    {
        $merged = array_merge(self::defaults(), $raw);

        $policy = is_string($merged['inbound_secret_policy']) ? $merged['inbound_secret_policy'] : self::INBOUND_POLICY_REDACT;
        if (!in_array($policy, [self::INBOUND_POLICY_REDACT, self::INBOUND_POLICY_BLOCK], true)) {
            $policy = self::INBOUND_POLICY_REDACT;
        }

        $window = is_numeric($merged['replay_window_seconds'])
            ? (int) $merged['replay_window_seconds']
            : self::DEFAULT_REPLAY_WINDOW_SECONDS;
        $window = max(30, min(900, $window));

        $maxRetries = is_numeric($merged['queue_max_retries'])
            ? (int) $merged['queue_max_retries']
            : DeliveryQueue::DEFAULT_MAX_RETRIES;
        $maxRetries = max(1, min(20, $maxRetries));

        $baseBackoff = is_numeric($merged['queue_base_backoff_sec'])
            ? (int) $merged['queue_base_backoff_sec']
            : DeliveryQueue::DEFAULT_BASE_BACKOFF_SECONDS;
        $baseBackoff = max(1, min(60, $baseBackoff));

        return [
            'enabled'                  => (bool) $merged['enabled'],
            'slack_bot_token'          => is_string($merged['slack_bot_token']) ? trim($merged['slack_bot_token']) : '',
            'slack_signing_secret'     => is_string($merged['slack_signing_secret']) ? trim($merged['slack_signing_secret']) : '',
            'mattermost_webhook_url'   => is_string($merged['mattermost_webhook_url']) ? trim($merged['mattermost_webhook_url']) : '',
            'mattermost_bot_token'     => is_string($merged['mattermost_bot_token']) ? trim($merged['mattermost_bot_token']) : '',
            'mattermost_signing_token' => is_string($merged['mattermost_signing_token']) ? trim($merged['mattermost_signing_token']) : '',
            'teams_webhook_url'        => is_string($merged['teams_webhook_url']) ? trim($merged['teams_webhook_url']) : '',
            'teams_signing_secret'     => is_string($merged['teams_signing_secret']) ? trim($merged['teams_signing_secret']) : '',
            'inbound_secret_policy'    => $policy,
            'replay_window_seconds'    => $window,
            'hive_forwarding_enabled'  => (bool) $merged['hive_forwarding_enabled'],
            'queue_max_retries'        => $maxRetries,
            'queue_base_backoff_sec'   => $baseBackoff,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function getAll(): array
    {
        if (class_exists(\Config::class)) {
            /** @var array<string, mixed> $values */
            $values = \Config::getConfigurationValues(self::CONTEXT);
            if (!is_array($values)) {
                $values = [];
            }
            if (class_exists(\GLPIKey::class)) {
                $glpiKey = new \GLPIKey();
                if (method_exists($glpiKey, 'decrypt')) {
                    foreach (self::SECURED_KEYS as $securedKey) {
                        if (!isset($values[$securedKey]) || !is_string($values[$securedKey]) || $values[$securedKey] === '') {
                            continue;
                        }
                        try {
                            $decrypted = @$glpiKey->decrypt($values[$securedKey]);
                            if (is_string($decrypted) && $decrypted !== '') {
                                $values[$securedKey] = $decrypted;
                            }
                        } catch (\Throwable) {
                            // Preserve stored value if not encrypted with GLPIKey (e.g. legacy/test value).
                        }
                    }
                }
            }
            return self::normalize($values);
        }

        return self::defaults();
    }
}
