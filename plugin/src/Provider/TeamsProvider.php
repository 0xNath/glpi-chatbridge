<?php

declare(strict_types=1);

/*
 * glpi-chatbridge — Bidirectional Teams, Mattermost & Slack bridge for GLPI 11 & 12.
 * License: GPL-3.0-or-later
 */

namespace GlpiPlugin\Chatbridge\Provider;

use GlpiPlugin\Chatbridge\Binding;
use GlpiPlugin\Chatbridge\Config;

final readonly class TeamsProvider implements ProviderInterface
{
    public function __construct(
        private string $signingSecretBase64,
        private int $replayWindowSeconds = Config::DEFAULT_REPLAY_WINDOW_SECONDS,
    ) {}

    public function getName(): string
    {
        return 'teams';
    }

    public function verifyInbound(string $rawBody, array $headers, ?int $now = null): bool
    {
        if ($this->signingSecretBase64 === '') {
            return false;
        }

        $auth = $headers['authorization'] ?? '';
        if (!str_starts_with($auth, 'HMAC ')) {
            return false;
        }

        $provided = trim(substr($auth, 5));
        $key      = base64_decode($this->signingSecretBase64, true);
        if ($key === false || $key === '' || $provided === '') {
            return false;
        }

        $expected = base64_encode(hash_hmac('sha256', $rawBody, $key, true));
        if (!hash_equals($expected, $provided)) {
            return false;
        }

        $data = json_decode($rawBody, true);
        if (!is_array($data)) {
            return false;
        }

        $tsHeader = $headers['x-teams-timestamp'] ?? '';
        $tsField  = is_string($data['timestamp'] ?? null) ? $data['timestamp'] : '';
        $ts       = null;
        if ($tsHeader !== '' && ctype_digit($tsHeader)) {
            $ts = (int) $tsHeader;
        } elseif ($tsField !== '') {
            $parsed = strtotime($tsField);
            if ($parsed !== false) {
                $ts = $parsed;
            }
        }

        if ($ts === null) {
            return false;
        }

        $current = $now ?? time();
        return abs($current - $ts) <= $this->replayWindowSeconds;
    }

    public function parseInbound(string $rawBody): array
    {
        $data = json_decode($rawBody, true);
        if (!is_array($data)) {
            return self::emptyEvent();
        }

        $channel = is_array($data['channelData'] ?? null) && is_array($data['channelData']['channel'] ?? null)
            ? (string) ($data['channelData']['channel']['id'] ?? '')
            : (is_array($data['conversation'] ?? null) ? (string) ($data['conversation']['id'] ?? '') : '');
        $thread = is_array($data['conversation'] ?? null)
            ? (string) ($data['conversation']['id'] ?? '')
            : (string) ($data['replyToId'] ?? '');
        $user = is_array($data['from'] ?? null)
            ? (string) ($data['from']['aadObjectId'] ?? $data['from']['id'] ?? $data['from']['name'] ?? '')
            : '';

        // Adaptive Card Action.Submit approval payload.
        if (is_array($data['value'] ?? null) && is_string($data['value']['action'] ?? null)) {
            $decision = match ($data['value']['action']) {
                'glpi_approve' => 'approve',
                'glpi_refuse'  => 'refuse',
                default        => null,
            };
            $valId = is_numeric($data['value']['validation_id'] ?? null)
                ? (int) $data['value']['validation_id']
                : 0;
            if ($decision !== null && $valId > 0) {
                return [
                    'type'            => 'approval',
                    'channel_id'      => $channel,
                    'thread_id'       => $thread,
                    'chat_user'       => $user,
                    'text'            => '',
                    'approval_action' => $decision,
                    'validation_id'   => $valId,
                ];
            }
        }

        $text = is_string($data['text'] ?? null) ? trim(strip_tags($data['text'])) : '';
        if ($text !== '') {
            return [
                'type'       => 'message',
                'channel_id' => $channel,
                'thread_id'  => $thread,
                'chat_user'  => $user,
                'text'       => $text,
            ];
        }

        return self::emptyEvent();
    }

    public function formatOutbound(Binding $binding, array $message): array
    {
        $cardBody = [
            [
                'type'   => 'TextBlock',
                'size'   => 'Medium',
                'weight' => 'Bolder',
                'text'   => $message['title'],
            ],
            [
                'type'     => 'TextBlock',
                'isSubtle' => true,
                'spacing'  => 'None',
                'text'     => $message['author'],
            ],
            [
                'type' => 'TextBlock',
                'wrap' => true,
                'text' => $message['body'],
            ],
        ];

        $actions = [];
        if (isset($message['validation_id']) && $message['validation_id'] > 0) {
            $actions[] = [
                'type'  => 'Action.Submit',
                'title' => 'Approve',
                'style' => 'positive',
                'data'  => [
                    'action'        => 'glpi_approve',
                    'validation_id' => $message['validation_id'],
                ],
            ];
            $actions[] = [
                'type'  => 'Action.Submit',
                'title' => 'Refuse',
                'style' => 'destructive',
                'data'  => [
                    'action'        => 'glpi_refuse',
                    'validation_id' => $message['validation_id'],
                ],
            ];
        }
        if (!empty($message['url'])) {
            $actions[] = [
                'type'  => 'Action.OpenUrl',
                'title' => 'Open in GLPI',
                'url'   => $message['url'],
            ];
        }

        return [
            'type'        => 'message',
            'channel_id'  => $binding->channelId,
            'thread_id'   => $binding->threadId,
            'attachments' => [
                [
                    'contentType' => 'application/vnd.microsoft.card.adaptive',
                    'content'     => [
                        '$schema' => 'http://adaptivecards.io/schemas/adaptive-card.json',
                        'type'    => 'AdaptiveCard',
                        'version' => '1.4',
                        'body'    => $cardBody,
                        'actions' => $actions,
                    ],
                ],
            ],
        ];
    }

    /**
     * @return array{type: 'ignore', channel_id: string, thread_id: string, chat_user: string, text: string}
     */
    private static function emptyEvent(): array
    {
        return [
            'type'       => 'ignore',
            'channel_id' => '',
            'thread_id'  => '',
            'chat_user'  => '',
            'text'       => '',
        ];
    }
}
