<?php

declare(strict_types=1);

/*
 * glpi-chatbridge — Bidirectional Teams, Mattermost & Slack bridge for GLPI 11 & 12.
 * License: GPL-3.0-or-later
 */

namespace GlpiPlugin\Chatbridge\Provider;

use GlpiPlugin\Chatbridge\Binding;
use GlpiPlugin\Chatbridge\Config;

final readonly class MattermostProvider implements ProviderInterface
{
    public function __construct(
        private string $signingToken,
        private int $replayWindowSeconds = Config::DEFAULT_REPLAY_WINDOW_SECONDS,
    ) {}

    public function getName(): string
    {
        return 'mattermost';
    }

    public function verifyInbound(string $rawBody, array $headers, ?int $now = null): bool
    {
        if ($this->signingToken === '') {
            return false;
        }

        $data = json_decode($rawBody, true);
        if (!is_array($data)) {
            return false;
        }

        $token = $headers['x-mattermost-token'] ?? (is_string($data['token'] ?? null) ? $data['token'] : '');
        if ($token === '' || !hash_equals($this->signingToken, $token)) {
            return false;
        }

        $tsRaw = $headers['x-mattermost-timestamp'] ?? (isset($data['timestamp']) && is_numeric($data['timestamp']) ? (string) $data['timestamp'] : '');
        if ($tsRaw === '' || !ctype_digit($tsRaw)) {
            return false;
        }

        // Mattermost may send milliseconds (13 digits) or seconds (10 digits).
        $ts      = strlen($tsRaw) >= 13 ? (int) floor(((int) $tsRaw) / 1000) : (int) $tsRaw;
        $current = $now ?? time();

        return abs($current - $ts) <= $this->replayWindowSeconds;
    }

    public function parseInbound(string $rawBody): array
    {
        $data = json_decode($rawBody, true);
        if (!is_array($data)) {
            return self::emptyEvent();
        }

        // Interactive attachment action (approve / refuse).
        if (is_array($data['context'] ?? null) && is_string($data['context']['action'] ?? null)) {
            $decision = match ($data['context']['action']) {
                'glpi_approve' => 'approve',
                'glpi_refuse'  => 'refuse',
                default        => null,
            };
            $valId = is_numeric($data['context']['validation_id'] ?? null)
                ? (int) $data['context']['validation_id']
                : 0;
            if ($decision !== null && $valId > 0) {
                return [
                    'type'            => 'approval',
                    'channel_id'      => is_string($data['channel_id'] ?? null) ? $data['channel_id'] : '',
                    'thread_id'       => is_string($data['root_id'] ?? null)
                        ? $data['root_id']
                        : (is_string($data['post_id'] ?? null) ? $data['post_id'] : ''),
                    'chat_user'       => is_string($data['user_name'] ?? null)
                        ? $data['user_name']
                        : (is_string($data['user_id'] ?? null) ? $data['user_id'] : ''),
                    'text'            => '',
                    'approval_action' => $decision,
                    'validation_id'   => $valId,
                ];
            }
        }

        if (is_string($data['text'] ?? null) && trim($data['text']) !== '') {
            return [
                'type'       => 'message',
                'channel_id' => is_string($data['channel_id'] ?? null) ? $data['channel_id'] : '',
                'thread_id'  => is_string($data['root_id'] ?? null) && $data['root_id'] !== ''
                    ? $data['root_id']
                    : (is_string($data['post_id'] ?? null) ? $data['post_id'] : ''),
                'chat_user'  => is_string($data['user_name'] ?? null)
                    ? $data['user_name']
                    : (is_string($data['user_id'] ?? null) ? $data['user_id'] : ''),
                'text'       => $data['text'],
            ];
        }

        return self::emptyEvent();
    }

    public function formatOutbound(Binding $binding, array $message): array
    {
        $attachment = [
            'title'       => $message['title'],
            'author_name' => $message['author'],
            'text'        => $message['body'],
        ];
        if (!empty($message['url'])) {
            $attachment['title_link'] = $message['url'];
        }
        if (isset($message['validation_id']) && $message['validation_id'] > 0) {
            $attachment['actions'] = [
                [
                    'id'          => 'glpi_approve',
                    'name'        => 'Approve',
                    'style'       => 'good',
                    'integration' => [
                        'context' => [
                            'action'        => 'glpi_approve',
                            'validation_id' => $message['validation_id'],
                        ],
                    ],
                ],
                [
                    'id'          => 'glpi_refuse',
                    'name'        => 'Refuse',
                    'style'       => 'danger',
                    'integration' => [
                        'context' => [
                            'action'        => 'glpi_refuse',
                            'validation_id' => $message['validation_id'],
                        ],
                    ],
                ],
            ];
        }

        $payload = [
            'channel_id' => $binding->channelId,
            'props'      => ['attachments' => [$attachment]],
        ];
        if ($binding->threadId !== '') {
            $payload['root_id'] = $binding->threadId;
        }

        return $payload;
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
