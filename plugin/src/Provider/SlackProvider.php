<?php

declare(strict_types=1);

/*
 * glpi-chatbridge — Bidirectional Teams, Mattermost & Slack bridge for GLPI 11 & 12.
 * License: GPL-3.0-or-later
 */

namespace GlpiPlugin\Chatbridge\Provider;

use GlpiPlugin\Chatbridge\Binding;
use GlpiPlugin\Chatbridge\Config;

final readonly class SlackProvider implements ProviderInterface
{
    public function __construct(
        private string $signingSecret,
        private int $replayWindowSeconds = Config::DEFAULT_REPLAY_WINDOW_SECONDS,
    ) {}

    public function getName(): string
    {
        return 'slack';
    }

    public function verifyInbound(string $rawBody, array $headers, ?int $now = null): bool
    {
        if ($this->signingSecret === '') {
            return false;
        }

        $timestamp = $headers['x-slack-request-timestamp'] ?? '';
        $signature = $headers['x-slack-signature'] ?? '';
        if ($timestamp === '' || !ctype_digit($timestamp) || !str_starts_with($signature, 'v0=')) {
            return false;
        }

        $current = $now ?? time();
        if (abs($current - (int) $timestamp) > $this->replayWindowSeconds) {
            return false;
        }

        $baseString = sprintf('v0:%s:%s', $timestamp, $rawBody);
        $expected   = 'v0=' . hash_hmac('sha256', $baseString, $this->signingSecret);

        return hash_equals($expected, $signature);
    }

    public function parseInbound(string $rawBody): array
    {
        $data = json_decode($rawBody, true);
        if (!is_array($data)) {
            return self::emptyEvent();
        }

        if (($data['type'] ?? null) === 'url_verification' && is_string($data['challenge'] ?? null)) {
            return [
                'type'       => 'challenge',
                'channel_id' => '',
                'thread_id'  => '',
                'chat_user'  => '',
                'text'       => '',
                'challenge'  => $data['challenge'],
            ];
        }

        // Interactive Block Kit approval button payload.
        if (($data['type'] ?? null) === 'block_actions' && is_array($data['actions'] ?? null)) {
            $action = $data['actions'][0] ?? null;
            if (is_array($action)) {
                $actionId = is_string($action['action_id'] ?? null) ? $action['action_id'] : '';
                $valId    = is_numeric($action['value'] ?? null) ? (int) $action['value'] : 0;
                $decision = match ($actionId) {
                    'glpi_approve' => 'approve',
                    'glpi_refuse'  => 'refuse',
                    default        => null,
                };
                if ($decision !== null && $valId > 0) {
                    $channel = is_array($data['channel'] ?? null) ? (string) ($data['channel']['id'] ?? '') : '';
                    $thread  = is_array($data['message'] ?? null)
                        ? (string) ($data['message']['thread_ts'] ?? $data['message']['ts'] ?? '')
                        : '';
                    $user = is_array($data['user'] ?? null) ? (string) ($data['user']['id'] ?? '') : '';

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
        }

        // Standard Events API message.
        $event = $data['event'] ?? null;
        if (is_array($event) && ($event['type'] ?? null) === 'message' && empty($event['bot_id'])) {
            return [
                'type'       => 'message',
                'channel_id' => is_string($event['channel'] ?? null) ? $event['channel'] : '',
                'thread_id'  => is_string($event['thread_ts'] ?? null)
                    ? $event['thread_ts']
                    : (is_string($event['ts'] ?? null) ? $event['ts'] : ''),
                'chat_user'  => is_string($event['user'] ?? null) ? $event['user'] : '',
                'text'       => is_string($event['text'] ?? null) ? $event['text'] : '',
            ];
        }

        return self::emptyEvent();
    }

    public function formatOutbound(Binding $binding, array $message): array
    {
        $blocks = [
            [
                'type' => 'header',
                'text' => [
                    'type' => 'plain_text',
                    'text' => mb_substr($message['title'], 0, 150),
                ],
            ],
            [
                'type' => 'section',
                'text' => [
                    'type' => 'mrkdwn',
                    'text' => sprintf("*%s*\n%s", $message['author'], $message['body']),
                ],
            ],
        ];

        if (isset($message['validation_id']) && $message['validation_id'] > 0) {
            $blocks[] = [
                'type'     => 'actions',
                'elements' => [
                    [
                        'type'      => 'button',
                        'action_id' => 'glpi_approve',
                        'style'     => 'primary',
                        'text'      => ['type' => 'plain_text', 'text' => 'Approve'],
                        'value'     => (string) $message['validation_id'],
                    ],
                    [
                        'type'      => 'button',
                        'action_id' => 'glpi_refuse',
                        'style'     => 'danger',
                        'text'      => ['type' => 'plain_text', 'text' => 'Refuse'],
                        'value'     => (string) $message['validation_id'],
                    ],
                ],
            ];
        }

        $payload = [
            'channel' => $binding->channelId,
            'text'    => $message['title'] . ' — ' . $message['body'],
            'blocks'  => $blocks,
        ];
        if ($binding->threadId !== '') {
            $payload['thread_ts'] = $binding->threadId;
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
