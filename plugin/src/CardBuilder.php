<?php

declare(strict_types=1);

/*
 * glpi-chatbridge — Bidirectional Teams, Mattermost & Slack bridge for GLPI 11 & 12.
 * License: GPL-3.0-or-later
 */

namespace GlpiPlugin\Chatbridge;

/**
 * Builds structured, secret-redacted interactive ticket/incident cards for:
 *  - Microsoft Teams (Adaptive Cards 1.4)
 *  - Slack (Block Kit)
 *  - Mattermost (Message Attachments)
 *
 * Security invariants:
 *  - Every text field passes through `SecretFilter` before entering any outbound card.
 *  - Private GLPI items/followups are rejected for public bindings (`Binding::allowsPrivateFollowups()`).
 *  - Callback action payloads never embed raw secrets or credentials; only opaque IDs and actions.
 */
final class CardBuilder
{
    public const SEVERITY_COLORS = [
        'sev1'     => '#d63939', // Critical / red
        'critical' => '#d63939',
        'sev2'     => '#f76707', // High / orange
        'high'     => '#f76707',
        'sev3'     => '#f59f00', // Medium / amber
        'medium'   => '#f59f00',
        'sev4'     => '#206bc4', // Low / blue
        'low'      => '#206bc4',
        'info'     => '#4299e1', // Info / azure
    ];

    public const TEAMS_ACCENT_STYLES = [
        'sev1'     => 'attention',
        'critical' => 'attention',
        'sev2'     => 'warning',
        'high'     => 'warning',
        'sev3'     => 'warning',
        'medium'   => 'warning',
        'sev4'     => 'accent',
        'low'      => 'accent',
        'info'     => 'good',
    ];

    public const SLA_BADGES = [
        'ok'       => 'SLA OK',
        'warning'  => 'SLA AT RISK',
        'breached' => 'SLA BREACHED',
        'none'     => 'No SLA',
    ];

    private readonly SecretFilter $secretFilter;

    public function __construct(?SecretFilter $secretFilter = null)
    {
        $this->secretFilter = $secretFilter ?? new SecretFilter();
    }

    /**
     * Build a provider-specific interactive card payload.
     *
     * @param array{
     *     ticket_id: int,
     *     title: string,
     *     summary: string,
     *     severity?: string,
     *     status?: string,
     *     assignee?: string,
     *     sla_state?: string,
     *     sla_label?: string,
     *     glpi_url?: string,
     *     is_private?: bool,
     * } $card
     *
     * @return array<string, mixed>
     */
    public function build(Binding $binding, array $card): array
    {
        $isPrivate = (bool) ($card['is_private'] ?? false);
        if ($isPrivate && !$binding->allowsPrivateFollowups()) {
            throw new \DomainException('Private ticket content cannot be rendered into a public chat channel card.');
        }

        $safe = $this->sanitizeCard($card);

        return match ($binding->provider) {
            'teams'      => $this->buildTeamsAdaptiveCard($binding, $safe),
            'slack'      => $this->buildSlackBlockKit($binding, $safe),
            'mattermost' => $this->buildMattermostAttachment($binding, $safe),
            default      => throw new \InvalidArgumentException('Unsupported provider: ' . $binding->provider),
        };
    }

    /**
     * @param array{
     *     ticket_id: int,
     *     title: string,
     *     summary: string,
     *     severity: string,
     *     severity_color: string,
     *     teams_style: string,
     *     status: string,
     *     assignee: string,
     *     sla_badge: string,
     *     glpi_url: string,
     *     is_private: bool,
     *     redacted_types: list<string>,
     * } $card
     *
     * @return array<string, mixed>
     */
    public function buildTeamsAdaptiveCard(Binding $binding, array $card): array
    {
        $facts = [
            ['title' => 'Ticket', 'value' => '#' . $card['ticket_id']],
            ['title' => 'Severity', 'value' => strtoupper($card['severity'])],
            ['title' => 'Status', 'value' => $card['status']],
            ['title' => 'Assignee', 'value' => $card['assignee']],
            ['title' => 'SLA', 'value' => $card['sla_badge']],
        ];

        $actions = [
            [
                'type'  => 'Action.Submit',
                'title' => 'Acknowledge',
                'style' => 'positive',
                'data'  => [
                    'chatbridge_action' => 'acknowledge',
                    'ticket_id'         => $card['ticket_id'],
                    'itemtype'          => $binding->itemtype,
                ],
            ],
            [
                'type'  => 'Action.Submit',
                'title' => 'Claim',
                'data'  => [
                    'chatbridge_action' => 'claim',
                    'ticket_id'         => $card['ticket_id'],
                    'itemtype'          => $binding->itemtype,
                ],
            ],
        ];

        if ($card['glpi_url'] !== '') {
            $actions[] = [
                'type'  => 'Action.OpenUrl',
                'title' => 'Open in GLPI',
                'url'   => $card['glpi_url'],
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
                        'body'    => [
                            [
                                'type'  => 'Container',
                                'style' => $card['teams_style'],
                                'bleed' => true,
                                'items' => [
                                    [
                                        'type'   => 'TextBlock',
                                        'text'   => sprintf('[%s] %s', strtoupper($card['severity']), $card['title']),
                                        'weight' => 'Bolder',
                                        'size'   => 'Medium',
                                        'wrap'   => true,
                                    ],
                                ],
                            ],
                            [
                                'type' => 'TextBlock',
                                'text' => $card['summary'],
                                'wrap' => true,
                            ],
                            [
                                'type'  => 'FactSet',
                                'facts' => $facts,
                            ],
                        ],
                        'actions' => $actions,
                    ],
                ],
            ],
            'meta' => [
                'severity_color' => $card['severity_color'],
                'redacted_types' => $card['redacted_types'],
            ],
        ];
    }

    /**
     * @param array{
     *     ticket_id: int,
     *     title: string,
     *     summary: string,
     *     severity: string,
     *     severity_color: string,
     *     teams_style: string,
     *     status: string,
     *     assignee: string,
     *     sla_badge: string,
     *     glpi_url: string,
     *     is_private: bool,
     *     redacted_types: list<string>,
     * } $card
     *
     * @return array<string, mixed>
     */
    public function buildSlackBlockKit(Binding $binding, array $card): array
    {
        $actionElements = [
            [
                'type'      => 'button',
                'text'      => ['type' => 'plain_text', 'text' => 'Acknowledge'],
                'style'     => 'primary',
                'action_id' => 'chatbridge_acknowledge',
                'value'     => 'acknowledge:' . $card['ticket_id'],
            ],
            [
                'type'      => 'button',
                'text'      => ['type' => 'plain_text', 'text' => 'Claim'],
                'action_id' => 'chatbridge_claim',
                'value'     => 'claim:' . $card['ticket_id'],
            ],
        ];

        if ($card['glpi_url'] !== '') {
            $actionElements[] = [
                'type'      => 'button',
                'text'      => ['type' => 'plain_text', 'text' => 'Open in GLPI'],
                'action_id' => 'chatbridge_open_glpi',
                'url'       => $card['glpi_url'],
            ];
        }

        $blocks = [
            [
                'type' => 'header',
                'text' => [
                    'type' => 'plain_text',
                    'text' => mb_substr(sprintf('[%s] %s', strtoupper($card['severity']), $card['title']), 0, 150),
                ],
            ],
            [
                'type' => 'section',
                'text' => [
                    'type' => 'mrkdwn',
                    'text' => $card['summary'],
                ],
            ],
            [
                'type'   => 'section',
                'fields' => [
                    ['type' => 'mrkdwn', 'text' => '*Ticket:* #' . $card['ticket_id']],
                    ['type' => 'mrkdwn', 'text' => '*Status:* ' . $card['status']],
                    ['type' => 'mrkdwn', 'text' => '*Assignee:* ' . $card['assignee']],
                    ['type' => 'mrkdwn', 'text' => '*SLA:* `' . $card['sla_badge'] . '`'],
                ],
            ],
            [
                'type'     => 'actions',
                'elements' => $actionElements,
            ],
        ];

        $payload = [
            'channel'     => $binding->channelId,
            'text'        => sprintf('[%s] %s (%s)', strtoupper($card['severity']), $card['title'], $card['sla_badge']),
            'attachments' => [
                [
                    'color'  => $card['severity_color'],
                    'blocks' => $blocks,
                ],
            ],
            'meta'        => [
                'severity_color' => $card['severity_color'],
                'redacted_types' => $card['redacted_types'],
            ],
        ];

        if ($binding->threadId !== '') {
            $payload['thread_ts'] = $binding->threadId;
        }

        return $payload;
    }

    /**
     * @param array{
     *     ticket_id: int,
     *     title: string,
     *     summary: string,
     *     severity: string,
     *     severity_color: string,
     *     teams_style: string,
     *     status: string,
     *     assignee: string,
     *     sla_badge: string,
     *     glpi_url: string,
     *     is_private: bool,
     *     redacted_types: list<string>,
     * } $card
     *
     * @return array<string, mixed>
     */
    public function buildMattermostAttachment(Binding $binding, array $card): array
    {
        $actions = [
            [
                'id'          => 'acknowledge',
                'name'        => 'Acknowledge',
                'type'        => 'button',
                'style'       => 'good',
                'integration' => [
                    'context' => [
                        'chatbridge_action' => 'acknowledge',
                        'ticket_id'         => $card['ticket_id'],
                        'itemtype'          => $binding->itemtype,
                    ],
                ],
            ],
            [
                'id'          => 'claim',
                'name'        => 'Claim',
                'type'        => 'button',
                'style'       => 'primary',
                'integration' => [
                    'context' => [
                        'chatbridge_action' => 'claim',
                        'ticket_id'         => $card['ticket_id'],
                        'itemtype'          => $binding->itemtype,
                    ],
                ],
            ],
        ];

        $attachment = [
            'fallback' => sprintf('[%s] #%d %s', strtoupper($card['severity']), $card['ticket_id'], $card['title']),
            'color'    => $card['severity_color'],
            'title'    => sprintf('[%s] %s', strtoupper($card['severity']), $card['title']),
            'text'     => $card['summary'],
            'fields'   => [
                ['short' => true, 'title' => 'Ticket', 'value' => '#' . $card['ticket_id']],
                ['short' => true, 'title' => 'Status', 'value' => $card['status']],
                ['short' => true, 'title' => 'Assignee', 'value' => $card['assignee']],
                ['short' => true, 'title' => 'SLA', 'value' => $card['sla_badge']],
            ],
            'actions'  => $actions,
        ];

        if ($card['glpi_url'] !== '') {
            $attachment['title_link'] = $card['glpi_url'];
        }

        $payload = [
            'channel_id' => $binding->channelId,
            'message'    => '',
            'props'      => [
                'attachments' => [$attachment],
            ],
            'meta'       => [
                'severity_color' => $card['severity_color'],
                'redacted_types' => $card['redacted_types'],
            ],
        ];

        if ($binding->threadId !== '') {
            $payload['root_id'] = $binding->threadId;
        }

        return $payload;
    }

    /**
     * @param array{
     *     ticket_id: int,
     *     title: string,
     *     summary: string,
     *     severity?: string,
     *     status?: string,
     *     assignee?: string,
     *     sla_state?: string,
     *     sla_label?: string,
     *     glpi_url?: string,
     *     is_private?: bool,
     * } $card
     *
     * @return array{
     *     ticket_id: int,
     *     title: string,
     *     summary: string,
     *     severity: string,
     *     severity_color: string,
     *     teams_style: string,
     *     status: string,
     *     assignee: string,
     *     sla_badge: string,
     *     glpi_url: string,
     *     is_private: bool,
     *     redacted_types: list<string>,
     * }
     */
    private function sanitizeCard(array $card): array
    {
        $ticketId = max(1, (int) $card['ticket_id']);
        $severity = strtolower(trim((string) ($card['severity'] ?? 'medium')));
        if (!isset(self::SEVERITY_COLORS[$severity])) {
            $severity = 'medium';
        }

        $slaState = strtolower(trim((string) ($card['sla_state'] ?? 'none')));
        $slaBase  = self::SLA_BADGES[$slaState] ?? self::SLA_BADGES['none'];
        $slaLabel = trim((string) ($card['sla_label'] ?? ''));

        $detected = [];

        $redact = function (string $value) use (&$detected): string {
            $res = $this->secretFilter->filter($value);
            foreach ($res['detected'] as $type) {
                if (!in_array($type, $detected, true)) {
                    $detected[] = $type;
                }
            }
            return $res['text'];
        };

        $title    = $redact(trim($card['title']));
        $summary  = $redact(trim($card['summary']));
        $status   = $redact(trim((string) ($card['status'] ?? 'New')));
        $assignee = $redact(trim((string) ($card['assignee'] ?? 'Unassigned')));
        $slaText  = $slaLabel !== '' ? ($slaBase . ' (' . $redact($slaLabel) . ')') : $slaBase;
        $glpiUrl  = self::sanitizeUrl((string) ($card['glpi_url'] ?? ''));

        return [
            'ticket_id'      => $ticketId,
            'title'          => $title !== '' ? $title : ('Ticket #' . $ticketId),
            'summary'        => $summary !== '' ? $summary : 'No description provided.',
            'severity'       => $severity,
            'severity_color' => self::SEVERITY_COLORS[$severity],
            'teams_style'    => self::TEAMS_ACCENT_STYLES[$severity],
            'status'         => $status !== '' ? $status : 'New',
            'assignee'       => $assignee !== '' ? $assignee : 'Unassigned',
            'sla_badge'      => $slaText,
            'glpi_url'       => $glpiUrl,
            'is_private'     => (bool) ($card['is_private'] ?? false),
            'redacted_types' => $detected,
        ];
    }

    private static function sanitizeUrl(string $url): string
    {
        $trimmed = trim($url);
        if ($trimmed === '') {
            return '';
        }

        $scheme = strtolower((string) parse_url($trimmed, PHP_URL_SCHEME));
        if (!in_array($scheme, ['http', 'https'], true)) {
            return '';
        }

        // Strip any embedded userinfo (user:pass@host) to prevent credential leakage in links.
        if (parse_url($trimmed, PHP_URL_USER) !== null || parse_url($trimmed, PHP_URL_PASS) !== null) {
            return '';
        }

        return $trimmed;
    }
}
