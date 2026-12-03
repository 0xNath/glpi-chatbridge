<?php

declare(strict_types=1);

/*
 * glpi-chatbridge — Bidirectional Teams, Mattermost & Slack bridge for GLPI 11 & 12.
 * License: GPL-3.0-or-later
 */

namespace GlpiPlugin\Chatbridge\Provider;

use GlpiPlugin\Chatbridge\Binding;

interface ProviderInterface
{
    public function getName(): string;

    /**
     * Verify cryptographic signature / token AND replay timestamp window on an inbound webhook.
     *
     * @param array<string, string> $headers lowercased HTTP header names => values
     */
    public function verifyInbound(string $rawBody, array $headers, ?int $now = null): bool;

    /**
     * Parse an already-verified inbound webhook payload into a normalized event array.
     *
     * @return array{
     *     type: 'message'|'approval'|'challenge'|'ignore',
     *     channel_id: string,
     *     thread_id: string,
     *     chat_user: string,
     *     text: string,
     *     approval_action?: 'approve'|'refuse',
     *     validation_id?: int,
     *     challenge?: string,
     * }
     */
    public function parseInbound(string $rawBody): array;

    /**
     * Build a provider-specific outbound payload for a GLPI ticket update or followup.
     *
     * @param array{
     *     title: string,
     *     body: string,
     *     author: string,
     *     url?: string,
     *     is_private?: bool,
     *     validation_id?: int,
     * } $message
     *
     * @return array<string, mixed>
     */
    public function formatOutbound(Binding $binding, array $message): array;
}
