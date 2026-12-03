<?php

declare(strict_types=1);

/*
 * glpi-chatbridge — Bidirectional Teams, Mattermost & Slack bridge for GLPI 11 & 12.
 * License: GPL-3.0-or-later
 */

namespace GlpiPlugin\Chatbridge;

/**
 * Links a GLPI ITIL object (Ticket / Problem / Change) to a chat channel/thread.
 *
 * `$isPrivate` controls the privacy boundary:
 *  - `false` (public channel): private GLPI followups MUST NEVER be forwarded.
 *  - `true` (restricted technician channel): both public and private followups may be forwarded.
 */
final readonly class Binding
{
    public const ALLOWED_ITEMTYPES = ['Ticket', 'Problem', 'Change'];

    public const ALLOWED_PROVIDERS = ['slack', 'mattermost', 'teams'];

    public function __construct(
        public string $itemtype,
        public int $itemsId,
        public int $entitiesId,
        public string $provider,
        public string $channelId,
        public string $threadId,
        public bool $isPrivate = false,
    ) {
        if (!in_array($itemtype, self::ALLOWED_ITEMTYPES, true)) {
            throw new \InvalidArgumentException('Unsupported GLPI itemtype: ' . $itemtype);
        }
        if ($itemsId <= 0) {
            throw new \InvalidArgumentException('itemsId must be positive.');
        }
        if (!in_array($provider, self::ALLOWED_PROVIDERS, true)) {
            throw new \InvalidArgumentException('Unsupported chat provider: ' . $provider);
        }
        if (trim($channelId) === '') {
            throw new \InvalidArgumentException('channelId must not be empty.');
        }
    }

    public function allowsPrivateFollowups(): bool
    {
        return $this->isPrivate;
    }

    public function key(): string
    {
        return sprintf('%s:%s:%s', $this->provider, $this->channelId, $this->threadId);
    }
}
