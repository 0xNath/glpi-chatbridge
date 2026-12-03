<?php

declare(strict_types=1);

/*
 * glpi-chatbridge — Bidirectional Teams, Mattermost & Slack bridge for GLPI 11 & 12.
 * License: GPL-3.0-or-later
 */

namespace GlpiPlugin\Chatbridge;

use GlpiPlugin\Chatbridge\Provider\ProviderInterface;

/**
 * Outbound bridge dispatcher with strict public/private channel isolation and fail-open delivery.
 */
final class BridgeService
{
    /** @var array<string, ProviderInterface> */
    private array $providers = [];

    /** @var callable(string, array<string, mixed>): bool */
    private $transport;

    /**
     * @param list<ProviderInterface>                             $providers
     * @param null|callable(string, array<string, mixed>): bool   $transport
     */
    public function __construct(array $providers, ?callable $transport = null)
    {
        foreach ($providers as $provider) {
            $this->providers[$provider->getName()] = $provider;
        }

        $this->transport = $transport ?? static fn(string $providerName, array $payload): bool => false;
    }

    /**
     * Security invariant: private GLPI followups MUST NEVER be forwarded to a public chat channel.
     */
    public function shouldForward(Binding $binding, bool $isPrivateFollowup): bool
    {
        if ($isPrivateFollowup && !$binding->allowsPrivateFollowups()) {
            return false;
        }

        return isset($this->providers[$binding->provider]);
    }

    /**
     * Forward a GLPI followup or update to a bound chat thread.
     * Strictly fail-open: transport exceptions return `false` and never bubble into GLPI hooks.
     *
     * @param array{
     *     title: string,
     *     body: string,
     *     author: string,
     *     url?: string,
     *     is_private?: bool,
     *     validation_id?: int,
     * } $message
     */
    public function forward(Binding $binding, array $message): bool
    {
        $isPrivate = (bool) ($message['is_private'] ?? false);
        if (!$this->shouldForward($binding, $isPrivate)) {
            return false;
        }

        $provider = $this->providers[$binding->provider];
        $payload  = $provider->formatOutbound($binding, $message);

        try {
            return (bool) ($this->transport)($binding->provider, $payload);
        } catch (\Throwable) {
            // Fail-open: never break GLPI ticket save if chat provider is unreachable.
            return false;
        }
    }

    public function getProvider(string $name): ?ProviderInterface
    {
        return $this->providers[$name] ?? null;
    }
}
