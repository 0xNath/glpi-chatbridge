# glpi-chatbridge

[![CI](https://github.com/0xNath/glpi-chatbridge/actions/workflows/ci.yml/badge.svg)](https://github.com/0xNath/glpi-chatbridge/actions/workflows/ci.yml)
[![GLPI 11 | 12](https://img.shields.io/badge/GLPI-11%20%7C%2012-2f6feb)](plugin/setup.php)
[![PHP >= 8.2](https://img.shields.io/badge/PHP-%E2%89%A58.2-777bb4)](plugin/setup.php)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)](LICENSE)

Bidirectional real-time bridge plugin for **GLPI 11 & 12** connecting GLPI Tickets, Problems, and Changes to **Microsoft Teams**, **Mattermost**, and **Slack**.

| | |
|---|---|
| ![Interactive Teams/Slack ticket card with 1-click GLPI approval and @IA forwarding](docs/img/chat-ticket-card.png) | ![GLPI ticket timeline bound to chat with inbound secret redaction via glpi-documentaliste](docs/img/glpi-timeline-bridge.png) |

## Key features

- **Channel & thread bindings** (`Binding`, `BridgeService`): bind any GLPI Ticket, Problem, or Change to a Teams, Mattermost, or Slack thread with a strict **public vs private** channel flag — private GLPI followups **never leak** to public channels.
- **Provider adapters** (`MattermostProvider`, `SlackProvider`, `TeamsProvider`): signed outbound payloads + cryptographic inbound webhook verification (HMAC-SHA256 for Slack & Teams, constant-time token verification for Mattermost) with replay-window protection.
- **Inbound security & RBAC** (`InboundHandler`, `ajax/webhook.php`): maps chat users to GLPI users, enforces ticket `can(READ)` / `can(UPDATE)` before creating followups, and runs `glpi-documentaliste` `SensitiveContentDetector` (with built-in fallback) to block or redact credentials and GDPR/PII coming from chat.
- **Ecosystem integrations**:
  - **`@IA` forwarding** to `glpi-hive` (`ai:jobs`) directly from chat threads.
  - **1-click GLPI approval actions** from interactive chat cards (validating user rights before applying).
  - **Fail-open `glpi-realtime` live updates** via standard GLPI hooks.

## Quick test

```bash
find plugin -name '*.php' -print0 | xargs -0 -n1 php -l
for t in plugin/tests/*_test.php; do php "$t"; done
```

## Documentation

- [docs/architecture.md](docs/architecture.md): data flow, bindings, adapters, and fail-open design
- [docs/security.md](docs/security.md): signature verification, replay protection, privacy boundary, and secret/GDPR filtering
- [docs/integrations.md](docs/integrations.md): exact Teams, Mattermost, and Slack bot tokens, signing secrets, scopes, and companion plugins
- [docs/roadmap.md](docs/roadmap.md): planned milestones
