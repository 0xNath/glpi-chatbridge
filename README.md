# glpi-chatbridge

[![CI](https://github.com/0xNath/glpi-chatbridge/actions/workflows/ci.yml/badge.svg)](https://github.com/0xNath/glpi-chatbridge/actions/workflows/ci.yml)
[![GLPI 11 | 12](https://img.shields.io/badge/GLPI-11%20%7C%2012-2f6feb)](plugin/setup.php)
[![PHP >= 8.2](https://img.shields.io/badge/PHP-%E2%89%A58.2-777bb4)](plugin/setup.php)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)](LICENSE)

Bidirectional real-time bridge plugin for **GLPI 11 & 12** connecting GLPI Tickets, Problems, and Changes to **Microsoft Teams**, **Mattermost**, and **Slack**.

## Screenshots (GLPI 12)

| Channels & Dead-Letter Queue (`front/channels.php`) | Plugin Configuration (`front/config.php`) |
|---|---|
| ![GLPI 12 Chatbridge Channels, Provider Health, Private Isolation and Dead-Letter Queue](docs/img/channels.png) | ![GLPI 12 Chatbridge plugin configuration](docs/img/config.png) |

## Key features

- **Channel & thread bindings** (`Binding`, `BridgeService`): bind any GLPI Ticket, Problem, or Change to a Teams, Mattermost, or Slack thread with a strict **public vs private** channel flag — private GLPI followups **never leak** to public channels, and every outbound message passes through secret/PII redaction.
- **Rich interactive card builders** (`CardBuilder`): builds structured, secret-redacted interactive ticket/incident cards for **Microsoft Teams (Adaptive Cards 1.4)**, **Slack (Block Kit)**, and **Mattermost (Message Attachments)** with severity color strips, assignee, SLA badge, and safe callback buttons (`Acknowledge`, `Claim`, `Open in GLPI`).
- **ACL-gated slash command router** (`SlashCommandRouter`): verifies HMAC signatures, replay timestamps, strict chat-to-GLPI user mapping (unmapped users are rejected, never elevated), and GLPI rights for:
  - `/glpi status <ticket_id>` — returns a redacted status card (requires GLPI `READ`, respects private isolation)
  - `/glpi claim <ticket_id>` — assigns the ticket to the mapped GLPI technician (requires GLPI `UPDATE`)
  - `/glpi warroom <ticket_id> <sev1|sev2>` — fail-open trigger to `glpi-warroom` (requires `incident_commander` right)
  - `/glpi vault <ticket_id>` — generates a one-time `glpi-vault` handoff link (never posts raw secrets in chat)
  - `/glpi ai <question>` — fail-open forward to `glpi-hive` with the user's GLPI ACL context
- **Dead-letter & exponential backoff delivery queue** (`DeliveryQueue`): reliable outbound dispatch with configurable max retries, exponential backoff + jitter, HTTP `429` `Retry-After` respect (delta-seconds and HTTP-date), dead-letter inspection, and manual replay.
- **Native GLPI 11/12 Tabler UI** (`front/channels.php`, `public/css/chatbridge.css`, `public/js/chatbridge.js`): Entity/Group-to-Channel routing matrix, provider health badges, dead-letter queue counter with replay action, and private-isolation indicator badge under strict CSP (zero inline scripts, styles, or event handlers).
- **Provider adapters & inbound security** (`MattermostProvider`, `SlackProvider`, `TeamsProvider`, `InboundHandler`): HMAC-SHA256 / constant-time token verification, replay-window protection, `Hooks::SECURED_CONFIGS` secret encryption, and `glpi-documentaliste` `SensitiveContentDetector` (with built-in fallback).

## Quick test

```bash
find plugin -name '*.php' -print0 | xargs -0 -n1 php -l
node --check plugin/public/js/chatbridge.js
for t in plugin/tests/*_test.php; do php "$t"; done
```

## Documentation

- [docs/architecture.md](docs/architecture.md): data flow, bindings, adapters, and fail-open design
- [docs/security.md](docs/security.md): signature verification, replay protection, privacy boundary, and secret/GDPR filtering
- [docs/integrations.md](docs/integrations.md): exact Teams, Mattermost, and Slack bot tokens, signing secrets, scopes, and companion plugins
- [docs/roadmap.md](docs/roadmap.md): planned milestones
