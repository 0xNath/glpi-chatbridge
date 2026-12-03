# Roadmap

## ✅ Milestone 1: Core Bridge & Security (done)

- GLPI 11 & 12 fail-open plugin (`setup.php`, `hook.php`, `front/config.php`, `ajax/webhook.php`) with `Hooks::SECURED_CONFIGS`
- `Binding` & `BridgeService` with strict public/private channel isolation (private followups never leak to public channels)
- Signed adapters for **Slack**, **Mattermost**, and **Microsoft Teams** with replay-window protection
- `InboundHandler`: user mapping, ticket RBAC, `glpi-documentaliste` secret/GDPR redaction (with fallback), `@IA` forwarding to `glpi-hive`, and 1-click ticket validation approval actions
- PHP unit tests and GitHub Actions CI

## Milestone 2: Attachment Sync & Slash Commands

- Optional attachment bridging (filtered through `glpi-documentaliste` before upload)
- `/glpi create` and `/glpi status <id>` slash commands for Slack, Mattermost, and Teams
- Automatic thread creation when a Major Incident is opened in `glpi-warroom`

## Milestone 3: Async Outbound Queue

- Dedicated GLPI automatic action / Valkey worker for outbound webhook retries with exponential backoff and dead-letter queue
