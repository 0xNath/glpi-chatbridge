# Changelog

All notable changes to this project will be documented in this file.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.2.0] - 2026-12-04

### Added

- Rich interactive card builders (`CardBuilder`) for Microsoft Teams (Adaptive Cards 1.4), Slack (Block Kit), and Mattermost (Message Attachments) with severity color strips, assignee, SLA badges, safe callback actions (`Acknowledge`, `Claim`, `Open in GLPI`), mandatory secret/PII redaction, and private-to-public isolation enforcement.
- ACL-gated slash command router (`SlashCommandRouter`) supporting `/glpi status <ticket_id>`, `/glpi claim <ticket_id>`, `/glpi warroom <ticket_id> <sev1|sev2>` (fail-open `glpi-warroom`), `/glpi vault <ticket_id>` (one-time `glpi-vault` handoff link, never raw secrets), and `/glpi ai <question>` (fail-open `glpi-hive` with GLPI ACL context), enforcing HMAC + replay verification and strict chat-to-GLPI user mapping.
- Dead-letter and exponential backoff delivery queue (`DeliveryQueue`) with configurable max retries, exponential backoff + jitter, HTTP `429` `Retry-After` respect, dead-letter inspection, and manual replay (`glpi_plugin_chatbridge_queue` table added in `plugin/hook.php`).
- Native GLPI 11/12 Tabler Channel Mapping & Queue UI (`front/channels.php`, `public/css/chatbridge.css`, `public/js/chatbridge.js`) with provider health badges, Entity/Group-to-Channel routing matrix, dead-letter counter + replay controls, and private-isolation indicator badge under strict CSP (zero inline scripts/styles/handlers).
- Unit test suites `plugin/tests/card_builder_test.php`, `plugin/tests/slash_command_router_test.php`, and `plugin/tests/delivery_queue_test.php`.

### Changed

- Enforced mandatory outbound secret/PII redaction in `BridgeService::forward()` via `SecretFilter`.
- Bumped plugin version to `0.2.0`.

## [0.1.0] - 2026-04-20

### Added

- Initial GLPI 11 & 12 plugin skeleton (`plugin/setup.php`, `hook.php`, `front/config.php`, `ajax/webhook.php`) with fail-open bootstrap and `Hooks::SECURED_CONFIGS` secret encryption.
- Channel/thread bindings (`Binding`) and outbound dispatcher (`BridgeService`) enforcing the private-followup-never-leaks-to-public-channel invariant.
- Provider adapters (`MattermostProvider`, `SlackProvider`, `TeamsProvider`) with HMAC-SHA256 / constant-time token verification and replay-window protection.
- Inbound handler (`InboundHandler`) with chat-to-GLPI user mapping, ticket permission checks, secret/GDPR redaction (`glpi-documentaliste` + built-in fallback), `@IA` forwarding to `glpi-hive`, and 1-click ticket approval actions.
- Comprehensive PHP unit tests (`plugin/tests/*_test.php`) and CI workflow.
