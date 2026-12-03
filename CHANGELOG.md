# Changelog

All notable changes to this project will be documented in this file.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Initial GLPI 11 & 12 plugin skeleton (`plugin/setup.php`, `hook.php`, `front/config.php`, `ajax/webhook.php`) with fail-open bootstrap and `Hooks::SECURED_CONFIGS` secret encryption.
- Channel/thread bindings (`Binding`) and outbound dispatcher (`BridgeService`) enforcing the private-followup-never-leaks-to-public-channel invariant.
- Provider adapters (`MattermostProvider`, `SlackProvider`, `TeamsProvider`) with HMAC-SHA256 / constant-time token verification and replay-window protection.
- Inbound handler (`InboundHandler`) with chat-to-GLPI user mapping, ticket permission checks, secret/GDPR redaction (`glpi-documentaliste` + built-in fallback), `@IA` forwarding to `glpi-hive`, and 1-click ticket approval actions.
- Comprehensive PHP unit tests (`plugin/tests/*_test.php`) and CI workflow.
