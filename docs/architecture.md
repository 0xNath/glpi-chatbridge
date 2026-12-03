# Architecture

## Overview

`glpi-chatbridge` connects GLPI ITIL objects (`Ticket`, `Problem`, `Change`) to external chat threads on **Microsoft Teams**, **Mattermost**, and **Slack**.

```mermaid
flowchart LR
    T[GLPI Ticket / Problem / Change] -->|item_add / item_update| BS[BridgeService]
    BS -->|check Binding.is_private| P[Provider Adapter<br/>Slack / Mattermost / Teams]
    P -->|HTTPS webhook / Bot API| C[Chat Thread]
    C -->|Signed Webhook| W[ajax/webhook.php]
    W -->|verifySignature + replay window| IH[InboundHandler]
    IH -->|map user + check can READ/UPDATE| GLPI[ITILFollowup / TicketValidation]
    IH -->|SensitiveContentDetector| DOC[glpi-documentaliste / fallback]
    IH -->|@IA mention| HIVE[glpi-hive ai:jobs]
    GLPI -->|standard GLPI hooks| RT[glpi-realtime]
```

## Components (`plugin/src/`)

| Class | Role |
|---|---|
| `Config` | Plugin settings stored in `glpi_configs` (`plugin:chatbridge`) with secrets encrypted via `Hooks::SECURED_CONFIGS`. |
| `Binding` | Maps `(itemtype, items_id)` to `(provider, channel_id, thread_id, is_private)` with entity scoping. |
| `BridgeService` | Outbound dispatcher enforcing the **private-to-public leak boundary** and fail-open HTTP delivery. |
| `Provider\ProviderInterface` | Contract for formatting outbound cards, verifying inbound signatures/tokens + replay timestamps, and parsing inbound events. |
| `Provider\SlackProvider` | Slack Events API / Interactivity (`X-Slack-Signature` `v0=HMAC-SHA256`, `X-Slack-Request-Timestamp` ±300 s) + Block Kit payloads. |
| `Provider\MattermostProvider` | Mattermost Outgoing/Interactive webhooks (constant-time `hash_equals` token + replay window) + Markdown/Attachment payloads. |
| `Provider\TeamsProvider` | Microsoft Teams Outgoing Webhook / Bot Framework (`Authorization: HMAC <base64(HMAC-SHA256)>` + timestamp window) + Adaptive Card payloads. |
| `InboundHandler` | Verifies signature, maps chat user to GLPI user, checks ticket RBAC, runs secret/GDPR redaction, forwards `@IA` to `glpi-hive`, and handles 1-click ticket validation approvals. |
| `SecretFilter` | Bridges `GlpiPlugin\Documentaliste\SensitiveContentDetector` when installed, with a built-in fallback detector/redactor otherwise. |
