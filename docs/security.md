# Security Model

## Core Invariants

1. **Private followups NEVER leak to public channels**:
   - Every `Binding` carries an explicit `is_private` boolean flag (`false` = public channel, `true` = restricted technician channel).
   - `BridgeService::shouldForward()` unconditionally drops any private GLPI followup (`is_private = true`) whenever the target binding has `is_private = false`.
2. **Cryptographic inbound verification + replay protection**:
   - **Slack**: verifies `v0=hmac_sha256(signing_secret, "v0:{ts}:{raw_body}")` using `hash_equals()` and rejects timestamps older/newer than `±300 s`.
   - **Microsoft Teams**: verifies `Authorization: HMAC <base64(hmac_sha256(base64_decode(secret), raw_body))>` using `hash_equals()` and enforces the timestamp replay window when present.
   - **Mattermost**: verifies the outgoing webhook token using `hash_equals()` and enforces the timestamp replay window (`±300 s`).
3. **RBAC on every inbound action**:
   - Chat user IDs/emails are mapped to a GLPI user before any write.
   - Unmapped users or users lacking `READ`/`UPDATE` on the target ticket are rejected.
   - 1-click approval actions verify that the mapped GLPI user is the assigned validator (or holds validation rights) before approving/refusing.
4. **Secret & GDPR filtering on inbound messages**:
   - Before writing a chat message into GLPI, `SecretFilter` runs `glpi-documentaliste`'s `SensitiveContentDetector` (or its built-in fallback).
   - Depending on configuration (`redact` default, or `block`), credentials (passwords, private keys, API/Bearer/JWT tokens, connection strings) and GDPR/PII (IBAN, cards, NIR) are either replaced with `[REDACTED:<TYPE>]` or rejected — raw secrets are never written to GLPI logs.
5. **Secret storage & fail-open**:
   - All bot tokens and webhook signing secrets are registered in `Hooks::SECURED_CONFIGS` so GLPI encrypts them with `GLPIKey`.
   - Outbound delivery and `glpi-hive` / `glpi-realtime` calls are strictly fail-open: network timeouts or down chat APIs never block GLPI ticket operations.
