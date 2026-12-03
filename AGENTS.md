# glpi-chatbridge: notes for coding agents

Bidirectional real-time chat bridge plugin for GLPI 11 and 12 connecting tickets, problems, and changes to **Microsoft Teams**, **Mattermost**, and **Slack**.

- Answer the maintainer in **French**; code, comments, docs, and commit messages in **English**.
- Targets: **GLPI 11.0.x (PHP >= 8.2)** and **GLPI 12.0.x (PHP >= 8.3)**. Plugin key: `chatbridge`. Namespace: `GlpiPlugin\Chatbridge`. License: `GPL-3.0-or-later`.
- `plugin/setup.php` MUST be fail-open (`try { ... } catch (\Throwable) {}`) so a misconfigured bridge never breaks GLPI.
- Store all bot tokens and webhook signing secrets in `Hooks::SECURED_CONFIGS` (encrypted with `GLPIKey`).
- Never push directly to `master` on PRs; verify `php -l` on all PHP files and run every `plugin/tests/*_test.php` before finishing.
- Security invariants:
  - Private GLPI followups MUST NEVER be forwarded to a public chat channel.
  - Every inbound webhook MUST verify cryptographic signatures / constant-time tokens AND replay timestamp windows before touching GLPI.
  - Every inbound message MUST pass through `SensitiveContentDetector` (`glpi-documentaliste` when installed, built-in fallback otherwise) before writing to GLPI.
