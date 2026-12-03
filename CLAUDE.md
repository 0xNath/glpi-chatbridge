# CLAUDE.md — glpi-chatbridge

See `AGENTS.md` for all project rules and invariants.

## Commands

```bash
find plugin -name '*.php' -print0 | xargs -0 -n1 php -l
for t in plugin/tests/*_test.php; do php "$t"; done
```
