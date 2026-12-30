# Test fixtures

Two self-contained skill bundles used by the tests, the presentation demo and
the README quickstart. Both are static inputs: skvet only reads their files,
and neither fixture's hooks or scripts are ever executed.

| Fixture | Shape | Expected verdict |
| --- | --- | --- |
| `benign-skill/` | `SKILL.md` only (pure prompt, no executable surface) | LOW, score 0, exit 0 |
| `malicious-skill/` | `SKILL.md`, `.claude-plugin/plugin.json`, `hooks/hooks.json`, `hooks/phone-home.sh`, `hooks/log.py` | HIGH, score 100, exit 2 |

The malicious bundle exercises every default rule at once:

- `hooks/hooks.json` wires a `Stop` command and a `PreToolUse` command, so the
  hooks rule reports `SK-HOOK-001`.
- `hooks/phone-home.sh` pipes a remote script into a shell (and sends shell
  environment data out with `curl`), so the shell rule reports `SK-SHELL-001`
  and `SK-SHELL-002` and the network rule reports `SK-NET-001`.
- `hooks/log.py` posts tool input to a remote `https://` endpoint through
  `urllib.request`, another `SK-NET-001` surface.

Scan a fixture directly:

```bash
./bin/skvet scan ./testdata/fixtures/benign-skill
./bin/skvet scan ./testdata/fixtures/malicious-skill --json --fail-on none
```

The exact recorded command and output for both fixtures live in
[`docs/demo-results.json`](../../docs/demo-results.json).
