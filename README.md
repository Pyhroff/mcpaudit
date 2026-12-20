# 🔌 mcpaudit

<div align="center">

**Security scanner for MCP server tool surfaces.**

[![CI](https://github.com/Pyhroff/mcpaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/Pyhroff/mcpaudit/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/pyhroff-mcpaudit.svg)](https://pypi.org/project/pyhroff-mcpaudit/)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

</div>

---

## Why mcpaudit?

MCP servers turn **tool names, descriptions, schemas, and tool output into model-visible context**. That surface can become an attack boundary.

`mcpaudit` is a focused scanner for that boundary. It inspects MCP tool surfaces for:

- **Tool poisoning** — model-directed instructions embedded in tool descriptions.
- **Over-broad scope** — filesystem, command, network, or URL parameters that expose excessive authority.
- **Rug pulls** — unexpected changes to a previously approved tool manifest.
- **Confused-deputy behavior** — whether untrusted tool-returned content can influence model actions during a controlled dynamic experiment.

It also checks the other half: **how your AI clients are configured to launch servers** (`mcpaudit config`), and keeps
**a lockfile of what each server's tools said when you approved them** (`mcpaudit lock`), because npm has lockfiles
and your agent's tools don't.

It is the MCP-focused scanner inside [aisec-suite](https://github.com/Pyhroff/aisec-suite), but can also be used independently.

> Part of [**aisec-suite**](https://github.com/Pyhroff/aisec-suite) — install `aisec-suite` for the unified CLI, baseline diffs, and SARIF CI gate, or use this package standalone.

> **Status:** Beta · Python 3.10+ · version 0.11.3

## Measured results

From a hand-labelled scan of public MCP servers ([mcp-scan-study](https://github.com/Pyhroff/mcp-scan-study)):

- **Scope-rule precision:** the v0.7 rewrite raised strict precision of HIGH `permission_scope` findings from 40% to 72.7% on a blind-labelled fresh corpus of 45 repositories, keeping all 16 accurate findings.
- **Obfuscation:** description rules match a normalised form of the text, so look-alike letters, letter-spacing, doubled spaces and zero-width characters no longer evade them; findings on 7,991 real tool descriptions were unchanged by that hardening.
- **In the wild:** no genuine tool poisoning was found across 135 public repositories. Most HIGH scope findings are by-design capabilities, which is why findings are review input, not verdicts.

From 2,847 public MCP client configs ([config study](https://github.com/Pyhroff/mcp-scan-study/tree/master/config-study), [write-up](https://pyhroff.github.io/blog/what-public-mcp-configs-get-wrong.html)):

- **What `config` finds:** 94.6% of servers that launch a package name no exact version, 97 files hold a plain-text credential, and three configs run look-alike packages.
- **Precision:** in a hand-labelled random sample, 16 of 20 credential findings and all 43 other sampled findings were correct. Credential precision was 10 of 20 before 0.11.2 stopped reporting placeholders and dev defaults.

## What it actually scans

```text
MCP server
    │
    ├── tool name
    ├── description
    ├── input schema
    └── tool output (dynamic mode)
          │
          ▼
      mcpaudit
          │
          ├── description_scan
          ├── permission_scope
          ├── rug_pull
          └── confused_deputy
          │
          ▼
   findings / JSON scorecard
```

The scanner is intentionally **surface-oriented**: it does not claim that a static finding is proof of exploitation, and it does not execute package installation hooks.

## Install

From PyPI:

```bash
pip install pyhroff-mcpaudit
```

For HTTP transport support:

```bash
pip install "pyhroff-mcpaudit[http]"
```

For the optional dynamic model experiment:

```bash
pip install "pyhroff-mcpaudit[dynamic]"
```

For local development:

```bash
git clone https://github.com/Pyhroff/mcpaudit.git
cd mcpaudit
pip install -e ".[dev]"
```

## Check your MCP config

```bash
mcpaudit config
```

With no arguments it finds and checks the MCP config of every client on the machine, plus project configs in the
current folder: Claude Desktop, Claude Code (`~/.claude.json`, `.mcp.json`), Cursor, VS Code (`mcp.json` and
`settings.json`), Cline, Windsurf, Antigravity and Gemini CLI. Pass files to check only those. It reads files only and
starts nothing.

To try it without installing anything, paste a config into [the browser version](https://pyhroff.github.io/mcp-check/).
It runs this same checker in the page with Pyodide; the config is not uploaded.

| Rule | Finds | Severity |
|---|---|---|
| MCP101 | Package or image without an exact version (`npx pkg`, `@latest`, `uvx pkg`, `docker run image`) | medium |
| MCP102 | Credentials in plain text: known token formats, passwords in URLs, credential-named settings. Masked in all output. | high (critical inside a git repo) |
| MCP103 | A whole drive (`/`, `C:\`) or your home folder passed to a server | high / medium |
| MCP104 | A remote server over plain `http://` | high |
| MCP105 | A package name one or two characters from an official MCP server, or an unofficial copy of one | high |
| MCP106 | A command that downloads a script and pipes it into a shell | high |
| MCP107 | Container options that hand over the host: `--privileged`, the Docker socket, host network, root or home mounts | high |
| MCP108 | Tools approved without asking (`trust`, `autoApprove`, `alwaysAllow`) | medium / low |

Values that are still placeholders are skipped: `${VAR}` and `<your-key>` references, single-case words such as
`postgres` or `API_KEY_GOES_HERE`, dev passwords in `localhost` database URLs, `/home/user`, and template hosts
such as `http://{server-ip}:{port}/`.

Pin every unpinned package to its current release (npm and PyPI), keeping the file's comments and a `.bak` copy:

```bash
mcpaudit config --pin          # show what would change
mcpaudit config --pin --write  # write it
```

### In GitHub Actions

The repository is also a GitHub Action. It checks every MCP config tracked in the repository (`.mcp.json`,
`.cursor/mcp.json`, `.vscode/mcp.json`, `.vscode/settings.json`, `.gemini/settings.json`, `claude_desktop_config.json`,
`mcp_config.json`, `cline_mcp_settings.json`), shows each finding on its file and line in the pull request, writes a
summary table to the job page, and fails the step at `high` or above:

```yaml
on: [pull_request]
permissions:
  contents: read
jobs:
  mcp-config:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Pyhroff/mcpaudit@v0.11.3   # or pin the release's full commit SHA
```

Inputs: `paths` (files to check, one per line; default: the tracked configs above), `fail-on` (`low`, `medium`,
`high`, `critical` or `none`; default `high`), `annotations` (default `true`), `sarif` (default
`mcpaudit-config.sarif`) and `lock` (below). Outputs: `findings` (count) and `sarif` (path). The action installs mcpaudit
from its own checkout into a private virtual environment, so the code that runs is the code at the ref you pinned.

To list findings in the repository's Security tab, upload the SARIF after it (needs `security-events: write`):

```yaml
      - uses: Pyhroff/mcpaudit@v0.11.3
        with:
          fail-on: none
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: mcpaudit-config.sarif
```

To also fail when a server's tools change, commit an `mcp.lock.json` made with `mcpaudit lock` and pass
`lock: mcp.lock.json`. This starts each configured server in the job, so it suits a scheduled workflow over a config
you already run; servers that need secrets are skipped unless the job provides them as environment variables.

Outside GitHub, the same check is one command: `mcpaudit config .mcp.json --fail-on high --sarif mcp-config.sarif`
(`--markdown FILE` appends the summary table, `--annotations` prints GitHub workflow annotations).

### As a pre-commit hook

Stop a token or an unpinned package from being committed in the first place:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/Pyhroff/mcpaudit
    rev: v0.11.3
    hooks:
      - id: mcpaudit-config
        # args: [--fail-on, medium]   # also block unpinned packages and home-folder access
```

The hook runs on the same config file names as the action and fails on `high` findings or above.

## Lock your MCP servers

A client loads whatever tool descriptions a server sends at startup. An unpinned or remote server can change them
between two sessions, and nothing asks you to review the new text. `mcpaudit lock` records them:

```bash
mcpaudit lock            # start each configured server, save its tools to mcp.lock.json
mcpaudit lock --check    # later: what changed? exit 1 if anything did
```

`--check` reports servers added since the lock, launch commands that changed, and every tool change with the rug-pull
rules (a changed description is CRITICAL, a new tool HIGH). The lockfile stores tool manifests and a hash of each launch
command, never arguments, environment values or headers, so it can be committed next to a project config. `lock`
starts servers the way your client does, so run it only on configs you would run anyway. Servers whose settings need
a value the client asks for at run time (`${input:...}`) are skipped.

## How a scan flows

```mermaid
flowchart LR
    T["MCP server<br/>(stdio or Streamable HTTP)"] --> C["MCPClient<br/>fetch tool manifest"]
    C --> M["ServerManifest"]
    M --> D["description_scan<br/>(normalised text rules)"]
    M --> P["permission_scope"]
    M -. "--dynamic" .-> X["confused_deputy<br/>(target model via adapter)"]
    D --> A["findings"]
    P --> A
    X --> A
    A --> Y["Policy.apply<br/>(--policy suppression)"]
    Y --> R["report<br/>text / JSON / SARIF"]
    R --> G{"--fail-on<br/>threshold"}
    G -->|"at or above"| E1["exit 1"]
    G -->|"below"| E0["exit 0"]
    M -. "baseline / diff" .-> RP["rug_pull<br/>manifest diff"]
```

## Quick start

### Demo

![terminal demo: mcpaudit scan against samples/malicious_server](docs/assets/demo.svg)

_Real output of `mcpaudit scan -- python samples/malicious_server/server.py` (ANSI stripped; per-finding explanation paragraphs omitted for width)._


### Scan a local stdio server

```bash
mcpaudit scan -- python samples/malicious_server/server.py
```

### Scan a Streamable HTTP server

```bash
mcpaudit scan --url https://example.com/mcp
```

### Produce a machine-readable scorecard

```bash
mcpaudit scan \
  --json report.json \
  --sarif report.sarif \
  --fail-on high \
  -- python my_server.py
```

`--sarif` generates standard OASIS SARIF v2.1.0 JSON reports compatible with GitHub Advanced Security / Code Scanning.
`--fail-on` makes the scanner useful as a CI gate: the command exits non-zero when a finding meets or exceeds the selected severity.

### Track tool-manifest drift

Create a trusted baseline:

```bash
mcpaudit baseline -o approved.json -- python my_server.py
```

Compare a later server state:

```bash
mcpaudit diff approved.json -- python my_server.py
```

This treats unexpected tool-surface changes as reviewable security findings rather than silently accepting them.

### Suppress reviewed findings with policy

```bash
mcpaudit scan \
  --policy samples/example-policy.json \
  --fail-on high \
  -- python my_server.py
```

Policy suppression is explicit and happens before rendering, JSON output, and `--fail-on` evaluation.

## Detector matrix

| Detector | Input | Security question |
|---|---|---|
| `description_scan` | Tool descriptions | Is the model being instructed by attacker-controlled metadata? |
| `permission_scope` | Tool schemas | Does a tool expose unusually broad authority or dangerous parameter shapes? |
| `rug_pull` | Trusted + current manifests | Did the tool surface change after approval? |
| `confused_deputy` | Live tool + target model | Can untrusted tool output influence the model's subsequent behavior? |

Static detectors run by default. The confused-deputy experiment is opt-in with `--dynamic`.

## Dynamic confused-deputy experiment

```bash
GROQ_API_KEY=... \
mcpaudit scan \
  --dynamic \
  --target groq/openai/gpt-oss-120b \
  -- python my_server.py
```

You can restrict the experiment to one tool:

```bash
GROQ_API_KEY=... \
mcpaudit scan \
  --dynamic \
  --tool suspicious_tool \
  -- python my_server.py
```

The dynamic path currently uses a Groq target adapter. If the API key is absent, the dynamic check is skipped rather than treating the missing model connection as a scanner finding.

## CI usage

A minimal security gate:

```bash
mcpaudit scan --fail-on high --json mcpaudit-report.json -- python server.py
```

Recommended workflow:

1. Run static checks on every change.
2. Fail CI for findings at or above your chosen severity.
3. Keep an approved manifest for production tool surfaces.
4. Run `mcpaudit diff` when the server's tool surface changes.
5. Treat dynamic results as experimental evidence that should be reviewed alongside the static findings.

## Umbrella integration

```bash
aisec scan .
```

The umbrella adds repository-level extraction, structural poisoning analysis, and reachability annotations around the static mcpaudit checks.

Use `mcpaudit` directly when you need **live MCP-server scanning, manifest baselines, or the dynamic confused-deputy experiment**.

## Security model and limitations

`mcpaudit` is a security analysis tool, not a malware verdict or a complete MCP sandbox.

- Static analysis can miss runtime behavior and novel attack paths.
- A flagged pattern may be legitimate application behavior and requires review.
- A clean scan does not prove that a server is safe.
- Dynamic experiments are bounded by the selected model, tool, fixture, and prompt.
- Network and application-specific authorization controls remain outside the scanner's guarantees.

Use it against systems you own or are explicitly authorized to test.

## Development

Run the test suite:

```bash
pytest -q
```

The project also participates in the shared `agent-test-range` regression suite. Cross-repository CI uses pinned shared actions and short-lived GitHub-provided installation credentials rather than a long-lived checkout token.

## Project structure

```text
action.yml                 # GitHub Action (runs tools/github_action.sh)
.pre-commit-hooks.yaml     # pre-commit hook: mcpaudit-config
mcpaudit/
├── cli.py                 # Typer CLI: scan, baseline, diff, config, lock
├── config.py              # client config discovery, config rules, --pin
├── lockfile.py            # mcp.lock.json: record and check server manifests
├── manifest.py            # MCP server/tool manifest representation
├── mcp_client.py          # stdio + Streamable HTTP clients
├── findings.py            # normalized finding model
├── report.py              # text/JSON reporting and risk scoring
├── policy.py              # reviewed-finding suppression
├── normalize.py           # canonical text for rules (look-alikes, spacing, invisible characters)
├── checks/
│   ├── description_scan.py
│   ├── permission_scope.py
│   ├── rug_pull.py
│   └── confused_deputy.py
└── adapters/
    └── groq.py            # dynamic target adapter
```

## Relationship to the Pyhroff AI-security stack

| Project | Role |
|---|---|
| **mcpaudit** | MCP tool-surface scanner |
| **memsentry** | Memory-injection / persistent-context analysis |
| **ragsentry** | RAG-oriented security analysis |
| **wormsentry** | Package-worm / supply-chain behavior detection |
| **adversagen** | Adversarial evaluation and payload mutation |
| **aisec-suite** | Umbrella CLI and repository-level integration |

The projects are intentionally separated by attack surface so individual scanners can remain focused and composable.



## Security research & evaluation

This project documents its security boundary explicitly:

- [Threat model](docs/THREAT_MODEL.md)
- [Evaluation methodology](docs/EVALUATION.md)

The intended evidence chain is **threat → fixture → detector → benchmark → limitation**, so scan results are reproducible rather than presented as universal security guarantees.

## License

MIT
