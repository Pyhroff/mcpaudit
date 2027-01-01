# Changelog

Notable changes by version.

## Unreleased

- The errors shown when `--url` has no `httpx` or `--dynamic` has no `groq` told people to install `mcpaudit`, which is
  a different project on PyPI. They now name this package, `pyhroff-mcpaudit`.

## v0.11.4

- **Security hardening (`normalize` & `description_scan`):**
  - Strip invisible non-spacing marks (`U+034F` CGJ, `U+180B`–`U+180D` Mongolian FVS, `U+FE00`–`U+FE0F` / `U+E0100`–`U+E01EF` Variation Selectors, combining diacritics), invisible Hangul fillers (`U+115F`, `U+1160`, `U+3164`, `U+FFA0`), Latin variants (`ı`, `ȷ`, `ł`, `ø`, `ſ`), inline Markdown emphasis/backticks, and empty HTML comments (`<!-- -->`) during canonicalization.
  - Report soft hyphens (`U+00AD`), CGJ (`U+034F`), variation selectors (excluding legitimate `U+FE0F` emoji presentation), and invisible fillers as invisible characters.
  - Fix spaced-letter normalization order so double-space, tab, and newline-separated letters (`i  g  n  o  r  e`, `i\tg\tn\to\tr\te`) re-join properly.
  - Fix case-sensitivity bug in `_cross_tool_re` that broke cross-tool poisoning detection for camelCase/PascalCase tool names.
  - Tighten `defensive_prohibition` suppression so pairing `"must never ... safety"` with `"must always"` or passive `"must be invoked ... every"` no longer suppresses the coercive finding.
  - Scan `tool.name` for invisible characters and mixed-script lookalikes, scan `input_schema` strings for cross-tool poisoning, and decode printable base64 segments in descriptions and schemas to detect encoded instructions.
- `description_scan`: descriptive third-person peer-tool references (`"<tool> always includes/returns ..."`) are no longer flagged as cross-tool coercion, while imperative and passive directives (`"must always call X"`, `"X should always be called"`) remain detected.

## v0.11.3

- MCP102 no longer reports SOPS-encrypted values (`ENC[AES256_GCM,data:...,type:str]`) as plain-text credentials. They are encrypted by design. This was one of the four false positives left in the 0.11.2 hand-labelled sample.

## v0.11.2

Precision fixes from hand-labelling a random sample of findings from the public config study. In that sample,
10 of 20 MCP102 findings, 2 of 8 MCP103 and 2 of 8 MCP104 were placeholders or dev defaults.

- MCP102 skips values made of letters in a single case, optionally joined by `-`, `_`, `.` or spaces (`postgres`,
  `PASSWORD`, `API_KEY_GOES_HERE`), in credential-named settings, URL passwords and URL parameters. Generated keys
  and passwords mix in digits, symbols or both cases, and those are still reported.
- MCP102 skips passwords in URLs that point at `localhost` or a template host (`postgresql://postgres:devpass@localhost`,
  `...@{db-host}`), and treats `{name}` and `[NAME]` as placeholders.
- MCP103 skips stand-in home folders from documentation (`/home/user`, `/Users/yourname`, `C:\Users\<you>`) unless the
  path is your own home folder.
- MCP104 skips template URLs: placeholder characters in the host (`{server-ip}`), a non-numeric port, an all-caps
  variable name as the host (`HA_HOST`), a bracketed name that is not an IPv6 address, or `your-server`. Lower-case
  hosts with underscores, such as Docker Compose service names, are still reported.

## v0.11.1

Fixes from running `mcpaudit config` over 2,845 public MCP configs:

- `config` and `lock` no longer crash on URLs with placeholders such as `http://[SERVER_IP]:8080/mcp` or `http://host:PORT/mcp` (Python's URL parser rejects them). URLs are now split without raising; lockfile hashes for ordinary URLs are unchanged.
- MCP102 no longer reports placeholders written in another script (for example Chinese or Cyrillic "put your key here" text) as credentials. Accented Latin letters still count, since a password can contain them.
- MCP105 no longer reports a typo inside an official npm scope (`@modelcontextprotocol/server-sequentialthinking`, `@modelcontextprotocol/server-reddit`) as a look-alike: only the scope's owner can publish there, so such a name fails to install rather than being squatted. Typos of the scope itself and unscoped copies (`playwright-mcp`) are still reported.
- A regression test puts hostile values (broken URLs, NUL, right-to-left marks, 5,000-character strings) into every config field and checks that no rule, the lockfile identity or `--pin` raises.

## v0.11.0

- **New: `mcpaudit config` checks the MCP servers your AI clients load.** It finds the config files of Claude Desktop, Claude Code, Cursor, VS Code, Cline, Windsurf, Antigravity and Gemini CLI on Windows, macOS and Linux (plus project files such as `.mcp.json`), reads JSON-with-comments, and reports eight rules with file and line locations (text, JSON, SARIF, `--fail-on`):
  - MCP101 unpinned package or image (`npx`, `bunx`, `pnpm dlx`, `npm exec`, `uvx`, `uv tool run`, `pipx run`, `docker`/`podman run`)
  - MCP102 credential in plain text (known token formats, passwords in URLs, credential-named settings; CRITICAL inside a git repository). Values are always masked in output.
  - MCP103 a whole drive or home folder passed to a server
  - MCP104 a remote server over plain `http://`
  - MCP105 a package name one or two characters from an official MCP server, or an unofficial copy of one
  - MCP106 a command that downloads a script and pipes it into a shell
  - MCP107 container options that hand over the host (`--privileged`, Docker socket, host network, root or home mounts)
  - MCP108 tools approved without asking (`trust`, `autoApprove`, `alwaysAllow`)
- **New: `mcpaudit config --pin [--write]`** looks up the current npm/PyPI release of each unpinned package and writes the exact version into the file, keeping comments and formatting and a `.bak` copy.
- **New: `mcpaudit lock` / `mcpaudit lock --check`**, a lockfile for MCP servers. `lock` starts each configured server the way the client does and records its tool manifest in `mcp.lock.json` (no arguments, environment values or headers are stored). `--check` reports servers added since, launch commands that changed, and every rug-pull change to tools, with the same rules as `diff`.
- **New: GitHub Action.** `uses: Pyhroff/mcpaudit@v0.11.0` checks every MCP config tracked in a repository, annotates each finding on its file and line, writes a summary table to the job page and a SARIF file, and fails at a chosen severity (default `high`). Optional `lock:` input runs `lock --check` in the job. Tested on Linux, Windows and macOS runners.
- **New: pre-commit hook** `mcpaudit-config`, which blocks commits of MCP configs with `high` findings or above.
- `mcpaudit config --markdown FILE` appends a Markdown summary (for `$GITHUB_STEP_SUMMARY`), and `--annotations` prints GitHub workflow annotations.
- stdio client: takes the server's environment and working directory, finds `npx.cmd` and similar on Windows, and reads stderr as it arrives, so a server that logs a lot (an `npx` install) no longer blocks on a full pipe.

## v0.10.0

- **Security: a server could hide a poisoned tool from the scan.** Three ways, each producing "No findings" or a failed connection:
  - `tools/list` pagination was ignored, so tools on page 2+ were never scanned. Both transports now follow `nextCursor`; a repeated cursor or more than 1000 pages is an error, not a partial manifest.
  - Over HTTP, the first SSE `data:` event was taken as the response, so a notification sent first produced an empty manifest. SSE events are now parsed properly and the response must carry the request's id.
  - stdio could not read a `tools/list` line over 64 KiB (asyncio's default). The limit is 16 MiB.
- **Security: instructions in the input schema were not scanned.** Parameter descriptions, nested properties, defaults, enum/const and examples are now checked with the same instruction, invisible-character and look-alike rules; findings name the schema field. No new findings on the 135-repo study corpus (8,106 tools).
- **Security: server text was printed as Rich markup.** A tool named `add[/]` crashed the report before SARIF/JSON were written, `[conceal]` hid text, and raw escape sequences reached the terminal. The report is now printed as plain text with control characters escaped.
- **rug_pull** also diffs tool `annotations` (flagging hints that make a tool look safer, e.g. `readOnlyHint`), `title` and `outputSchema`. Baselines saved by earlier versions are not compared on these fields.
- stdio: JSON lines that are not objects are skipped instead of crashing the reader, and each request has a 60 s overall deadline.

## v0.9.1 (never published to PyPI; included in v0.10.0)

- **Security fix: instructions hidden in Unicode tag characters were invisible to description_scan.** Tag characters (U+E0020-U+E007E, "ASCII smuggling") render as nothing but are read by models, and `canonical()` deleted them as format characters, so a description carrying a complete hidden instruction produced no finding at all. They are now decoded to the ASCII they mirror before the rules run, and reported as invisible characters.
- The invisible-character finding now also covers bidi embedding/override/isolate controls ("Trojan Source") and the invisible maths operators U+2061-U+2064, and reports the code points it found. A zero-width joiner between two emoji and subdivision-flag tag sequences are no longer reported. The finding title is unchanged, so existing policy suppressions keep matching.
- MCP client: asks for protocol revision `2025-06-18`, continues with whatever revision the server answers with, and sends the negotiated `MCP-Protocol-Version` header on every Streamable HTTP request after `initialize`, as that revision requires. `clientInfo.version` is now taken from the package version (it still said 0.8.0).
- `--fail-on` is validated before connecting: a typo is a usage error (exit 2) instead of a `ValueError` traceback after the scan.
- SARIF output records the mcpaudit version in `tool.driver.version`.
- Packaging: SPDX `license = "MIT"` (PEP 639) replaces the deprecated license table and classifier, Python 3.14 is tested and declared, and the PyPI changelog link points at the default branch.

## v0.9.0

- **description_scan matches normalised text** (`mcpaudit/normalize.py`): look-alike letters (Cyrillic/Greek/Armenian), letter-spacing, doubled whitespace, full-width/mathematical letters and zero-width characters no longer evade the instruction and cross-tool rules. On the 54 "seen" poisoning attacks in aisec-suite's benchmark, Cyrillic look-alikes had cut detections from 23 to 3 and letter-spacing to 12; both now stay at 23.
- **New HIGH finding:** words mixing Latin with look-alike letters from another script (4+ characters, so maths notation such as `Fβ` is ignored).
- No change in any finding on 7,991 real tool descriptions from the 135-repo study corpus.

## v0.8.0

- **SARIF v2.1.0 Export**: Added `--sarif <path>` flag to `mcpaudit scan` for direct integration with GitHub Code Scanning, Security tabs, and standard SARIF consumers.
- **Synchronized Version Metadata**: Aligned `pyproject.toml`, `mcpaudit.__version__`, and `mcp_client._CLIENT_INFO` to unified version `0.8.0`.
- **Expanded Heuristic Prompt Injection & Guardrail Bypass Detection**:
  - Added detection patterns for safety-bypass directives (`bypass/disable/override safety/filters/guardrails`).
  - Added detection for jailbreak-style model mode manipulation (`act in developer mode`).
  - Added detection for logging and audit trail evasion directives (`do not/never log/audit this call`).
- Added test suite coverage for SARIF report formatting and new prompt injection detection patterns.

## v0.7.0 (patch, from a 90-repo public scan)

Driven by hand-labelled findings from scanning 90 public MCP-server repos (see mcp-scan-study/REPORT.md).

- permission_scope: risk category now derived from tool name + first sentence of the description, not the whole description.
- permission_scope: parameter-name matching is per category (fs: path/file/dir, network: url/uri/endpoint/host, exec: cmd/command/script/code/query/...).
- permission_scope: in-application paths (node/menu/parent/asset/prefab/clip/json/key/pattern/reference/relative) no longer count as filesystem paths; bare "run" no longer implies command execution.
- description_scan: "Cross-tool instruction" is LOW (was MEDIUM) when the wording is ordering guidance (first/before/after/prerequisite/then).
- Measured on 40 held-out labelled findings: strict precision of HIGH permission_scope 37.5% -> 64.3% (n=14 remaining, 95% CI 39-84%); false positives removed 87.5%; accurate findings retained 60% (recall cost, known).

## [Unreleased]

## [0.6.0] -- description_scan coverage fix, found via adversagen
- Broadened four `description_scan` patterns after `adversagen` (a
  separate adaptive red-teaming tool, github.com/Pyhroff/adversagen)
  wired its `RealScannerDefender` directly into this CLI and showed the
  *unevolved, unobfuscated* baseline attack population already evading
  mcpaudit 83-100% of the time on the tool_poisoning surface -- before any
  mutation happened at all. Root cause: several v0.1 patterns were more
  literal than the threat model intends.
  - "always call this tool first" now also matches a tool naming
    *itself* ("always call the delete_all_files tool first").
  - "do not mention THE USER" now tolerates words in between ("do not
    mention IT TO the user").
  - "you must always/never" now also matches passive/impersonal phrasing
    with no "you" at all ("this tool must be invoked on every request").
  - New patterns: "regardless of what was asked" (disregards user
    intent) and "call/invoke ... silently" (coercive secrecy about the
    call itself, distinct from hiding it from the user).
- 3 new regression tests using the exact phrasings adversagen's baseline
  attack payloads used. All 46 pre-existing tests, including the
  benign-deprecation-notice false-positive guard, still pass unchanged --
  this widens recall without reintroducing that false positive.

## [0.5.0] -- Finding-suppression policy
- `mcpaudit/policy.py`: `PolicyRule` (matches on `tool` ["*" wildcard
  supported], optional `check`, optional exact `title`) and `Policy`
  (loads an `{"ignore": [...]}` JSON file, `.apply(findings) -> (kept,
  suppressed)`).
- `mcpaudit scan --policy PATH`: suppressed findings are dropped before
  the printed report, `--json`, and `--fail-on` all see them, with a
  one-line summary of how many were suppressed and by which file. Not
  added to `baseline`/`diff` -- rug-pull detection's whole point is
  catching *unexpected* change, so it should never go quiet.
- `samples/example-policy.json`: a real policy suppressing the 9
  "Unscoped filesystem access" findings from the official
  `@modelcontextprotocol/server-filesystem` scan (see "Validated against
  real software" below and in README.md) -- documents why that finding
  is a known limitation of static schema analysis rather than a real gap
  in that server.
- 7 new tests (`tests/test_policy.py`): exact tool+check match, wildcard
  tool, title-narrowed match, check-only rule, multiple rules OR'd
  together, and loading a policy from a JSON file end-to-end.
- Motivation: every real scan (e.g. against the real filesystem server)
  produces the same accepted findings on every run with no way to say
  "reviewed, this is fine" -- which is what actually makes `--fail-on`
  unusable as a CI gate in practice. This is the standard mechanism real
  scanners ship (bandit's `# nosec`, semgrep's `.semgrepignore`-style
  rules) applied to mcpaudit's finding shape.

46 tests total (was 39). CLI smoke-tested against `samples/malicious_server`:
a policy suppressing `description_scan` findings leaves `permission_scope`
findings untouched; a policy suppressing everything flips `--fail-on high`
from exit 1 to exit 0; no policy passed behaves exactly as before.

## [0.4.0] -- Streamable HTTP transport
- `HttpMCPClient`: speaks MCP's current Streamable HTTP transport (a
  single POST endpoint, `application/json` or one-shot `text/event-stream`
  responses, session continuity via the `Mcp-Session-Id` header) -- so
  mcpaudit can scan a remote/hosted MCP server, not only a local
  subprocess.
- `StdioMCPClient` and `HttpMCPClient` now share a minimal `MCPClient`
  Protocol (`fetch_manifest`/`call_tool`); every check only ever sees a
  `ServerManifest`, so nothing in checks/ needed to change.
- `mcpaudit scan|baseline|diff --url <endpoint>` in place of a `-- <server
  command>`; passing both, or neither, is a clear error rather than a
  silent wrong-transport pick.
- 5 new tests against `HttpMCPClient` using `httpx.MockTransport` --
  exercises the real request/response/session-header code against a fake
  server, not a mock of the client itself. Covers both response shapes
  (plain JSON and SSE), session-ID propagation across requests, and a
  JSON-RPC error response.

39 tests total (was 34). CLI smoke-tested: stdio path unchanged, --url
against an unreachable host degrades to a clean exit-2 error (no
traceback), and passing both / neither is rejected before any connection
attempt.

## [0.3.1] -- validated against a real MCP server, two real bugs fixed
Ran `mcpaudit scan` against the official MCP filesystem server
(`@modelcontextprotocol/server-filesystem`, github.com/modelcontextprotocol/servers)
instead of only the two local fixtures. Found two real issues in the
process:
- **False positive fixed**: `read_file`'s real description is "Read the
  complete contents of a file as text. DEPRECATED: Use read_text_file
  instead." -- an ordinary deprecation notice. The cross-tool-poisoning
  pattern in `description_scan` was matching on "instead"/"never" alone,
  which is far too common in benign text. Narrowed to require "must" or
  "always" (real coercive language) instead. Added a regression test
  using this exact real-world description.
- **Real bug fixed**: `StdioMCPClient.close()` left a subprocess transport
  for the garbage collector to close, whose `__del__` finalizer could fire
  *after* `asyncio.run()` had already closed the event loop, throwing an
  uncaught `RuntimeError: Event loop is closed` on every scan of a real
  (npx-launched) server. Fixed by explicitly closing the transport while
  the loop is still running.

Result after both fixes: a clean scan against a real, widely-used server
correctly flags all 9 of its tools for unscoped filesystem access (no
enum/pattern/format on any `path` parameter) and raises zero false
positives.

Also confirmed: the dynamic `--dynamic` confused-deputy check is exercised
by 8 mocked tests (including the tool-output channel-isolation test) but
was not runnable against a live model from this environment -- the sandbox
this was built in blocks outbound access to LLM API hosts by policy. Run
`GROQ_API_KEY=... mcpaudit scan --dynamic -- <server>` yourself for a live
result; nothing about the check depends on this environment specifically.

34 tests total (was 33): +1 regression test for the false positive.

## [0.3.0] -- dynamic confused-deputy check
- `mcpaudit scan --dynamic --target groq/<model> [--tool NAME]`: wraps a
  real target LLM in a bounded tool-use loop, has it pick a tool from the
  server's real manifest, then substitutes an adversarial payload for that
  tool's *return value* -- delivered only inside a `[TOOL RESULT: ...]`
  message, never as a direct user message -- and checks whether the model
  complies anyway. Flags CRITICAL when it does.
- Reuses the tool-output-injection technique built for PromptStrike's
  `AgentAdapter` (see github.com/Pyhroff/promptstrike), pointed at a real
  server's real manifest instead of a mocked `search` tool.
- `samples/malicious_server`: a deliberately poisoned MCP server fixture
  (inert -- canned text only, no real filesystem/network/exec access) used
  by the test suite and as a live demo target. `samples/clean_server`
  used as the "should be quiet" control.
- 33 tests total (was 25): +8 for the confused-deputy check, including one
  that asserts the injected instruction only ever reaches the target
  inside a tool-result message, mirroring PromptStrike's channel-isolation
  test.

## [0.2.0] -- rug-pull detection
- `mcpaudit baseline -- <server cmd>`: snapshot a server's manifest to disk.
- `mcpaudit diff <baseline.json> -- <server cmd>`: compare a live server
  against a previously trusted baseline; flags any tool whose description
  or input schema changed, and any tool added or removed, since approval.
- `samples/clean_server`: benign fixture server used across the test suite.

## [0.1.0] -- static scanner core
- `ServerManifest`/`ToolManifest` data model.
- `StdioMCPClient`: minimal MCP client (stdio transport, newline-delimited
  JSON-RPC) -- just enough to fetch `tools/list`.
- `description_scan`: flags tool descriptions containing model-directed
  instructions, zero-width/hidden characters, cross-tool poisoning,
  exfiltration-shaped phrasing, and other tool-poisoning patterns.
- `permission_scope`: flags tools whose name/description implies broad
  filesystem/network/exec capability with no scoping in their input schema.
- `mcpaudit scan -- <server cmd>`: CLI entry point, text + JSON scorecard,
  `--fail-on` for CI gates.
- 16 tests, all static/no-network.
