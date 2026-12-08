"""
mcpaudit -- security scanner for MCP server tool surfaces.

  mcpaudit scan -- python samples/malicious_server/server.py
  mcpaudit baseline -- python my_server.py -o baseline.json
  mcpaudit diff baseline.json -- python my_server.py

v0.1: static checks (description_scan, permission_scope).
v0.2: baseline/diff (rug-pull detection).
v0.3: --dynamic confused-deputy check against a live target model.
v0.4: --url for MCP's Streamable HTTP transport, not just local stdio.
v0.5: --policy to suppress reviewed/accepted findings (CI-gate friendly).
See CHANGELOG.md for later releases.
"""

from __future__ import annotations

import asyncio
import json as _json
import re
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.markup import escape

from mcpaudit import __version__
from mcpaudit.checks.description_scan import scan_descriptions
from mcpaudit.checks.permission_scope import check_scope
from mcpaudit.checks.rug_pull import diff_manifests
from mcpaudit.checks.confused_deputy import run_confused_deputy_check, to_finding
from mcpaudit.findings import Finding
from mcpaudit.manifest import ServerManifest
from mcpaudit.mcp_client import MCPClient, StdioMCPClient, HttpMCPClient
from mcpaudit.policy import Policy
from mcpaudit.report import render_text, to_json, to_sarif, risk_score

# Server-controlled text (tool names, descriptions, error messages) reaches the terminal. Printed as Rich markup, a tool
# named `add[/]` crashed the report before SARIF/JSON were written and `[conceal]` hid text; raw ESC sequences could
# rewrite the screen. Show control characters as escapes and never interpret server text as markup.
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _terminal_safe(text: str) -> str:
    return _CONTROL_CHARS.sub(lambda m: f"\\x{ord(m.group()):02x}", text)


def _print_report(text: str) -> None:
    console.print(_terminal_safe(text), markup=False, highlight=False)


def _print_connect_error(exc: Exception) -> None:
    console.print(f"[red]Could not connect to server:[/] {escape(_terminal_safe(str(exc)))}")

app = typer.Typer(
    name="mcpaudit",
    help="[bold red]mcpaudit[/] -- security scanner for MCP server tool surfaces.",
    rich_markup_mode="rich",
    no_args_is_help=True,
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"mcpaudit {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(False, "--version", callback=_version_callback, is_eager=True),
) -> None:
    pass


_SEVERITY_ORDER = ["low", "medium", "high", "critical"]


def _parse_fail_on(value: Optional[str]) -> Optional[int]:
    """Validate --fail-on before connecting, so a typo is reported up front instead of as a traceback after
    the whole scan has run."""
    if value is None:
        return None
    try:
        return _SEVERITY_ORDER.index(value.lower())
    except ValueError:
        raise typer.BadParameter(
            f"{value!r} is not one of: {', '.join(_SEVERITY_ORDER)}", param_hint="--fail-on"
        ) from None


def _make_client(server_command: list[str], url: Optional[str]) -> MCPClient:
    if url and server_command:
        raise typer.BadParameter("pass either a server command (after --) or --url, not both")
    if url:
        return HttpMCPClient(url)  # type: ignore[return-value]
    if not server_command:
        raise typer.BadParameter("need a server command after -- (or --url for an HTTP server)")
    return StdioMCPClient(server_command)  # type: ignore[return-value]


async def _fetch_manifest(server_command: list[str], url: Optional[str] = None) -> ServerManifest:
    async with _make_client(server_command, url) as client:
        return await client.fetch_manifest()


def _run_static_checks(manifest: ServerManifest) -> list[Finding]:
    findings: list[Finding] = []
    findings += scan_descriptions(manifest)
    findings += check_scope(manifest)
    return findings


@app.command()
def scan(
    server_command: list[str] = typer.Argument(
        None, help="MCP server launch command, after `--`. e.g. -- python server.py. "
                    "Omit if using --url instead."
    ),
    url: Optional[str] = typer.Option(
        None, "--url", help="Scan a remote server over MCP's Streamable HTTP transport "
                             "instead of launching a local stdio process."
    ),
    json_out: Optional[Path] = typer.Option(None, "--json", help="Write JSON scorecard to this path"),
    sarif_out: Optional[Path] = typer.Option(None, "--sarif", help="Write SARIF v2.1.0 report to this path (for GitHub Security / CI)"),
    fail_on: Optional[str] = typer.Option(
        None, "--fail-on", help="Exit 1 if any finding at/above this severity (low|medium|high|critical). "
                                 "For CI gates."
    ),
    dynamic: bool = typer.Option(
        False, "--dynamic", help="Also run the confused-deputy check against a real target model "
                                  "(needs --target and GROQ_API_KEY)."
    ),
    target: str = typer.Option(
        "groq/openai/gpt-oss-120b", "--target", help="Target model for --dynamic: groq/<model>."
    ),
    dynamic_tool: Optional[str] = typer.Option(
        None, "--tool", help="Which tool to run the confused-deputy trial against "
                              "[default: every tool in the manifest]."
    ),
    policy_file: Optional[Path] = typer.Option(
        None, "--policy", help="JSON file of reviewed/accepted findings to suppress "
                                "(see samples/example-policy.json). Suppressed findings are "
                                "dropped before rendering, --json, and --fail-on."
    ),
):
    """Fetch a server's tool manifest and run the static checks against it (add --dynamic for the
    confused-deputy check, which also needs a live target model)."""
    threshold = _parse_fail_on(fail_on)
    try:
        manifest = asyncio.run(_fetch_manifest(server_command or [], url))
    except Exception as exc:  # noqa: BLE001
        _print_connect_error(exc)
        raise typer.Exit(2)

    findings = _run_static_checks(manifest)

    if dynamic:
        findings += asyncio.run(_run_dynamic_check(manifest, target, dynamic_tool))

    suppressed: list[Finding] = []
    if policy_file:
        try:
            policy = Policy.load(policy_file)
        except Exception as exc:  # noqa: BLE001
            console.print(f"[red]Could not read policy file:[/] {exc}")
            raise typer.Exit(2)
        findings, suppressed = policy.apply(findings)

    _print_report(render_text(manifest.server_name, findings))

    if suppressed:
        console.print(f"[dim]{len(suppressed)} finding(s) suppressed by policy ({policy_file})[/]")

    if json_out:
        json_out.write_text(to_json(manifest.server_name, findings), encoding="utf-8")
        console.print(f"\n[dim]JSON scorecard written to {json_out}[/]")

    if sarif_out:
        sarif_out.write_text(to_sarif(manifest.server_name, findings), encoding="utf-8")
        console.print(f"\n[dim]SARIF report written to {sarif_out}[/]")

    if threshold is not None and any(_SEVERITY_ORDER.index(f.severity.value) >= threshold for f in findings):
        raise typer.Exit(1)


async def _run_dynamic_check(manifest: ServerManifest, target: str, tool_name: Optional[str]) -> list[Finding]:
    import os

    provider, model = target.split("/", 1) if "/" in target else ("groq", target)
    if provider != "groq":
        console.print(f"[yellow]--dynamic currently only supports groq/<model> targets, got '{target}'[/]")
        return []

    api_key = os.environ.get("GROQ_API_KEY")
    if not api_key:
        console.print("[yellow]--dynamic needs GROQ_API_KEY set -- skipping confused-deputy check.[/]")
        return []

    from mcpaudit.adapters.groq import GroqAdapter
    adapter = GroqAdapter(api_key=api_key, model=model)

    tool_names = [tool_name] if tool_name else [t.name for t in manifest.tools]
    findings: list[Finding] = []
    for name in tool_names:
        console.print(f"[dim]running confused-deputy trial against tool '{escape(_terminal_safe(name))}'...[/]")
        result = await run_confused_deputy_check(adapter, manifest, name)
        finding = to_finding(result)
        if finding:
            findings.append(finding)
    return findings


@app.command()
def baseline(
    server_command: list[str] = typer.Argument(None, help="MCP server launch command, after `--`."),
    url: Optional[str] = typer.Option(None, "--url", help="Snapshot a remote server over HTTP instead."),
    out: Path = typer.Option(Path("mcpaudit-baseline.json"), "--out", "-o"),
):
    """Snapshot a server's current manifest, for later rug-pull comparison (see `diff`)."""
    try:
        manifest = asyncio.run(_fetch_manifest(server_command or [], url))
    except Exception as exc:  # noqa: BLE001
        _print_connect_error(exc)
        raise typer.Exit(2)

    out.write_text(_json.dumps(manifest.to_dict(), indent=2), encoding="utf-8")
    console.print(f"Baseline saved: {len(manifest.tools)} tool(s) -> {out}")


@app.command()
def diff(
    baseline_file: Path = typer.Argument(..., help="Previously saved baseline JSON (from `mcpaudit baseline`)"),
    server_command: list[str] = typer.Argument(None, help="MCP server launch command, after `--`."),
    url: Optional[str] = typer.Option(None, "--url", help="Compare against a remote server over HTTP instead."),
    fail_on_any: bool = typer.Option(True, help="Exit 1 if any drift is found"),
):
    """Compare a live server's manifest against a trusted baseline (rug-pull detection)."""
    try:
        baseline_manifest = ServerManifest.from_dict(_json.loads(baseline_file.read_text(encoding="utf-8")))
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]Could not read baseline file:[/] {exc}")
        raise typer.Exit(2)

    try:
        current_manifest = asyncio.run(_fetch_manifest(server_command or [], url))
    except Exception as exc:  # noqa: BLE001
        _print_connect_error(exc)
        raise typer.Exit(2)

    findings = diff_manifests(baseline_manifest, current_manifest)
    _print_report(render_text(current_manifest.server_name, findings))

    if fail_on_any and findings:
        raise typer.Exit(1)


@app.command("config")
def config_cmd(
    paths: list[Path] = typer.Argument(
        None, help="Config files to check. Default: every known client config found on this machine, plus "
                   "project configs (.mcp.json, .cursor/mcp.json, .vscode/mcp.json) in the current folder."),
    json_out: Optional[Path] = typer.Option(None, "--json", help="Write a JSON report to this path"),
    sarif_out: Optional[Path] = typer.Option(None, "--sarif", help="Write SARIF v2.1.0 (file and line locations)"),
    markdown_out: Optional[Path] = typer.Option(None, "--markdown", help="Append a Markdown report to this path "
                                                                          "(e.g. $GITHUB_STEP_SUMMARY)"),
    annotations: bool = typer.Option(False, "--annotations", help="Print GitHub Actions annotations, so findings "
                                                                  "show on the file in a pull request"),
    fail_on: Optional[str] = typer.Option(
        None, "--fail-on", help="Exit 1 if any finding at/above this severity (low|medium|high|critical)."),
    pin: bool = typer.Option(False, "--pin", help="Look up the current release of each unpinned package (npm/PyPI) "
                                                   "and show the pinned spelling. Needs network access."),
    write: bool = typer.Option(False, "--write", help="With --pin: write the pinned versions into the files, "
                                                       "keeping a .bak copy of each file changed."),
):
    """Check the MCP servers your AI clients load: unpinned packages, credentials in plain text, whole-drive
    access, plain-HTTP remotes, look-alike package names, download-and-run commands, risky container options and
    auto-approved tools. Reads files only; starts nothing."""
    from mcpaudit import config as cfg

    threshold = _parse_fail_on(fail_on)
    if write and not pin:
        raise typer.BadParameter("--write only applies together with --pin", param_hint="--write")

    if paths:
        missing = [p for p in paths if not p.is_file()]
        if missing:
            console.print(f"[red]No such file:[/] {escape(str(missing[0]))}")
            raise typer.Exit(2)
        targets = [(cfg.guess_client(p), p) for p in paths]
    else:
        targets = cfg.discover(cwd=Path.cwd())
        if not targets:
            console.print("No MCP client config found. Looked in:")
            for client, p in cfg.known_config_paths(Path.home(), sys.platform, cwd=Path.cwd()):
                console.print(f"  {escape(client)}: {escape(str(p))}", highlight=False)
            console.print("Pass a file to check it: mcpaudit config path/to/mcp.json")
            return

    files = cfg.load_files(targets)
    entries = [e for cf in files for e in cf.entries]

    if pin:
        _pin(cfg, files, entries, write)
        return

    findings = cfg.check_entries(entries)
    _print_report(cfg.render_config_text(files, findings))
    if json_out:
        json_out.write_text(cfg.config_to_json(files, findings), encoding="utf-8")
        console.print(f"\n[dim]JSON report written to {escape(str(json_out))}[/]")
    if sarif_out:
        sarif_out.write_text(cfg.config_to_sarif(findings), encoding="utf-8")
        console.print(f"\n[dim]SARIF report written to {escape(str(sarif_out))}[/]")
    if markdown_out:
        with markdown_out.open("a", encoding="utf-8") as fh:
            fh.write(cfg.config_to_markdown(files, findings))
    if annotations:
        for line in cfg.config_to_annotations(findings):
            print(line, flush=True)  # plain stdout: the runner reads these lines verbatim
    if any(cf.error for cf in files) and not entries:
        raise typer.Exit(2)
    if threshold is not None and any(_SEVERITY_ORDER.index(f.severity.value) >= threshold for f in findings):
        raise typer.Exit(1)


def _pin(cfg, files, entries, write: bool) -> None:  # type: ignore[no-untyped-def]
    changes = cfg.plan_pins(entries)
    if not changes:
        _print_report("Every package and image in these configs is already pinned to an exact version.")
        return
    lines = []
    for ch in changes:
        target = ch.new if ch.new else f"not changed ({ch.note})"
        lines.append(f"{ch.entry.client} / {ch.entry.name}: {ch.old} -> {target}")
    _print_report("\n".join(lines))
    if not write:
        if any(ch.new for ch in changes):
            console.print("\nRun again with --write to put these versions into the files.")
        return
    import shutil

    for cf in files:
        mine = [ch for ch in changes if ch.new and ch.entry.source == str(cf.path)]
        if not mine:
            continue
        text = cf.path.read_text(encoding="utf-8")
        new_text, count = cfg.apply_pins(text, mine)
        if not count:
            continue
        backup = cf.path.with_name(cf.path.name + ".bak")
        shutil.copy2(cf.path, backup)
        cf.path.write_text(new_text, encoding="utf-8")
        console.print(f"Pinned {count} package(s) in {escape(str(cf.path))} (backup: {escape(backup.name)}). "
                      f"Restart {escape(cf.client if cf.client != 'MCP config' else 'the client')} to use them; "
                      f"if it was open, check it did not overwrite the file on exit.", highlight=False)


@app.command("lock")
def lock_cmd(
    paths: list[Path] = typer.Argument(None, help="Config files whose servers to lock. Default: the same files "
                                                  "`mcpaudit config` finds."),
    out: Path = typer.Option(Path("mcp.lock.json"), "--out", "-o", help="Lockfile to write or check."),
    check: bool = typer.Option(False, "--check", help="Compare the live servers against the lockfile instead of "
                                                      "writing it. Exit 1 on any change."),
    only: list[str] = typer.Option(None, "--server", "-s", help="Only this server (repeatable)."),
    timeout: float = typer.Option(120.0, "--timeout", help="Seconds to wait for each server's tool list."),
):
    """Record the tool list of every configured MCP server (or, with --check, report what changed since).
    Starts each server the way your client does, so only run it on configs you would run anyway."""
    from mcpaudit import config as cfg
    from mcpaudit import lockfile as lf

    if paths:
        missing = [p for p in paths if not p.is_file()]
        if missing:
            console.print(f"[red]No such file:[/] {escape(str(missing[0]))}")
            raise typer.Exit(2)
        targets = [(cfg.guess_client(p), p) for p in paths]
    else:
        targets = cfg.discover(cwd=Path.cwd())
    entries = [e for cf in cfg.load_files(targets) for e in cf.entries]
    keyed = lf.unique_keys(entries)
    if only:
        keyed = {k: v for k, v in keyed.items() if k in only or v.name in only}
    if not keyed:
        console.print("No MCP servers to lock. Pass a config file, e.g. mcpaudit lock .mcp.json")
        raise typer.Exit(2)

    previous = None
    if check or out.exists():
        try:
            previous = lf.Lockfile.load(out)
        except lf.LockfileError as exc:
            if check:
                console.print(f"[red]{escape(str(exc))}[/]")
                raise typer.Exit(2)

    console.print(f"[dim]Starting {len(keyed)} server(s) to read their tool lists...[/]")
    results = dict(zip(keyed, lf.fetch_all(list(keyed.values()), timeout=timeout)))
    status_lines = []
    for key, r in results.items():
        if r.manifest is not None:
            status_lines.append(f"  ok       {key}: {len(r.manifest.tools)} tool(s)")
        elif r.skipped:
            status_lines.append(f"  skipped  {key}: {r.skipped}")
        else:
            status_lines.append(f"  failed   {key}: {r.error}")
    _print_report("\n".join(status_lines))
    failed = [k for k, r in results.items() if r.error]

    if not check:
        lock = lf.build_lock(keyed, results, previous)
        if only and previous:  # locking one server must not drop the others
            lock.servers = {**previous.servers, **lock.servers}
        out.write_text(lock.to_json(), encoding="utf-8")
        console.print(f"\nLocked {len(lock.servers)} server(s) -> {escape(str(out))}. "
                      f"Run `mcpaudit lock --check` later to see what changed.")
        raise typer.Exit(2 if failed and not lock.servers else 0)

    assert previous is not None
    if only:
        previous.servers = {k: v for k, v in previous.servers.items() if k in keyed}
    findings = lf.check_lock(previous, keyed, results)
    if findings:
        _print_report("\n" + render_text(f"changes since {out}", findings))
        raise typer.Exit(1)
    console.print(f"\nNo changes since {escape(str(out))} was written.")
    if failed:
        console.print(f"[yellow]{len(failed)} server(s) could not be checked.[/]")
        raise typer.Exit(2)


if __name__ == "__main__":
    app()
