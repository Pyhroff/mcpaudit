"""`mcpaudit config`: checks on the MCP config files AI clients load."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mcpaudit import config as cfg
from mcpaudit.cli import app
from mcpaudit.findings import Severity

VECTORS = json.loads((Path(__file__).parent / "data" / "config_vectors.json").read_text(encoding="utf-8"))
TOKENS = {k: "".join(v) for k, v in VECTORS["tokens"].items()}
GH_TOKEN = TOKENS["GITHUB_TOKEN"]
runner = CliRunner()
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _fill(text: str) -> str:
    for k, v in TOKENS.items():
        text = text.replace("{{" + k + "}}", v)
    return text


def _entries(case: dict, tmp_path: Path) -> list[cfg.ServerEntry]:
    raw = case["text"] if "text" in case else json.dumps(case["config"], indent=2)
    path = tmp_path / "mcp.json"
    path.write_text(_fill(raw), encoding="utf-8")
    return cfg.load_config(path)


@pytest.mark.parametrize("case", VECTORS["cases"], ids=[c["name"] for c in VECTORS["cases"]])
def test_shared_vectors(case: dict, tmp_path: Path) -> None:
    rules = sorted({f.rule for f in cfg.check_entries(_entries(case, tmp_path))})
    assert rules == case["expect"]


def _entry(**raw) -> cfg.ServerEntry:
    return cfg.extract_servers({"mcpServers": {"s": raw}}, "/nowhere/mcp.json")[0]


def _plain(text: str) -> str:
    return _ANSI.sub("", text)


# ---- parsing --------------------------------------------------------------------------------------------------------


def test_jsonc_keeps_slashes_and_comment_markers_inside_strings() -> None:
    text = '{"a": "https://x//y /* not a comment */", // real comment\n "b": [1, 2,], /* gone */ "c": "\\"//\\""}'
    assert cfg.parse_config_text(text) == {"a": "https://x//y /* not a comment */", "b": [1, 2], "c": '"//"'}


def test_bom_and_invalid_json() -> None:
    assert cfg.parse_config_text("\ufeff{}") == {}
    with pytest.raises(cfg.ConfigError, match="not valid JSON"):
        cfg.parse_config_text('{"mcpServers": {')


def test_non_dict_entries_are_ignored() -> None:
    assert cfg.extract_servers({"mcpServers": {"a": "npx x", "b": None, "c": []}}, "f") == []
    assert cfg.extract_servers(["not", "a", "dict"], "f") == []


def test_non_string_args_and_env_values_do_not_crash() -> None:
    e = _entry(command="node", args=["s.js", 8080, {"x": 1}], env={"PORT": 8080, "API_KEY": None})
    assert e.args == ["s.js", "8080", '{"x": 1}']
    cfg.check_entries([e])


# ---- package specs ----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("command", "args", "expected"), [
    ("npx", ["-y", "@scope/pkg@1.2.3", "--flag"], ("npm", "@scope/pkg", "1.2.3", True)),
    ("npx", ["@scope/pkg"], ("npm", "@scope/pkg", None, False)),
    ("npx", ["--yes", "--registry", "https://r.example", "pkg@next"], ("npm", "pkg", "next", False)),
    ("bunx", ["pkg@1.0.0-beta.2"], ("npm", "pkg", "1.0.0-beta.2", True)),
    ("uvx", ["--python", "3.12", "pkg"], ("pypi", "pkg", None, False)),
    ("uvx", ["pkg[extra]==2.0.1"], ("pypi", "pkg", "2.0.1", True)),
    ("uvx", ["pkg@latest"], ("pypi", "pkg", "latest", False)),
    ("pipx", ["run", "--spec", "pkg==1.0.0", "pkg-cli"], ("pypi", "pkg", "1.0.0", True)),
    ("docker", ["run", "-i", "--name", "x", "-v", "a:/b", "ghcr.io/o/i:2.1"], ("docker", "ghcr.io/o/i", "2.1", True)),
    ("podman", ["container", "run", "-i", "localhost:5000/img"], ("docker", "localhost:5000/img", None, False)),
])
def test_package_specs(command: str, args: list[str], expected: tuple) -> None:
    (spec,) = cfg.package_specs(_entry(command=command, args=args))
    assert (spec.ecosystem, spec.name, spec.version, spec.pinned) == expected


def test_no_spec_for_plain_commands() -> None:
    for command, args in [("node", ["x.js"]), ("python", ["-m", "srv"]), ("npm", ["start"]), ("docker", ["ps"]),
                          ("npx", ["file:../pkg"]), ("uvx", ["git+https://github.com/o/r"])]:
        assert cfg.package_specs(_entry(command=command, args=args)) == []


# ---- individual rules -------------------------------------------------------------------------------------------------


def test_secret_is_masked_everywhere(tmp_path: Path) -> None:
    path = tmp_path / "claude_desktop_config.json"
    path.write_text(json.dumps({"mcpServers": {"github": {"command": "node", "args": ["s.js"],
                                                         "env": {"GITHUB_TOKEN": GH_TOKEN}}}}), encoding="utf-8")
    files = cfg.load_files([("Claude Desktop", path)])
    findings = cfg.check_entries(files[0].entries)
    assert [f.rule for f in findings] == ["MCP102"]
    assert "ghp_… (40 chars)" in findings[0].detail
    for out in (cfg.render_config_text(files, findings), cfg.config_to_json(files, findings),
                cfg.config_to_sarif(findings)):
        assert GH_TOKEN not in out and GH_TOKEN[4:] not in out


def test_mask_short_values_show_nothing() -> None:
    assert cfg.mask("hunter2!x") == "… (9 chars)"


def test_secret_in_a_git_repository_is_critical(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps({"mcpServers": {"s": {"command": "node", "env": {"T": GH_TOKEN}}}}), encoding="utf-8")
    (finding,) = cfg.check_entries(cfg.load_config(path))
    assert finding.severity is Severity.CRITICAL and "git repository" in finding.detail


def test_actual_home_folder_is_flagged(tmp_path: Path) -> None:
    e = _entry(command="node", args=["fs.js", str(tmp_path)])
    (finding,) = cfg.check_broad_paths(e, home=tmp_path)
    assert finding.severity is Severity.MEDIUM
    assert cfg.check_broad_paths(_entry(command="node", args=["fs.js", str(tmp_path / "proj")]), home=tmp_path) == []


def test_root_is_high_and_flag_values_are_checked() -> None:
    (finding,) = cfg.check_broad_paths(_entry(command="node", args=["fs.js", "--root=/"]))
    assert finding.severity is Severity.HIGH


def test_http_remote_mentions_credentials_when_sent() -> None:
    (finding,) = cfg.check_transport(_entry(url="http://mcp.example.net/mcp", headers={"X-Api-Key": "${input:k}"}))
    assert "credentials" in finding.detail


def test_lookalike_message_distinguishes_copies_from_typos() -> None:
    (copy,) = cfg.check_lookalike(_entry(command="npx", args=["playwright-mcp@1.0.0"]))
    assert "different scope" in copy.detail
    (typo,) = cfg.check_lookalike(_entry(command="npx", args=["chrome-devtool-mcp@1.0.0"]))
    assert "one or two characters" in typo.detail


def test_official_packages_are_never_lookalikes_of_each_other() -> None:
    for name in cfg.OFFICIAL_NPM:
        assert cfg.lookalike_of(name, "npm") is None
    for name in cfg.OFFICIAL_PYPI:
        assert cfg.lookalike_of(name, "pypi") is None


def test_auto_approve_lists_tools() -> None:
    (finding,) = cfg.check_auto_approve(_entry(command="node", alwaysAllow=[f"t{i}" for i in range(10)]))
    assert finding.severity is Severity.LOW and "and 2 more" in finding.detail


def test_disabled_server_is_still_checked_and_labelled() -> None:
    (finding,) = cfg.check_unpinned(_entry(command="npx", args=["pkg"], disabled=True))
    assert finding.tool == "s (disabled)"


# ---- locations and reports --------------------------------------------------------------------------------------------


def test_line_numbers_follow_the_entry(tmp_path: Path) -> None:
    path = tmp_path / ".claude.json"
    path.write_text(json.dumps({"projects": {
        "/a": {"mcpServers": {"same": {"command": "node", "args": ["x.js"]}}},
        "/b": {"mcpServers": {"same": {"command": "npx", "args": ["pkg"]}}},
    }}, indent=2), encoding="utf-8")
    (finding,) = cfg.check_entries(cfg.load_config(path))
    lines = path.read_text().splitlines()
    assert '"same"' in lines[finding.line - 1]
    assert '"/b"' in "\n".join(lines[: finding.line])
    assert '"pkg"' in "\n".join(lines[finding.line:])


def test_sarif_has_rules_and_regions(tmp_path: Path) -> None:
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": {"s": {"command": "npx", "args": ["pkg"]}}}, indent=2), encoding="utf-8")
    sarif = json.loads(cfg.config_to_sarif(cfg.check_entries(cfg.load_config(path))))
    run = sarif["runs"][0]
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == set(cfg.RULES)
    (result,) = run["results"]
    assert result["ruleId"] == "MCP101" and result["level"] == "warning"
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 3


# ---- discovery ----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("platform", "rel"), [
    ("win32", "AppData/Roaming/Claude/claude_desktop_config.json"),
    ("darwin", "Library/Application Support/Claude/claude_desktop_config.json"),
    ("linux", ".config/Claude/claude_desktop_config.json"),
])
def test_discover_claude_desktop_per_platform(tmp_path: Path, platform: str, rel: str) -> None:
    target = tmp_path / rel
    target.parent.mkdir(parents=True)
    target.write_text("{}", encoding="utf-8")
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text("{}", encoding="utf-8")
    found = cfg.discover(home=tmp_path, platform=platform, appdata=None)
    assert ("Claude Desktop", target) in found and ("Cursor", tmp_path / ".cursor" / "mcp.json") in found


def test_discover_project_configs_and_no_duplicates(tmp_path: Path) -> None:
    (tmp_path / ".vscode").mkdir()
    (tmp_path / ".vscode" / "mcp.json").write_text("{}", encoding="utf-8")
    (tmp_path / ".mcp.json").write_text("{}", encoding="utf-8")
    found = cfg.discover(home=tmp_path, platform="linux", cwd=tmp_path)
    assert [c for c, _ in found] == ["Claude Code (project)", "VS Code (project)"]


def test_guess_client() -> None:
    assert cfg.guess_client(Path("C:/Users/a/AppData/Roaming/Claude/claude_desktop_config.json")) == "Claude Desktop"
    assert cfg.guess_client(Path("/home/a/.gemini/antigravity/mcp_config.json")) == "Antigravity"
    assert cfg.guess_client(Path("/repo/.vscode/mcp.json")) == "VS Code"
    assert cfg.guess_client(Path("/tmp/whatever.json")) == "MCP config"


# ---- pinning -----------------------------------------------------------------------------------------------------------


def _fake_resolver(spec: cfg.PackageSpec) -> str | None:
    return {"@modelcontextprotocol/server-memory": "2025.8.4", "mcp-server-git": "2025.1.14"}.get(spec.name)


def test_pin_plan_and_targeted_rewrite_keeps_comments() -> None:
    text = (
        '{\n  // mine\n  "mcpServers": {\n'
        '    "mem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory",],},\n'
        '    "git": {"command": "uvx", "args": ["--from", "mcp-server-git", "mcp-server-git"]},\n'
        '    "gone": {"command": "npx", "args": ["not-a-real-package"]},\n'
        '    "img": {"command": "docker", "args": ["run", "acme/mcp"]}\n  }\n}\n'
    )
    entries = cfg.extract_servers(cfg.parse_config_text(text), "f")
    changes = cfg.plan_pins(entries, resolver=_fake_resolver)
    by_old = {c.old: c for c in changes}
    assert by_old["@modelcontextprotocol/server-memory"].new == "@modelcontextprotocol/server-memory@2025.8.4"
    assert by_old["mcp-server-git"].new == "mcp-server-git==2025.1.14"
    assert by_old["not-a-real-package"].new is None and "no package named" in by_old["not-a-real-package"].note
    assert by_old["acme/mcp"].new is None
    new_text, count = cfg.apply_pins(text, changes)
    assert count == 2
    assert "// mine" in new_text and '"--from", "mcp-server-git==2025.1.14", "mcp-server-git"]' in new_text
    assert cfg.parse_config_text(new_text)["mcpServers"]["mem"]["args"][1].endswith("@2025.8.4")


def test_pin_lookup_errors_are_reported_not_raised() -> None:
    def boom(spec: cfg.PackageSpec) -> str | None:
        raise OSError("network down")

    (change,) = cfg.plan_pins([_entry(command="npx", args=["pkg"])], resolver=boom)
    assert change.new is None and "network down" in change.note


# ---- CLI ----------------------------------------------------------------------------------------------------------------


def _write(tmp_path: Path, servers: dict, name: str = "mcp.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps({"mcpServers": servers}, indent=2), encoding="utf-8")
    return path


def test_cli_reports_and_gates(tmp_path: Path) -> None:
    path = _write(tmp_path, {"remote": {"url": "http://mcp.example.net/mcp"}, "mem": {"command": "npx", "args": ["x"]}})
    json_out, sarif_out = tmp_path / "r.json", tmp_path / "r.sarif"
    result = runner.invoke(app, ["config", str(path), "--json", str(json_out), "--sarif", str(sarif_out),
                                 "--fail-on", "high"])
    out = _plain(result.output)
    assert result.exit_code == 1, out
    assert "MCP104" in out and "MCP101" in out and "Summary: 1 medium, 1 high" in out
    assert json.loads(json_out.read_text())["summary"]["high"] == 1
    assert json.loads(sarif_out.read_text())["runs"][0]["results"]
    assert runner.invoke(app, ["config", str(path), "--fail-on", "critical"]).exit_code == 0


def test_cli_missing_file_and_write_without_pin(tmp_path: Path) -> None:
    result = runner.invoke(app, ["config", str(tmp_path / "nope.json")])
    assert result.exit_code == 2 and "No such file" in _plain(result.output)
    path = _write(tmp_path, {})
    result = runner.invoke(app, ["config", str(path), "--write"])
    assert result.exit_code == 2 and "--write" in _plain(result.output)


def test_cli_unparseable_file_exits_2(tmp_path: Path) -> None:
    path = tmp_path / "mcp.json"
    path.write_text("{oops", encoding="utf-8")
    result = runner.invoke(app, ["config", str(path)])
    assert result.exit_code == 2 and "could not check this file" in _plain(result.output)


def test_cli_nothing_found_lists_where_it_looked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("APPDATA", raising=False)
    result = runner.invoke(app, ["config"])
    out = _plain(result.output)
    assert result.exit_code == 0 and "No MCP client config found" in out and "Cursor" in out


def test_cli_discovers_without_arguments(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".cursor").mkdir()
    _write(tmp_path / ".cursor", {"pw": {"command": "npx", "args": ["@playwright/mcp@latest"]}})
    result = runner.invoke(app, ["config"])
    out = _plain(result.output)
    assert result.exit_code == 0 and "Cursor" in out and "MCP101" in out


def test_cli_pin_write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cfg, "resolve_latest", _fake_resolver)
    path = _write(tmp_path, {"mem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory"]}})
    original = path.read_text()
    result = runner.invoke(app, ["config", str(path), "--pin"])
    assert result.exit_code == 0 and path.read_text() == original and "--write" in _plain(result.output)
    result = runner.invoke(app, ["config", str(path), "--pin", "--write"])
    assert result.exit_code == 0, result.output
    assert "@modelcontextprotocol/server-memory@2025.8.4" in path.read_text()
    assert (tmp_path / "mcp.json.bak").read_text() == original
    result = runner.invoke(app, ["config", str(path), "--pin"])
    assert "already pinned" in _plain(result.output)


def test_resolve_latest_reads_npm_and_pypi(monkeypatch: pytest.MonkeyPatch) -> None:
    import io
    import urllib.error
    import urllib.request

    seen: list[str] = []

    def fake_urlopen(req, timeout):  # noqa: ANN001
        seen.append(req.full_url)
        if "missing" in req.full_url:
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)  # type: ignore[arg-type]
        body = {"version": "1.2.3"} if "npmjs" in req.full_url else {"info": {"version": "2025.4.7"}}
        return io.BytesIO(json.dumps(body).encode())

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    npm = cfg.PackageSpec("npm", "@scope/pkg", "@scope/pkg", None, False, "npx", 0)
    pypi = cfg.PackageSpec("pypi", "mcp-server-fetch", "mcp-server-fetch", None, False, "uvx", 0)
    missing = cfg.PackageSpec("npm", "missing-pkg", "missing-pkg", None, False, "npx", 0)
    assert cfg.resolve_latest(npm) == "1.2.3"
    assert cfg.resolve_latest(pypi) == "2025.4.7"
    assert cfg.resolve_latest(missing) is None
    assert seen[0] == "https://registry.npmjs.org/@scope%2Fpkg/latest"
    assert seen[1] == "https://pypi.org/pypi/mcp-server-fetch/json"
    assert cfg.resolve_latest(cfg.PackageSpec("docker", "img", "img", None, False, "docker", 1)) is None


# ---- CI outputs: Markdown summary, GitHub annotations, the Action and the pre-commit hook ---------------------------

ACTION_DATA = Path(__file__).parent / "data" / "action"
ROOT = Path(__file__).parent.parent


def test_markdown_report_is_safe_table_text(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps({"mcpServers": {"a|<b>": {"command": "npx", "args": ["pkg"],
                                                         "env": {"GITHUB_TOKEN": GH_TOKEN}}}}, indent=2))
    files = cfg.load_files([("Claude Code", path)])
    md = cfg.config_to_markdown(files, cfg.check_entries(files[0].entries))
    assert "1 file(s), 1 server(s): 1 high, 1 medium." in md
    assert "`.mcp.json:3`" in md and "a\\|&lt;b&gt;" in md and "<b>" not in md
    assert GH_TOKEN not in md and GH_TOKEN[8:20] not in md
    rows = [line for line in md.splitlines() if line.startswith("| ")]
    assert len(rows) == 3 and all(r.count(" | ") == 5 for r in rows[1:])  # header + 2 findings, 6 cells each


def test_markdown_lists_unreadable_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    bad = tmp_path / "mcp.json"
    bad.write_text('{"mcpServers": {')
    md = cfg.config_to_markdown(cfg.load_files([("Cursor", bad)]), [])
    assert "Could not check `mcp.json`: not valid JSON" in md and "no findings" in md


def test_annotations_escape_and_point_at_lines(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "sub").mkdir()
    path = tmp_path / "sub" / ".mcp.json"
    path.write_text(json.dumps({"mcpServers": {"x,y:z": {"url": "http://h.example.com/mcp"},
                                               "ok": {"command": "npx", "args": ["pkg"]}}}, indent=2))
    lines = cfg.config_to_annotations(cfg.check_entries(cfg.load_config(path)))
    assert lines[0].startswith("::error file=sub/.mcp.json,line=3,title=MCP104 Remote server reached over plain "
                               "HTTP (x%2Cy%3Az)::Connects to h.example.com")
    assert lines[1].startswith("::warning file=sub/.mcp.json,line=6,title=MCP101 ")
    assert all("\n" not in line for line in lines)
    elsewhere = cfg.ConfigFinding(check="c", tool="t", severity=cfg.Severity.LOW, title="T", detail="a\nb 100%",
                                  rule="MCP108", file="/somewhere/else.json", server="s", fix="f", line=2)
    assert cfg.config_to_annotations([elsewhere]) == ["::notice title=MCP108 T (s)::a%0Ab 100%25 Fix: f"]


def test_cli_markdown_appends_and_annotations_print(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    cfg_file = tmp_path / ".mcp.json"
    shutil.copy(ACTION_DATA / "bad" / ".mcp.json", cfg_file)
    summary = tmp_path / "summary.md"
    summary.write_text("earlier step\n")
    result = runner.invoke(app, ["config", "--markdown", str(summary), "--annotations", "--fail-on", "high", "--",
                                 str(cfg_file)])
    assert result.exit_code == 1
    assert summary.read_text().startswith("earlier step\n### mcpaudit config")
    assert "::error file=.mcp.json,line=3,title=MCP102" in result.output
    assert "hunter2-correct-horse" not in result.output + summary.read_text()


@pytest.mark.parametrize(("name", "expect"), [("bad", ["MCP101", "MCP102", "MCP104"]), ("clean", [])])
def test_action_test_configs(name: str, expect: list[str]) -> None:
    """The configs the CI job feeds the Action: keep them meaning what the workflow asserts."""
    rules = sorted({f.rule for f in cfg.check_entries(cfg.load_config(ACTION_DATA / name / ".mcp.json"))})
    assert rules == expect


def test_precommit_hook_and_action_look_for_the_same_files() -> None:
    hooks = (ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
    pattern = re.search(r"^  files: (.+)$", hooks, re.MULTILINE)
    assert pattern is not None
    files_re = re.compile(pattern.group(1))
    script = (ROOT / "tools" / "github_action.sh").read_text(encoding="utf-8")
    globs = re.findall(r"':\(glob\)\*\*/([^']+)'", script)
    assert len(globs) == 8
    for g in globs:
        assert files_re.search(g) and files_re.search("nested/dir/" + g), g
    for other in ("package.json", "settings.json", "src/mcp.json", "x.mcp.json.bak"):
        assert not files_re.search(other), other
    assert "entry: mcpaudit config --fail-on high" in hooks


def test_action_yml_passes_inputs_through_env_only() -> None:
    """Inputs are untrusted text: they must reach the script as environment variables, not inside `run:`."""
    action = (ROOT / "action.yml").read_text(encoding="utf-8")
    run_lines = [line for line in action.splitlines() if line.strip().startswith("run:")]
    assert run_lines == ['      run: bash "$GITHUB_ACTION_PATH/tools/github_action.sh"']
    for name in ("paths", "fail-on", "sarif", "annotations", "lock"):
        assert f"${{{{ inputs.{name} }}}}" in action


# ---- found by running 0.11.0 over 2,845 public configs ----------------------------------------------------------------

HOSTILE = ["http://[SERVER_IP]:8080/mcp", "http://host:PORT/mcp", "http://[::1:8080/mcp", "https://u:p@[bad]x:1/",
           "://", "http://", "", " ", "@", "@scope/", "npx", "-y", "--from", "=", "-e", "${input:x}", "\x00", "\u202e",
           "在这里填写你的密钥", "a" * 5000, "docker run", "|", "curl x | sh", "[", "]", "%", "C:\\", "/", "~"]


@pytest.mark.parametrize("value", HOSTILE)
def test_no_field_value_can_crash_a_run(value: str) -> None:
    from mcpaudit import lockfile as lf

    raws = [
        {"command": value, "args": [value, value]},
        {"command": "npx", "args": ["-y", value], "env": {"API_KEY": value}},
        {"command": "uvx", "args": ["--from", value, value]},
        {"command": "docker", "args": ["run", "-e", f"TOKEN={value}", "-v", f"{value}:/x", value]},
        {"url": value, "headers": {"Authorization": f"Bearer {value}"}},
        {"serverUrl": value, "trust": True, "autoApprove": [value]},
    ]
    for raw in raws:
        entries = cfg.extract_servers({"mcpServers": {value or "s": raw}}, "/nowhere/mcp.json")
        cfg.check_entries(entries)
        for e in entries:
            lf.launch_hash(e)
            lf.launch_label(e)
        changes = cfg.plan_pins(entries, resolver=lambda spec: "1.0.0")
        cfg.apply_pins(json.dumps({"mcpServers": {value or "s": raw}}), changes)


def test_split_url() -> None:
    assert cfg.split_url("http://[SERVER_IP]:8080/mcp?x=1") == ("http", "server_ip", "8080", "/mcp")
    assert cfg.split_url("HTTP://user:pw@Host.Example:PORT/a/b#f") == ("http", "host.example", "PORT", "/a/b")
    assert cfg.split_url("https://[::1]/sse") == ("https", "::1", "", "/sse")
    assert cfg.split_url("not a url") is None


def test_lock_identity_survives_placeholder_urls() -> None:
    from mcpaudit import lockfile as lf

    e = _entry(url="http://user:secret@[SERVER_IP]:PORT/mcp?token=abc")
    assert lf.launch_label(e) == "http://server_ip:PORT/mcp"
    assert lf.launch_hash(e) == lf.launch_hash(_entry(url="http://[SERVER_IP]:PORT/mcp?token=other"))
    # unchanged for ordinary URLs, so existing lockfiles keep matching
    assert lf.launch_label(_entry(url="https://user:pw@h.example:8443/mcp?token=x")) == "https://h.example:8443/mcp"


def test_scope_owner_typos_are_not_lookalikes_but_other_scopes_are() -> None:
    assert cfg.lookalike_of("@modelcontextprotocol/server-reddit", "npm") is None
    assert cfg.lookalike_of("@modelcontextprotocol/server-sequentialthinking", "npm") is None
    assert cfg.lookalike_of("@playwright/mpc", "npm") is None
    assert cfg.lookalike_of("@modelcontextprotocal/server-memory", "npm") == "@modelcontextprotocol/server-memory"
    assert cfg.lookalike_of("playwright-mcp", "npm") == "@playwright/mcp"
    assert cfg.lookalike_of("stripe-mcp", "npm") == "@stripe/mcp"
