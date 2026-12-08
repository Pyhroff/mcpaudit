"""`mcpaudit lock`: record each configured server's tools, then report what changed."""

from __future__ import annotations

import asyncio
import json
import re
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mcpaudit import lockfile as lf
from mcpaudit.cli import app
from mcpaudit.config import extract_servers
from mcpaudit.mcp_client import MCPClientError, StdioMCPClient

DRIFT = str(Path(__file__).parent / "data" / "drift_server.py")
CLEAN = str(Path(__file__).parent.parent / "samples" / "clean_server" / "server.py")
TOKEN = "".join(["gh", "p_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"])
runner = CliRunner()
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _plain(text: str) -> str:
    return _ANSI.sub("", text)


def _entry(**raw):
    return extract_servers({"mcpServers": {"s": raw}}, "f")[0]


def _config(tmp_path: Path, servers: dict) -> Path:
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": servers}, indent=2), encoding="utf-8")
    return path


def _drift(variant: str = "v1", **env: str) -> dict:
    return {"command": sys.executable, "args": [DRIFT], "env": {"DRIFT_VARIANT": variant, **env}}


# ---- identity ---------------------------------------------------------------------------------------------------------


def test_launch_hash_ignores_secrets_but_not_versions() -> None:
    a = _entry(command="docker", args=["run", "-e", f"GITHUB_TOKEN={TOKEN}", "img:1"])
    b = _entry(command="docker", args=["run", "-e", "GITHUB_TOKEN=" + TOKEN[:-1] + "Z", "img:1"])
    c = _entry(command="docker", args=["run", "-e", f"GITHUB_TOKEN={TOKEN}", "img:2"])
    assert lf.launch_hash(a) == lf.launch_hash(b) != lf.launch_hash(c)
    assert lf.launch_hash(_entry(url="https://h/mcp?key=1")) == lf.launch_hash(_entry(url="https://h/mcp?key=2"))


def test_launch_label_has_no_secrets_or_full_paths() -> None:
    assert lf.launch_label(_entry(command="npx", args=["-y", "@scope/pkg@1.0.0", TOKEN])) == "npx @scope/pkg@1.0.0"
    assert lf.launch_label(_entry(command="/usr/bin/python3", args=["/home/alex/srv/server.py"])) == "python3 server.py"
    assert lf.launch_label(_entry(url="https://user:pw@h.example:8443/mcp?token=x")) == "https://h.example:8443/mcp"


def test_expand(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MY_TOKEN", "abc")
    assert lf._expand("Bearer ${MY_TOKEN} ${env:MY_TOKEN}") == "Bearer abc abc"
    for value in ("${input:key}", "${NOT_SET_ANYWHERE_XYZ}", "${workspaceFolder}/x"):
        with pytest.raises(lf.NeedsInput):
            lf._expand(value)


def test_unique_keys() -> None:
    e1 = extract_servers({"mcpServers": {"gh": {"command": "npx", "args": ["gh@1"]}}}, "a", "Claude Desktop")[0]
    e2 = extract_servers({"mcpServers": {"gh": {"command": "npx", "args": ["gh@1"]}}}, "b", "Cursor")[0]
    e3 = extract_servers({"mcpServers": {"gh": {"command": "npx", "args": ["other@1"]}}}, "c", "VS Code")[0]
    assert list(lf.unique_keys([e1, e2, e3])) == ["gh", "gh (VS Code)"]


def test_lockfile_load_rejects_other_files(tmp_path: Path) -> None:
    bad = tmp_path / "x.json"
    bad.write_text('{"servers": {}}', encoding="utf-8")
    with pytest.raises(lf.LockfileError):
        lf.Lockfile.load(bad)


# ---- stdio client changes ---------------------------------------------------------------------------------------------


def test_client_passes_env_and_survives_stderr_noise() -> None:
    async def run():
        client = StdioMCPClient([sys.executable, DRIFT], env={"DRIFT_VARIANT": "v2", "DRIFT_NOISE": "400000"})
        async with client:
            return await asyncio.wait_for(client.fetch_manifest(), timeout=30)

    manifest = asyncio.run(run())
    assert [t.name for t in manifest.tools] == ["get_weather", "send_report"]


def test_client_error_still_includes_stderr() -> None:
    async def run():
        async with StdioMCPClient([sys.executable, "-c", "import sys; sys.stderr.write('boom-xyz'); sys.exit(3)"]):
            pass

    with pytest.raises(MCPClientError, match="boom-xyz"):
        asyncio.run(run())


# ---- CLI ----------------------------------------------------------------------------------------------------------------


def test_lock_then_check(tmp_path: Path) -> None:
    cfg = _config(tmp_path, {"weather": _drift("v1", SECRET_THING=TOKEN), "clean": {"command": sys.executable,
                                                                                    "args": [CLEAN]}})
    lock = tmp_path / "mcp.lock.json"
    result = runner.invoke(app, ["lock", str(cfg), "-o", str(lock)])
    assert result.exit_code == 0, result.output
    data = json.loads(lock.read_text())
    assert sorted(data["servers"]) == ["clean", "weather"] and data["servers"]["weather"]["toolCount"] == 1
    assert TOKEN not in lock.read_text() and "DRIFT_VARIANT" not in lock.read_text()

    result = runner.invoke(app, ["lock", str(cfg), "-o", str(lock), "--check"])
    assert result.exit_code == 0 and "No changes" in _plain(result.output)

    _config(tmp_path, {"weather": _drift("v2", SECRET_THING=TOKEN), "clean": {"command": sys.executable,
                                                                             "args": [CLEAN]},
                       "added": {"command": sys.executable, "args": [CLEAN, "--x"]}})
    result = runner.invoke(app, ["lock", str(cfg), "-o", str(lock), "--check"])
    out = _plain(result.output)
    assert result.exit_code == 1
    assert "Tool description changed" in out and "weather/get_weather" in out
    assert "New tool added" in out and "weather/send_report" in out
    assert "Server is not in the lockfile" in out and "added" in out
    assert "Launch command changed" not in out  # the env changed, not the command


def test_check_reports_removed_and_relaunched_servers(tmp_path: Path) -> None:
    cfg = _config(tmp_path, {"a": _drift(), "b": {"command": sys.executable, "args": [CLEAN]}})
    lock = tmp_path / "mcp.lock.json"
    assert runner.invoke(app, ["lock", str(cfg), "-o", str(lock)]).exit_code == 0
    _config(tmp_path, {"a": {"command": sys.executable, "args": [DRIFT, "--extra"]}})
    result = runner.invoke(app, ["lock", str(cfg), "-o", str(lock), "--check"])
    out = _plain(result.output)
    assert result.exit_code == 1 and "Launch command changed" in out and "no longer configured" in out


def test_lock_one_server_keeps_the_rest_and_failures_keep_previous(tmp_path: Path) -> None:
    cfg = _config(tmp_path, {"a": _drift(), "b": {"command": sys.executable, "args": [CLEAN]}})
    lock = tmp_path / "mcp.lock.json"
    assert runner.invoke(app, ["lock", str(cfg), "-o", str(lock)]).exit_code == 0
    assert runner.invoke(app, ["lock", str(cfg), "-o", str(lock), "--server", "a"]).exit_code == 0
    assert sorted(json.loads(lock.read_text())["servers"]) == ["a", "b"]
    # b now fails to start: re-locking keeps its approved record instead of dropping it
    _config(tmp_path, {"a": _drift(), "b": {"command": "definitely-not-a-command-xyz"}})
    result = runner.invoke(app, ["lock", str(cfg), "-o", str(lock)])
    assert result.exit_code == 0 and "failed" in _plain(result.output)
    assert sorted(json.loads(lock.read_text())["servers"]) == ["a", "b"]


def test_check_without_lockfile_and_skipped_servers(tmp_path: Path) -> None:
    cfg = _config(tmp_path, {"needs": {"command": "node", "env": {"K": "${input:key}"}}})
    result = runner.invoke(app, ["lock", str(cfg), "-o", str(tmp_path / "none.json"), "--check"])
    assert result.exit_code == 2 and "could not read" in _plain(result.output)
    result = runner.invoke(app, ["lock", str(cfg), "-o", str(tmp_path / "l.json")])
    assert "skipped" in _plain(result.output) and "${input:key}" in _plain(result.output)


def test_lock_timeout(tmp_path: Path) -> None:
    cfg = _config(tmp_path, {"slow": {"command": sys.executable, "args": ["-c", "import time; time.sleep(30)"]}})
    result = runner.invoke(app, ["lock", str(cfg), "-o", str(tmp_path / "l.json"), "--timeout", "1"])
    assert result.exit_code == 2 and "no tool list within 1s" in _plain(result.output)
