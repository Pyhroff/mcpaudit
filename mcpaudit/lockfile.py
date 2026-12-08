"""`mcpaudit lock`: a lockfile for the MCP servers a client loads.

Package managers record what was installed so a later change is visible. MCP clients don't: an unpinned server, or a
remote one, can change its tool descriptions between two sessions and the client loads the new text without asking.
`lock` starts each configured server the way the client would, records its tool manifest, and `lock --check` compares
the live servers against that record using the same rug-pull rules as `mcpaudit diff`.

The lockfile never stores arguments, environment values or headers, so it can be committed with a project config.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcpaudit import __version__
from mcpaudit.checks.rug_pull import diff_manifests
from mcpaudit.config import ServerEntry, _basename, _known_token, _URL_CREDS, package_specs, split_url
from mcpaudit.findings import Finding, Severity
from mcpaudit.manifest import ServerManifest

LOCK_VERSION = 1
DEFAULT_TIMEOUT_S = 120.0  # first start of an npx/uvx server downloads it


class LockfileError(ValueError):
    pass


# ---- identity of a launch -------------------------------------------------------------------------------------------


def _scrub(value: str) -> str:
    """Secrets are not part of a server's identity: rotating a token is not a change to review."""
    if _known_token(value) or _URL_CREDS.match(value):
        return "<secret>"
    return value


def _url_ident(url: str) -> str:
    """scheme://host:port/path, without user info or query (where tokens go). Never raises on placeholders."""
    parts = split_url(url)
    if not parts:
        return url.split("?")[0].split("#")[0]
    scheme, host, port, path = parts
    return f"{scheme}://{host}{f':{port}' if port else ''}{path}"


def launch_hash(entry: ServerEntry) -> str:
    if entry.url:
        ident: dict[str, Any] = {"url": _url_ident(entry.url)}
    else:
        ident = {"command": _basename(entry.command or ""), "args": [_scrub(a) for a in entry.args]}
    return "sha256:" + hashlib.sha256(json.dumps(ident, sort_keys=True).encode()).hexdigest()


def launch_label(entry: ServerEntry) -> str:
    """Short, secret-free description: the runner and the package, or the remote host and path."""
    if entry.url:
        return _url_ident(entry.url)
    runner = _basename(entry.command or "")
    specs = package_specs(entry)
    if specs:
        return f"{runner} {specs[0].raw}"
    first = next((a for a in entry.args if not a.startswith("-")), "")
    script = re.split(r"[\\/]", first)[-1]  # the file name only: paths can include a user name
    return f"{runner} {script}".strip()


# ---- variable expansion ---------------------------------------------------------------------------------------------

_VAR = re.compile(r"\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\}")
_UNRESOLVABLE = re.compile(r"\$\{(input|command|workspaceFolder|userHome|config):[^}]*\}|\$\{(workspaceFolder|userHome)\}")


class NeedsInput(Exception):
    pass


def _expand(value: str) -> str:
    if _UNRESOLVABLE.search(value):
        raise NeedsInput(value)

    def sub(m: re.Match[str]) -> str:
        if m.group(1) not in os.environ:
            raise NeedsInput(m.group(0))
        return os.environ[m.group(1)]

    return _VAR.sub(sub, value)


# ---- fetching -------------------------------------------------------------------------------------------------------


@dataclass
class Fetched:
    entry: ServerEntry
    manifest: ServerManifest | None = None
    error: str | None = None
    skipped: str | None = None


async def _fetch(entry: ServerEntry, timeout: float) -> Fetched:
    from mcpaudit.mcp_client import HttpMCPClient, StdioMCPClient

    if entry.raw.get("disabled") is True:
        return Fetched(entry, skipped="disabled in the client")
    try:
        if entry.url:
            try:
                import httpx  # noqa: F401
            except ImportError:
                return Fetched(entry, skipped='HTTP servers need: pip install "pyhroff-mcpaudit[http]"')
            client: Any = HttpMCPClient(_expand(entry.url), headers={k: _expand(v) for k, v in entry.headers.items()})
        elif entry.command:
            client = StdioMCPClient([_expand(entry.command), *(_expand(a) for a in entry.args)],
                                    env={k: _expand(v) for k, v in entry.env.items()} or None)
        else:
            return Fetched(entry, skipped="no command or url")
    except NeedsInput as exc:
        return Fetched(entry, skipped=f"needs a value the client fills in at run time ({exc})")

    async def run() -> ServerManifest:
        async with client:
            return await client.fetch_manifest()

    try:
        manifest = await asyncio.wait_for(run(), timeout=timeout)
    except asyncio.TimeoutError:
        return Fetched(entry, error=f"no tool list within {timeout:.0f}s")
    except Exception as exc:  # noqa: BLE001 -- one broken server must not stop the rest
        return Fetched(entry, error=str(exc).splitlines()[0][:300] if str(exc) else type(exc).__name__)
    manifest.server_name = entry.name  # the client's name for it; the stdio default is the command line
    return Fetched(entry, manifest=manifest)


async def _fetch_all(entries: list[ServerEntry], timeout: float, concurrency: int = 4) -> list[Fetched]:
    sem = asyncio.Semaphore(concurrency)

    async def one(e: ServerEntry) -> Fetched:
        async with sem:
            return await _fetch(e, timeout)

    return list(await asyncio.gather(*(one(e) for e in entries)))


def fetch_all(entries: list[ServerEntry], timeout: float = DEFAULT_TIMEOUT_S) -> list[Fetched]:
    return asyncio.run(_fetch_all(entries, timeout))


# ---- the lockfile ---------------------------------------------------------------------------------------------------


def unique_keys(entries: list[ServerEntry]) -> dict[str, ServerEntry]:
    """Key servers by name. The same server configured in two clients is one entry; two different servers that
    share a name are told apart by client."""
    keyed: dict[str, ServerEntry] = {}
    for e in entries:
        if e.name in keyed and launch_hash(keyed[e.name]) != launch_hash(e):
            keyed[f"{e.name} ({e.client})"] = e
        elif e.name not in keyed:
            keyed[e.name] = e
    return keyed


@dataclass
class LockedServer:
    client: str
    launch: str
    launch_hash: str
    manifest: ServerManifest

    def to_dict(self) -> dict[str, Any]:
        return {"client": self.client, "launch": self.launch, "launchHash": self.launch_hash,
                "toolCount": len(self.manifest.tools), "serverVersion": self.manifest.server_version,
                "tools": [t.to_dict() for t in self.manifest.tools]}

    @classmethod
    def from_dict(cls, name: str, d: dict[str, Any]) -> "LockedServer":
        return cls(client=d.get("client", ""), launch=d.get("launch", ""), launch_hash=d.get("launchHash", ""),
                   manifest=ServerManifest.from_dict({"server_name": name, "server_version": d.get("serverVersion", ""),
                                                      "tools": d.get("tools", [])}))


@dataclass
class Lockfile:
    servers: dict[str, LockedServer] = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps({
            "lockfileVersion": LOCK_VERSION,
            "generatedBy": f"mcpaudit {__version__}",
            "servers": {k: v.to_dict() for k, v in sorted(self.servers.items())},
        }, indent=2) + "\n"

    @classmethod
    def load(cls, path: Path) -> "Lockfile":
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise LockfileError(f"could not read {path}: {exc}") from None
        if not isinstance(doc, dict) or doc.get("lockfileVersion") != LOCK_VERSION:
            raise LockfileError(f"{path} is not an mcpaudit lockfile (lockfileVersion {LOCK_VERSION})")
        servers = doc.get("servers") or {}
        return cls({k: LockedServer.from_dict(k, v) for k, v in servers.items() if isinstance(v, dict)})


def build_lock(keyed: dict[str, ServerEntry], fetched: dict[str, Fetched], previous: Lockfile | None) -> Lockfile:
    lock = Lockfile()
    for key, entry in keyed.items():
        f = fetched[key]
        if f.manifest is not None:
            lock.servers[key] = LockedServer(entry.client, launch_label(entry), launch_hash(entry), f.manifest)
        elif previous and key in previous.servers:
            lock.servers[key] = previous.servers[key]  # could not start now: keep what was approved before
    return lock


# ---- checking -------------------------------------------------------------------------------------------------------


def check_lock(lock: Lockfile, keyed: dict[str, ServerEntry], fetched: dict[str, Fetched]) -> list[Finding]:
    findings: list[Finding] = []
    for key, entry in keyed.items():
        locked = lock.servers.get(key)
        if locked is None:
            if fetched[key].manifest is None:
                continue  # could not start it now either; the status lines say why
            findings.append(Finding(
                check="lock", tool=key, severity=Severity.MEDIUM, title="Server is not in the lockfile",
                detail=f"'{key}' ({launch_label(entry)}) was added to {entry.client} after the lockfile was made. "
                       f"Review it (mcpaudit scan), then run `mcpaudit lock` to record it."))
            continue
        if launch_hash(entry) != locked.launch_hash:
            findings.append(Finding(
                check="lock", tool=key, severity=Severity.MEDIUM, title="Launch command changed since lock",
                detail=f"Locked: {locked.launch}. Now: {launch_label(entry)}. A different version or command can "
                       f"bring different tools."))
        f = fetched[key]
        if f.manifest is not None:
            for d in diff_manifests(locked.manifest, f.manifest):
                d.tool = f"{key}/{d.tool}"
                findings.append(d)
    for key in lock.servers:
        if key not in keyed:
            findings.append(Finding(
                check="lock", tool=key, severity=Severity.LOW, title="Locked server is no longer configured",
                detail=f"'{key}' is in the lockfile but not in the checked configs. Run `mcpaudit lock` to drop it."))
    return findings
