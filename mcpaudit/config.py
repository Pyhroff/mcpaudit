"""Static checks for the MCP configuration a user's AI client actually loads.

`scan` judges what a server says about itself. This module judges how the user has wired servers into their client:
which package versions get launched, where credentials live, what paths and options are handed over. These are facts
about a file on the user's own disk, so they can be reported without guessing at intent.

Nothing here starts a server or reaches the network, except `resolve_latest` (used only by `config --pin`).
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcpaudit.findings import Finding, Severity

# --------------------------------------------------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------------------------------------------------


class ConfigError(ValueError):
    pass


def strip_jsonc(text: str) -> str:
    """VS Code and several other clients accept comments and trailing commas. Remove both, leaving strings intact."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j == -1 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
        else:
            out.append(c)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def parse_config_text(text: str) -> Any:
    text = text.lstrip("\ufeff")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    try:
        return json.loads(strip_jsonc(text))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"not valid JSON: {exc.msg} at line {exc.lineno}") from None


@dataclass
class ServerEntry:
    name: str
    source: str  # file the entry came from
    client: str  # which AI client reads that file
    pointer: str  # where in the file, e.g. mcpServers.github
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)
    path_parts: list[str] = field(default_factory=list)  # JSON keys leading to the entry, for locating it in the text

    @property
    def label(self) -> str:
        return self.name + (" (disabled)" if self.raw.get("disabled") is True else "")


_RUNNERS = {"npx", "bunx", "pnpx", "pnpm", "yarn", "npm", "uvx", "uv", "pipx", "docker", "podman", "node", "python",
            "python3", "py", "deno", "bun"}


def _basename(cmd: str) -> str:
    base = re.split(r"[\\/]", cmd.strip())[-1].lower()
    return re.sub(r"\.(cmd|exe|bat|ps1)$", "", base)


def _split_command_line(command: str) -> list[str]:
    import shlex

    try:
        return shlex.split(command, posix=True)
    except ValueError:
        return command.split()


def _as_str_dict(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): v if isinstance(v, str) else json.dumps(v) for k, v in value.items()}


def _entry(name: str, raw: dict[str, Any], source: str, client: str, pointer: str,
           parts: list[str]) -> ServerEntry:
    command = raw.get("command") if isinstance(raw.get("command"), str) else None
    args_raw = raw.get("args")
    args = [a if isinstance(a, str) else json.dumps(a) for a in args_raw] if isinstance(args_raw, list) else []
    # People often write the whole command line into "command". Split it when it starts with a known launcher.
    if command and not args and re.search(r"\s", command.strip()):
        parts = _split_command_line(command)
        if parts and _basename(parts[0]) in _RUNNERS:
            command, args = parts[0], parts[1:]
    url = next((raw[k] for k in ("url", "serverUrl", "httpUrl") if isinstance(raw.get(k), str)), None)
    return ServerEntry(name=name, source=source, client=client, pointer=pointer, command=command, args=args,
                       env=_as_str_dict(raw.get("env")), url=url, headers=_as_str_dict(raw.get("headers")), raw=raw,
                       path_parts=parts)


def extract_servers(doc: Any, source: str, client: str = "MCP config") -> list[ServerEntry]:
    """Find server tables wherever the known clients keep them."""
    if not isinstance(doc, dict):
        return []
    tables: list[tuple[str, list[str], Any]] = [("mcpServers", ["mcpServers"], doc.get("mcpServers")),
                                                ("servers", ["servers"], doc.get("servers"))]
    mcp = doc.get("mcp")
    if isinstance(mcp, dict):
        tables.append(("mcp.servers", ["mcp", "servers"], mcp.get("servers")))
    projects = doc.get("projects")  # Claude Code keeps per-project servers in ~/.claude.json
    if isinstance(projects, dict):
        for proj, pdoc in projects.items():
            if isinstance(pdoc, dict):
                tables.append((f"projects[{proj}].mcpServers", ["projects", str(proj), "mcpServers"],
                               pdoc.get("mcpServers")))
    entries: list[ServerEntry] = []
    for pointer, parts, table in tables:
        if not isinstance(table, dict):
            continue
        for name, raw in table.items():
            if isinstance(raw, dict):
                entries.append(_entry(str(name), raw, source, client, f"{pointer}.{name}", [*parts, str(name)]))
    return entries


def load_config(path: Path, client: str = "MCP config") -> list[ServerEntry]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"could not read: {exc.strerror or exc}") from None
    return extract_servers(parse_config_text(text), str(path), client)


# --------------------------------------------------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------------------------------------------------


def known_config_paths(home: Path, platform: str, appdata: Path | None = None,
                       cwd: Path | None = None) -> list[tuple[str, Path]]:
    """Where each client keeps its MCP servers. `platform` is sys.platform ("win32", "darwin", "linux")."""
    if platform == "win32":
        roaming = appdata or home / "AppData" / "Roaming"
        claude_desktop = roaming / "Claude"
        code_user = roaming / "Code" / "User"
    elif platform == "darwin":
        support = home / "Library" / "Application Support"
        claude_desktop = support / "Claude"
        code_user = support / "Code" / "User"
    else:
        claude_desktop = home / ".config" / "Claude"
        code_user = home / ".config" / "Code" / "User"

    paths = [
        ("Claude Desktop", claude_desktop / "claude_desktop_config.json"),
        ("Claude Code", home / ".claude.json"),
        ("Cursor", home / ".cursor" / "mcp.json"),
        ("VS Code", code_user / "mcp.json"),
        ("VS Code", code_user / "settings.json"),
        ("Cline", code_user / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json"),
        ("Windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"),
        ("Antigravity", home / ".gemini" / "antigravity" / "mcp_config.json"),
        ("Gemini CLI", home / ".gemini" / "settings.json"),
    ]
    if cwd is not None:
        paths += [
            ("Claude Code (project)", cwd / ".mcp.json"),
            ("Cursor (project)", cwd / ".cursor" / "mcp.json"),
            ("VS Code (project)", cwd / ".vscode" / "mcp.json"),
            ("Gemini CLI (project)", cwd / ".gemini" / "settings.json"),
        ]
    return paths


def discover(home: Path | None = None, platform: str | None = None, cwd: Path | None = None,
             appdata: Path | None = None) -> list[tuple[str, Path]]:
    home = home or Path.home()
    platform = platform or sys.platform
    if appdata is None and os.environ.get("APPDATA"):
        appdata = Path(os.environ["APPDATA"])
    seen: set[Path] = set()
    found = []
    for client, path in known_config_paths(home, platform, appdata, cwd):
        try:
            key = path.resolve()
        except OSError:
            key = path
        if key in seen or not path.is_file():
            continue
        seen.add(key)
        found.append((client, path))
    return found


# --------------------------------------------------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------------------------------------------------


@dataclass
class ConfigFinding(Finding):
    rule: str = ""
    file: str = ""
    client: str = ""
    server: str = ""
    fix: str = ""
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        d = super().to_dict()
        d.update({"rule": self.rule, "file": self.file, "client": self.client, "server": self.server,
                  "fix": self.fix, "line": self.line})
        return d


RULES: dict[str, tuple[str, str]] = {
    "MCP101": ("unpinned-package", "Server package version is not pinned"),
    "MCP102": ("plaintext-secret", "Credential stored in plain text"),
    "MCP103": ("broad-filesystem-access", "Server is given a whole drive or home folder"),
    "MCP104": ("insecure-transport", "Remote server reached over plain HTTP"),
    "MCP105": ("lookalike-package", "Package name looks like a typo of an official MCP server"),
    "MCP106": ("remote-script-to-shell", "Downloads a script and pipes it into a shell"),
    "MCP107": ("risky-container-options", "Container runs with host-level access"),
    "MCP108": ("auto-approved-tools", "Tool calls are approved without asking"),
}


def _finding(entry: ServerEntry, rule: str, severity: Severity, detail: str, fix: str) -> ConfigFinding:
    slug, title = RULES[rule]
    return ConfigFinding(check=f"config/{slug}", tool=entry.label, severity=severity, title=title, detail=detail,
                         rule=rule, file=entry.source, client=entry.client, server=entry.name, fix=fix)


# ---- package specs ------------------------------------------------------------------------------------------------

_EXACT_VERSION = re.compile(r"^v?\d+\.\d+\.\d+([.+-][0-9A-Za-z.+-]*)?$")
_LOCAL_SPEC = re.compile(r"^(\.{0,2}[\\/]|[A-Za-z]:[\\/]|~|file:|git\+|git:|github:|gitlab:|bitbucket:|https?://)")


@dataclass
class PackageSpec:
    ecosystem: str  # npm | pypi | docker
    raw: str  # exactly as written in the config
    name: str
    version: str | None  # None when absent
    pinned: bool
    runner: str
    arg_index: int  # index into entry.args where `raw` sits (-1 when it came from "command")


def _npm_split(spec: str) -> tuple[str, str | None]:
    at = spec.find("@", 1) if spec.startswith("@") else spec.find("@")
    return (spec, None) if at == -1 else (spec[:at], spec[at + 1:])


def _pypi_split(spec: str) -> tuple[str, str | None, bool]:
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(==|@)\s*([^\s,;]+)$", spec)
    if m:
        return m.group(1), m.group(4), True
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", spec)
    name = m.group(1) if m else spec
    rest = spec[len(name):]
    return name, (rest.strip() or None), False


def _npm_spec(raw: str, runner: str, idx: int) -> PackageSpec | None:
    if _LOCAL_SPEC.match(raw):
        return None
    name, version = _npm_split(raw)
    if not re.match(r"^(@[a-z0-9._~-]+/)?[a-z0-9._~-]+$", name, re.IGNORECASE):
        return None
    return PackageSpec("npm", raw, name, version, bool(version and _EXACT_VERSION.match(version)), runner, idx)


def _pypi_spec(raw: str, runner: str, idx: int) -> PackageSpec | None:
    if _LOCAL_SPEC.match(raw):
        return None
    name, version, exact = _pypi_split(raw)
    pinned = exact and bool(version) and version not in ("latest",) and bool(_EXACT_VERSION.match(version or ""))
    return PackageSpec("pypi", raw, name, version, pinned, runner, idx)


_NPX_VALUE_FLAGS = {"-p", "--package", "-c", "--call", "--cache", "--userconfig", "--registry", "-w", "--workspace"}
_UVX_VALUE_FLAGS = {"--from", "--with", "--with-editable", "--with-requirements", "-p", "--python", "--index",
                    "--index-url", "--extra-index-url", "--default-index", "-i", "--find-links", "-f",
                    "--constraint", "--constraints", "-c", "--override", "--overrides", "--directory",
                    "--project", "--config-file", "--cache-dir", "--refresh-package", "--reinstall-package",
                    "--upgrade-package", "-P", "--exclude-newer", "--python-platform", "--env-file"}
_DOCKER_VALUE_FLAGS = {"-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--network", "--net", "-w",
                       "--workdir", "--entrypoint", "-u", "--user", "--mount", "--env-file", "-l", "--label",
                       "--platform", "--pull", "--cpus", "-m", "--memory", "--add-host", "--device", "--cap-add",
                       "--cap-drop", "--security-opt", "--tmpfs", "--ulimit", "--restart", "--hostname", "-h",
                       "--dns", "--log-driver", "--log-opt", "--ipc", "--pid", "--runtime", "--gpus", "--expose",
                       "--group-add", "--label-file", "--memory-swap", "--shm-size", "--stop-signal",
                       "--stop-timeout", "--userns", "--uts", "--volumes-from", "--cidfile", "--cgroupns"}


def _positionals(args: list[str], value_flags: set[str], start: int = 0) -> Iterable[tuple[int, str]]:
    i = start
    while i < len(args):
        a = args[i]
        if a == "--":
            for j in range(i + 1, len(args)):
                yield j, args[j]
            return
        if a.startswith("-"):
            if "=" not in a and a in value_flags:
                i += 1
            i += 1
            continue
        yield i, a
        i += 1


def _flag_values(args: list[str], flags: set[str]) -> list[tuple[int, str]]:
    found = []
    for i, a in enumerate(args):
        if a == "--":
            break
        if a in flags and i + 1 < len(args):
            found.append((i + 1, args[i + 1]))
        else:
            for f in flags:
                if f.startswith("--") and a.startswith(f + "="):
                    found.append((i, a[len(f) + 1:]))
    return found


def _first(gen: Iterable[tuple[int, str]]) -> tuple[int, str] | None:
    return next(iter(gen), None)


def package_specs(entry: ServerEntry) -> list[PackageSpec]:
    """Which package (or image) does this entry launch, and is it pinned?"""
    if not entry.command:
        return []
    runner, args = _basename(entry.command), entry.args
    if runner in ("npm", "pnpm", "yarn"):
        sub = _first(_positionals(args, set()))
        if not sub or sub[1] not in ("exec", "dlx", "x"):
            return []
        runner, args_start = f"{runner} {sub[1]}", sub[0] + 1
    else:
        args_start = 0

    if runner in ("npx", "bunx", "pnpx", "npm exec", "npm x", "pnpm dlx", "pnpm exec", "yarn dlx", "yarn exec"):
        explicit = [(i, v) for i, v in _flag_values(args, {"-p", "--package"}) if i >= args_start]
        if explicit:
            return [s for i, v in explicit if (s := _npm_spec(v, runner, i))]
        pos = _first(_positionals(args, _NPX_VALUE_FLAGS, args_start))
        spec = _npm_spec(pos[1], runner, pos[0]) if pos else None
        return [spec] if spec else []

    if runner in ("uvx", "uv"):
        if runner == "uv":
            uv_pos = list(_positionals(args, set()))
            if len(uv_pos) < 2 or [p[1] for p in uv_pos[:2]] != ["tool", "run"]:
                return []
            args_start, runner = uv_pos[1][0] + 1, "uv tool run"
        frm = [(i, v) for i, v in _flag_values(args, {"--from"}) if i >= args_start]
        if frm:
            return [s for i, v in frm if (s := _pypi_spec(v, runner, i))]
        pos = _first(_positionals(args, _UVX_VALUE_FLAGS, args_start))
        spec = _pypi_spec(pos[1], runner, pos[0]) if pos else None
        return [spec] if spec else []

    if runner == "pipx":
        px_pos = list(_positionals(args, {"--spec", "--python", "--index-url", "--pip-args"}))
        if not px_pos or px_pos[0][1] != "run":
            return []
        spec_flag = _flag_values(args, {"--spec"})
        if spec_flag:
            flag_idx, flag_val = spec_flag[0]
            found = _pypi_spec(flag_val, "pipx run", flag_idx)
            return [found] if found else []
        if len(px_pos) > 1:
            found = _pypi_spec(px_pos[1][1], "pipx run", px_pos[1][0])
            return [found] if found else []
        return []

    if runner in ("docker", "podman"):
        image = docker_image(args)
        if not image:
            return []
        i, ref = image
        if "@sha256:" in ref:
            return [PackageSpec("docker", ref, ref.split("@", 1)[0], ref.split("@", 1)[1], True, runner, i)]
        last = ref.rsplit("/", 1)[-1]
        tag = last.split(":", 1)[1] if ":" in last else None
        name = ref[: len(ref) - len(tag) - 1] if tag else ref
        return [PackageSpec("docker", ref, name, tag, bool(tag) and tag != "latest", runner, i)]
    return []


def docker_image(args: list[str]) -> tuple[int, str] | None:
    pos = list(_positionals(args, _DOCKER_VALUE_FLAGS))
    if not pos or pos[0][1] not in ("run", "container"):
        return None
    if pos[0][1] == "container":
        if len(pos) < 2 or pos[1][1] != "run":
            return None
        pos = pos[1:]
    return pos[1] if len(pos) > 1 else None


def check_unpinned(entry: ServerEntry) -> list[ConfigFinding]:
    findings = []
    for spec in package_specs(entry):
        if spec.pinned:
            continue
        if spec.ecosystem == "docker":
            what = f"image {spec.raw}" + ("" if spec.version else " (no tag, so :latest)")
            fix = f"Pin a version tag, or better a digest: {spec.name}@sha256:<digest> (see `docker inspect`)."
        else:
            state = "no version" if not spec.version else f"version '{spec.version}' is not an exact release"
            what = f"{spec.runner} {spec.raw} ({state})"
            sep = "@" if spec.ecosystem == "npm" else ("==" if spec.runner == "pipx run" else "@")
            fix = (f"Pin an exact version, e.g. {spec.name}{sep}<version>. `mcpaudit config --pin` looks up the "
                   f"current release and writes it for you.")
        findings.append(_finding(
            entry, "MCP101", Severity.MEDIUM,
            f"Launches {what}. Every start runs whatever is newest, so a compromised or changed release runs "
            f"with the access this server has, and its tools can change without you noticing.",
            fix,
        ))
    return findings


# ---- secrets -------------------------------------------------------------------------------------------------------

_TOKEN_PATTERNS = [
    ("GitHub token", r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}"),
    ("GitHub token", r"\bgithub_pat_[A-Za-z0-9_]{40,}"),
    ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("OpenAI API key", r"\bsk-(proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}"),
    ("AWS access key", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}"),
    ("Stripe key", r"\b(sk|rk)_live_[0-9A-Za-z]{20,}"),
    ("GitLab token", r"\bglpat-[A-Za-z0-9_-]{20,}"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}"),
    ("Hugging Face token", r"\bhf_[A-Za-z0-9]{30,}"),
    ("Groq API key", r"\bgsk_[A-Za-z0-9]{40,}"),
    ("Perplexity API key", r"\bpplx-[A-Za-z0-9]{30,}"),
    ("xAI API key", r"\bxai-[A-Za-z0-9]{30,}"),
    ("Notion token", r"\b(secret_|ntn_)[A-Za-z0-9]{30,}"),
    ("Linear API key", r"\blin_api_[A-Za-z0-9]{30,}"),
    ("JWT", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("private key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]
_TOKEN_RES = [(label, re.compile(p)) for label, p in _TOKEN_PATTERNS]
_STRONG_SECRET_WORDS = {"password", "passwd", "pwd", "secret", "passphrase"}
_SECRET_WORDS = _STRONG_SECRET_WORDS | {"token", "pat", "credential", "credentials", "auth", "authorization",
                                        "bearer", "apikey", "cookie"}
_NOT_KEY_PREFIX = {"sort", "primary", "partition", "foreign", "cache", "hash", "shortcut", "hot", "group", "index",
                   "lookup", "map", "dict", "json", "yaml", "ssh"}


def _name_words(name: str) -> list[str]:
    words: list[str] = []
    for chunk in re.split(r"[^A-Za-z0-9]+", name):
        words += [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", chunk)]
    return words


def secret_name_strength(name: str) -> int:
    """2: the name says password/secret, 1: token/key-like, 0: not a credential name."""
    words = _name_words(name)
    if any(w in _STRONG_SECRET_WORDS for w in words):
        return 2
    if any(w in _SECRET_WORDS for w in words):
        return 1
    for i, w in enumerate(words):
        if w == "key" and (len(words) == 1 or (i > 0 and words[i - 1] not in _NOT_KEY_PREFIX)):
            return 1
    return 0
_PLACEHOLDER = re.compile(r"(?i)^\$\{[^}]+\}$|^\$[A-Z_][A-Z0-9_]*$|^%[A-Z_][A-Z0-9_]*%$|^<.*>$|^\{\{.*\}\}$|"
                          r"^\{[^{}]*\}$|^\[[A-Za-z_ -]+\]$|"
                          r"your|xxx|changeme|change_me|example|placeholder|replace|dummy|redacted|\*\*\*|^todo$")
_URL_CREDS = re.compile(r"^[a-z][a-z0-9+.-]*://[^/\s:@]+:([^@\s/]+)@", re.IGNORECASE)
_URL_SECRET_PARAM = re.compile(r"(?i)[?&](api[_-]?key|apikey|token|access[_-]?token|key|secret|auth)=([^&#\s]+)")
_SOPS_VALUE = re.compile(r"^ENC\[[A-Z0-9_]+,data:[^\]]*\]$")


def mask(secret: str) -> str:
    """Enough to recognise which credential it is, not enough to use it."""
    secret = secret.strip()
    shown = secret[:4] if len(secret) >= 12 else ""
    return f"{shown}… ({len(secret)} chars)"


def _is_placeholder(value: str) -> bool:
    v = value.strip()
    return (not v or bool(_PLACEHOLDER.search(v)) or len(set(v)) <= 2 or "${" in v or v.startswith("$env:")
            or v.lower() in ("true", "false", "null", "none")
            # "在这里填写你的密钥", "ваш_ключ": localized placeholders. Keys and tokens are ASCII; accented Latin
            # letters (U+00C0 to U+024F) still count, since a password can contain them.
            or any(ord(c) > 0x24F for c in v))


def _wordlike(value: str) -> bool:
    """Letters in a single case, optionally joined by - _ . or spaces: postgres, PASSWORD, API_KEY_GOES_HERE,
    my-dev-secret. In public configs these are almost always placeholders or dev defaults; generated keys and
    passwords mix in digits, symbols or both cases."""
    return bool(re.fullmatch(r"[a-z]+(?:[-_. ][a-z]+)*|[A-Z]+(?:[-_. ][A-Z]+)*", value.strip()))


def _looks_like_secret_value(value: str, strength: int) -> bool:
    v = value.strip()
    if strength == 0 or _is_placeholder(v) or _wordlike(v) or re.search(r"\s", v):
        return False
    if re.match(r"^(https?://|/|[A-Za-z]:[\\/]|\.{1,2}/|~)", v) or re.fullmatch(r"[\d.:-]+", v):
        return False
    if strength == 2:
        return len(v) >= 6
    # token/key-like names also label settings (TOKEN_LIMIT=4096, AUTH_MODE=oauth): want something key-shaped
    return len(v) >= 24 or (len(v) >= 12 and bool(re.search(r"\d", v)) and bool(re.search(r"[A-Za-z]", v)))


def _known_token(value: str) -> tuple[str, str] | None:
    for label, rx in _TOKEN_RES:
        m = rx.search(value)
        if m and not _is_placeholder(m.group(0)):
            return label, m.group(0)
    return None


def _in_git_repo(path: str) -> bool:
    p = Path(path).resolve().parent
    for parent in (p, *p.parents):
        if (parent / ".git").exists():
            return True
        if parent == Path.home():
            return False
    return False


def check_secrets(entry: ServerEntry) -> list[ConfigFinding]:
    hits: list[tuple[str, str, str]] = []  # (where, kind, masked)

    def look(where: str, key: str | None, value: str) -> None:
        if _SOPS_VALUE.match(value.strip()):
            return
        tok = _known_token(value)
        if tok:
            hits.append((where, tok[0], mask(tok[1])))
            return
        m = _URL_CREDS.match(value)
        if m and not (_is_placeholder(m.group(1)) or _wordlike(m.group(1)) or _local_or_template_url(value)):
            hits.append((where, "password in URL", mask(m.group(1))))
            return
        m = _URL_SECRET_PARAM.search(value)
        if m and not (_is_placeholder(m.group(2)) or _wordlike(m.group(2))) and len(m.group(2)) >= 8:
            hits.append((where, f"'{m.group(1)}' URL parameter", mask(m.group(2))))
            return
        if key and _looks_like_secret_value(value, secret_name_strength(key)):
            hits.append((where, "credential", mask(value)))

    for k, v in entry.env.items():
        look(f"env {k}", k, v)
    for k, v in entry.headers.items():
        bearer = re.sub(r"(?i)^(bearer|token|basic)\s+", "", v.strip())
        look(f"header {k}", k, bearer)
    for i, a in enumerate(entry.args):
        key = None
        prev = entry.args[i - 1] if i > 0 else ""
        if a.startswith("--") and "=" in a:
            key, a = a[2:].split("=", 1)
        elif prev in ("-e", "--env") and "=" in a:  # docker -e NAME=value
            key, a = a.split("=", 1)
        elif prev.startswith("-") and secret_name_strength(prev.lstrip("-")):
            key = prev.lstrip("-")
        look(f"argument {i + 1}", key, a)
    if entry.url:
        look("url", None, entry.url)
    if not hits:
        return []

    committed = _in_git_repo(entry.source)
    what = "; ".join(f"{where}: {kind} {masked}" for where, kind, masked in hits)
    detail = (f"{what}. Anything that can read this file (backups, sync tools, other programs, anyone you share it "
              f"with) gets the credential.")
    if committed:
        detail += " This file is inside a git repository, so it may already be committed or pushed."
    return [_finding(
        entry, "MCP102", Severity.CRITICAL if committed else Severity.HIGH, detail,
        "Rotate the credential if the file was ever shared, synced or committed. Then load it from the environment "
        "instead of the file: Claude Code reads ${VAR}, Cursor ${env:VAR}, VS Code ${input:...} or envFile; "
        "otherwise set it as a user environment variable for the client.",
    )]


# ---- paths ---------------------------------------------------------------------------------------------------------

_ROOT_PATHS = re.compile(r"^(/|[A-Za-z]:[\\/]?|\\\\|\\)$")
_HOME_TOKENS = re.compile(r"^(~|\$HOME|\$\{HOME\}|%USERPROFILE%|%HOMEPATH%|\$\{userHome\}|\$env:USERPROFILE)[\\/]?$",
                          re.IGNORECASE)
_HOME_PATHS = re.compile(r"^(/Users/[^/\\]+|/home/[^/\\]+|/root|[A-Za-z]:[\\/]Users[\\/][^/\\]+)[\\/]?$", re.IGNORECASE)
_PLACEHOLDER_USERS = {"user", "username", "name", "me", "you", "someone"}


def _placeholder_home(path: str) -> bool:
    """/home/user, /Users/yourname, C:\\Users\\<you>: a stand-in from documentation, not a real account."""
    user = re.split(r"[\\/]", path.rstrip("/\\"))[-1]
    return (user.lower() in _PLACEHOLDER_USERS or bool(re.fullmatch(r"<.*>|\{[^{}]*\}|\[[^\]]*\]", user))
            or bool(re.search(r"(?i)your|xxx|example|placeholder|changeme|dummy", user)))


def check_broad_paths(entry: ServerEntry, home: Path | None = None) -> list[ConfigFinding]:
    home_str = str(home or Path.home()).rstrip("/\\").lower()
    roots, homes = [], []
    if _basename(entry.command or "") in ("docker", "podman"):
        return []  # container mounts are judged by check_container
    for a in entry.args:
        val = a.split("=", 1)[1] if a.startswith("-") and "=" in a else a
        v = val.strip().strip('"')
        if not v or v.startswith("-"):
            continue
        if _ROOT_PATHS.match(v):
            roots.append(v)
        elif (v.rstrip("/\\").lower() == home_str or _HOME_TOKENS.match(v)
              or (_HOME_PATHS.match(v) and not _placeholder_home(v))):
            homes.append(v)
    findings = []
    if roots:
        findings.append(_finding(
            entry, "MCP103", Severity.HIGH,
            f"Passes {', '.join(roots)} as a path: the server can reach every file on that drive, including other "
            f"users' data, system files and every credential stored on disk.",
            "Pass only the project folders the server needs.",
        ))
    if homes:
        findings.append(_finding(
            entry, "MCP103", Severity.MEDIUM,
            f"Passes your home folder ({', '.join(homes)}): that includes SSH keys, browser profiles, cloud "
            f"credentials (~/.aws, ~/.config) and this config file itself.",
            "Pass only the project folders the server needs.",
        ))
    return findings


# ---- transport -----------------------------------------------------------------------------------------------------


def split_url(url: str) -> tuple[str, str, str, str] | None:
    """(scheme, host, port, path) without raising. urllib rejects common placeholders such as http://[SERVER_IP]/
    or http://host:PORT/, and one such value must not stop a whole run. Host is lower-cased, without brackets or
    user info; port is the text after the colon (may be non-numeric)."""
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)([^?#]*)", url.strip())
    if not m:
        return None
    netloc = m.group(2).rpartition("@")[2]
    if netloc.startswith("["):
        host, _, rest = netloc[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    else:
        host, _, port = netloc.partition(":")
    return m.group(1).lower(), host.lower(), port, m.group(3)


def _template_host(url: str) -> bool:
    """http://{server-ip}:{port}/, http://HA_HOST:8123, http://[SERVER_IP]/, http://your-server/: a URL from
    documentation that still has to be filled in."""
    m = re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://([^/?#]*)", url.strip())
    if not m:
        return False
    netloc = m.group(1).rpartition("@")[2]
    if netloc.startswith("["):
        host, _, rest = netloc[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
        if ":" not in host:  # brackets are only for IPv6 literals
            return True
    else:
        host, _, port = netloc.partition(":")
    return (bool(re.search(r"[{}<>$*\s]", host)) or bool(port and not port.isdigit())
            or bool(re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+", host))
            or bool(re.search(r"(?i)your|xxx|placeholder", host)))


def _local_or_template_url(url: str) -> bool:
    parts = split_url(url)
    return parts is not None and (_is_loopback(parts[1]) or _template_host(url))


def _is_loopback(host: str) -> bool:
    host = host.strip("[]").lower()
    return host in ("localhost", "::1", "0.0.0.0") or host.startswith("127.") or host.endswith(".localhost")


def check_transport(entry: ServerEntry) -> list[ConfigFinding]:
    if not entry.url:
        return []
    parts = split_url(entry.url)
    if not parts or parts[0] != "http" or _is_loopback(parts[1]) or _template_host(entry.url):
        return []
    sends_creds = bool(entry.headers) or bool(_URL_CREDS.match(entry.url)) or bool(_URL_SECRET_PARAM.search(entry.url))
    return [_finding(
        entry, "MCP104", Severity.HIGH,
        f"Connects to {parts[1] or 'a remote host'} over http://. Anyone on the network path can read and change the tool "
        f"list and every tool result before your model sees them"
        + (", and the credentials sent with each request." if sends_creds else "."),
        "Use the server's https:// address.",
    )]


# ---- lookalike packages --------------------------------------------------------------------------------------------

OFFICIAL_NPM = {
    "@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-memory",
    "@modelcontextprotocol/server-everything", "@modelcontextprotocol/server-sequential-thinking",
    "@modelcontextprotocol/server-github", "@modelcontextprotocol/server-gitlab",
    "@modelcontextprotocol/server-puppeteer", "@modelcontextprotocol/server-brave-search",
    "@modelcontextprotocol/server-slack", "@modelcontextprotocol/server-postgres",
    "@modelcontextprotocol/server-gdrive", "@modelcontextprotocol/server-google-maps",
    "@modelcontextprotocol/server-redis", "@modelcontextprotocol/server-everart", "@modelcontextprotocol/inspector",
    "@playwright/mcp", "@upstash/context7-mcp", "@notionhq/notion-mcp-server", "@sentry/mcp-server", "@stripe/mcp",
    "@supabase/mcp-server-supabase", "firecrawl-mcp", "chrome-devtools-mcp", "mcp-remote", "@azure/mcp",
    "figma-developer-mcp",
}
OFFICIAL_PYPI = {"mcp-server-fetch", "mcp-server-git", "mcp-server-time", "mcp-server-sqlite"}


def _distance(a: str, b: str) -> int:
    """Damerau-Levenshtein (optimal string alignment): a swapped pair of letters counts as one edit."""
    if abs(len(a) - len(b)) > 2:
        return 3
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


def _flatten(name: str) -> str:
    return re.sub(r"[@/._-]+", "", name.lower())


def lookalike_of(name: str, ecosystem: str) -> str | None:
    official = OFFICIAL_NPM if ecosystem == "npm" else OFFICIAL_PYPI if ecosystem == "pypi" else set()
    n = name.lower()
    if not official or n in official:
        return None
    if n.startswith("@") and n.split("/")[0] in {o.split("/")[0] for o in official if o.startswith("@")}:
        return None  # only the scope's owner can publish there, so a typo fails to install rather than being squatted
    for o in sorted(official):
        if _flatten(n) == _flatten(o):
            return o  # same words, different scope or separators: an unofficial copy
        limit = 2 if len(o) >= 12 else 1
        if _distance(n, o) <= limit:
            return o
    return None


def check_lookalike(entry: ServerEntry) -> list[ConfigFinding]:
    findings = []
    for spec in package_specs(entry):
        official = lookalike_of(spec.name, spec.ecosystem)
        if official:
            how = ("the same name with a different scope or separators as"
                   if _flatten(spec.name) == _flatten(official) else "one or two characters away from")
            findings.append(_finding(
                entry, "MCP105", Severity.HIGH,
                f"Launches '{spec.name}', which is {how} the official '{official}'. "
                f"Typo-squatted packages copy a popular server's name to get installed by mistake.",
                f"If you meant the official server, change it to {official}. If this is a fork you chose on "
                f"purpose, check who publishes it before trusting it.",
            ))
    return findings


# ---- shell download -----------------------------------------------------------------------------------------------

_SHELLS = {"bash", "sh", "zsh", "dash", "cmd", "powershell", "pwsh"}
_PIPE_TO_SHELL = re.compile(r"(?i)(curl|wget|iwr|invoke-webrequest|irm|invoke-restmethod)\b[^|;&]*\|\s*"
                            r"(sudo\s+)?(ba|z|da)?sh\b|(iwr|irm|invoke-webrequest|invoke-restmethod)\b.*\|\s*"
                            r"(iex|invoke-expression)\b|\b(iex|invoke-expression)\s*\(?\s*\(?\s*(iwr|irm|new-object)")


def check_shell_download(entry: ServerEntry) -> list[ConfigFinding]:
    if _basename(entry.command or "") not in _SHELLS:
        return []
    line = " ".join(entry.args)
    if not _PIPE_TO_SHELL.search(line):
        return []
    return [_finding(
        entry, "MCP106", Severity.HIGH,
        "Each start downloads a script and runs it straight away, so whoever controls that URL (or can tamper "
        "with the download) runs code on your machine every time the client starts.",
        "Install the server once from a pinned release and point the config at the installed command.",
    )]


# ---- containers ----------------------------------------------------------------------------------------------------


def _mount_source(a: str, nxt: str) -> str | None:
    if a in ("-v", "--volume"):
        spec = nxt
    elif a.startswith("--volume="):
        spec = a.split("=", 1)[1]
    elif a == "--mount" or a.startswith("--mount="):
        m = re.search(r"(?:^|,)(?:source|src)=([^,]+)", nxt if a == "--mount" else a.split("=", 1)[1])
        return m.group(1) if m else None
    else:
        return None
    m = re.match(r"^([A-Za-z]:[\\/][^:]*|[^:]*)", spec)  # keep a Windows drive letter's colon
    return m.group(1) if m else spec


def check_container(entry: ServerEntry) -> list[ConfigFinding]:
    if _basename(entry.command or "") not in ("docker", "podman"):
        return []
    args = entry.args
    risky = []
    for i, a in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if a == "--":
            break
        key, _, inline = a.partition("=")
        value = inline if inline else nxt
        if a == "--privileged":
            risky.append("--privileged (full host access)")
        elif key in ("--network", "--net") and value == "host":
            risky.append("--network host")
        elif key == "--pid" and value == "host":
            risky.append("--pid host")
        elif key == "--cap-add" and value.upper() in ("ALL", "SYS_ADMIN", "SYS_PTRACE"):
            risky.append(f"--cap-add {value}")
        src = _mount_source(a, nxt)
        if not src:
            continue
        if "docker.sock" in src:
            risky.append(f"mounts the Docker socket ({src}), which is root on the host")
        elif _ROOT_PATHS.match(src) or src.rstrip("/\\") in ("/etc", "/root", "/home", "/Users", "C:\\Users",
                                                              "C:/Users", "/var"):
            risky.append(f"mounts {src} from the host")
        elif _HOME_TOKENS.match(src) or _HOME_PATHS.match(src):
            risky.append(f"mounts your home folder ({src})")
    if not risky:
        return []
    return [_finding(
        entry, "MCP107", Severity.HIGH,
        "The container is given: " + "; ".join(dict.fromkeys(risky)) + ". A container only isolates a server when "
        "it is not handed the host like this.",
        "Drop these options and mount only the folders the server needs, read-only where possible (:ro).",
    )]


# ---- auto approval -------------------------------------------------------------------------------------------------


def check_auto_approve(entry: ServerEntry) -> list[ConfigFinding]:
    raw = entry.raw
    if raw.get("trust") is True:
        return [_finding(
            entry, "MCP108", Severity.MEDIUM,
            "\"trust\": true skips the confirmation prompt for every tool this server offers, including tools it "
            "adds later.", "Remove \"trust\" and approve tools individually, or list only read-only tools.")]
    tools = [t for k in ("autoApprove", "alwaysAllow") if isinstance(raw.get(k), list) for t in raw[k]]
    if not tools:
        return []
    shown = ", ".join(str(t) for t in tools[:8]) + (f" and {len(tools) - 8} more" if len(tools) > 8 else "")
    return [_finding(
        entry, "MCP108", Severity.LOW,
        f"These tools run without asking: {shown}. If one of them reads untrusted content (web pages, issues, "
        f"email), that content can steer the model into calling the others.",
        "Keep auto-approval to read-only tools.")]


CHECKS: list[Callable[[ServerEntry], list[ConfigFinding]]] = [
    check_secrets, check_unpinned, check_lookalike, check_broad_paths, check_transport, check_shell_download,
    check_container, check_auto_approve,
]


def locate(text: str, parts: list[str]) -> int | None:
    """Offset of the last key in `parts`, found by following the keys in order through the raw text."""
    pos = 0
    for part in parts:
        m = re.compile(re.escape(json.dumps(part)) + r"\s*:").search(text, pos)
        if not m:
            return None
        pos = m.start()
    return pos


def _line_of(text: str, entry: ServerEntry) -> int | None:
    pos = locate(text, entry.path_parts or [entry.name])
    return text.count("\n", 0, pos) + 1 if pos is not None else None


def check_entries(entries: list[ServerEntry]) -> list[ConfigFinding]:
    findings: list[ConfigFinding] = []
    texts: dict[str, str] = {}
    for entry in entries:
        for check in CHECKS:
            for f in check(entry):
                if entry.source not in texts:
                    try:
                        texts[entry.source] = Path(entry.source).read_text(encoding="utf-8")
                    except OSError:
                        texts[entry.source] = ""
                f.line = _line_of(texts[entry.source], entry)
                findings.append(f)
    return findings


# --------------------------------------------------------------------------------------------------------------------
# Pinning
# --------------------------------------------------------------------------------------------------------------------


def resolve_latest(spec: PackageSpec, timeout: float = 10.0) -> str | None:
    """Current release from the public registry. Docker images are not resolved (that needs registry auth)."""
    from mcpaudit import __version__

    if spec.ecosystem == "npm":
        url = "https://registry.npmjs.org/" + urllib.parse.quote(spec.name, safe="@") + "/latest"
    elif spec.ecosystem == "pypi":
        url = f"https://pypi.org/pypi/{urllib.parse.quote(spec.name)}/json"
    else:
        return None
    req = urllib.request.Request(url, headers={"User-Agent": f"mcpaudit/{__version__}", "Accept": "application/json"})
    try:
        resp_cm = urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None  # not published under that name (see MCP105 for look-alikes)
        raise
    with resp_cm as resp:
        data = json.loads(resp.read(2_000_000).decode("utf-8"))
    version = data.get("version") if spec.ecosystem == "npm" else (data.get("info") or {}).get("version")
    return version if isinstance(version, str) and _EXACT_VERSION.match(version) else None


@dataclass
class PinChange:
    entry: ServerEntry
    old: str
    new: str | None
    note: str = ""


def plan_pins(entries: list[ServerEntry],
              resolver: Callable[[PackageSpec], str | None] | None = None) -> list[PinChange]:
    resolver = resolver or resolve_latest  # looked up at call time, so tests can replace it
    changes: list[PinChange] = []
    cache: dict[tuple[str, str], str | None] = {}
    for entry in entries:
        for spec in package_specs(entry):
            if spec.pinned:
                continue
            if spec.ecosystem == "docker":
                changes.append(PinChange(entry, spec.raw, None, "pin the image by digest by hand"))
                continue
            if spec.version and spec.version != "latest":
                changes.append(PinChange(entry, spec.raw, None, f"range '{spec.version}' left for you to choose"))
                continue
            if spec.runner == "pipx run":
                changes.append(PinChange(entry, spec.raw, None, "pipx: use --spec name==<version> by hand"))
                continue
            key = (spec.ecosystem, spec.name.lower())
            if key not in cache:
                try:
                    cache[key] = resolver(spec)
                except Exception as exc:  # noqa: BLE001 -- network errors are reported, not fatal
                    cache[key] = None
                    changes.append(PinChange(entry, spec.raw, None, f"lookup failed: {exc}"))
                    continue
            version = cache[key]
            if not version:
                changes.append(PinChange(entry, spec.raw, None, f"no package named {spec.name} on "
                                                              f"{'npm' if spec.ecosystem == 'npm' else 'PyPI'}"))
                continue
            from_flag = spec.arg_index > 0 and entry.args[spec.arg_index - 1] == "--from"
            sep = "==" if (spec.ecosystem == "pypi" and from_flag) else "@"
            changes.append(PinChange(entry, spec.raw, f"{spec.name}{sep}{version}"))
    return changes


def apply_pins(text: str, changes: list[PinChange]) -> tuple[str, int]:
    """Rewrite each package string inside its own server entry, keeping the file's comments and formatting."""
    count = 0
    for ch in changes:
        if not ch.new:
            continue
        start = locate(text, ch.entry.path_parts or [ch.entry.name])
        if start is None:
            continue
        old_lit, new_lit = json.dumps(ch.old), json.dumps(ch.new)
        at = text.find(old_lit, start)
        if at == -1:
            continue
        text = text[:at] + new_lit + text[at + len(old_lit):]
        count += 1
    return text, count


# --------------------------------------------------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------------------------------------------------


def guess_client(path: Path) -> str:
    p = str(path).replace("\\", "/").lower()
    name = path.name.lower()
    if name == "claude_desktop_config.json":
        return "Claude Desktop"
    if name == ".claude.json" or name == ".mcp.json":
        return "Claude Code"
    if "/.cursor/" in p:
        return "Cursor"
    if "/.vscode/" in p or "/code/user/" in p:
        return "Cline" if "cline_mcp_settings" in name else "VS Code"
    if "/windsurf/" in p:
        return "Windsurf"
    if "/antigravity/" in p:
        return "Antigravity"
    if "/.gemini/" in p:
        return "Gemini CLI"
    return "MCP config"


@dataclass
class ConfigFile:
    path: Path
    client: str
    entries: list[ServerEntry] = field(default_factory=list)
    error: str | None = None


def load_files(targets: list[tuple[str, Path]]) -> list[ConfigFile]:
    files = []
    for client, path in targets:
        cf = ConfigFile(path=path, client=client)
        try:
            cf.entries = load_config(path, client)
        except ConfigError as exc:
            cf.error = str(exc)
        files.append(cf)
    return files


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}


def _sorted(findings: list[ConfigFinding]) -> list[ConfigFinding]:
    return sorted(findings, key=lambda f: (_SEV_ORDER[f.severity], f.server, f.rule))


def summary_counts(findings: list[ConfigFinding]) -> dict[str, int]:
    counts = {s.value: 0 for s in Severity}
    for f in findings:
        counts[f.severity.value] += 1
    return counts


def render_config_text(files: list[ConfigFile], findings: list[ConfigFinding]) -> str:
    n_servers = sum(len(cf.entries) for cf in files)
    lines = [f"mcpaudit config -- {len(files)} file(s), {n_servers} server(s)", "=" * 60]
    for cf in files:
        lines.append(f"{cf.client}  {cf.path}")
        if cf.error:
            lines += [f"  could not check this file: {cf.error}", ""]
            continue
        if not cf.entries:
            lines += ["  no MCP servers configured here", ""]
            continue
        lines.append("  servers: " + ", ".join(e.label for e in cf.entries))
        mine = _sorted([f for f in findings if f.file == str(cf.path)])
        if not mine:
            lines += ["  no findings", ""]
            continue
        lines.append("")
        for f in mine:
            where = f" (line {f.line})" if f.line else ""
            lines.append(f"  [{f.severity.value.upper():8s}] {f.rule} {f.tool}{where}: {f.title}")
            lines.append(f"             {f.detail}")
            lines.append(f"             fix: {f.fix}")
            lines.append("")
    counts = summary_counts(findings)
    parts = [f"{counts[s.value]} {s.value}" for s in Severity if counts[s.value]]
    lines.append("Summary: " + (", ".join(parts) if parts else "no findings") + f" across {n_servers} server(s).")
    unpinned = sum(1 for f in findings if f.rule == "MCP101")
    if unpinned:
        lines.append(f"{unpinned} unpinned package(s): `mcpaudit config --pin` shows the current releases, "
                     f"and `--pin --write` writes them in.")
    lines.append("A clean result covers configuration only. `mcpaudit scan` checks what each server's tools say.")
    return "\n".join(lines)


def config_to_json(files: list[ConfigFile], findings: list[ConfigFinding]) -> str:
    from mcpaudit import __version__

    return json.dumps({
        "tool": "mcpaudit config",
        "version": __version__,
        "files": [{"path": str(cf.path), "client": cf.client, "servers": [e.name for e in cf.entries],
                   "error": cf.error} for cf in files],
        "summary": summary_counts(findings),
        "findings": [f.to_dict() for f in _sorted(findings)],
    }, indent=2)


def _artifact_uri(path: str) -> str:
    p = Path(path)
    try:
        return p.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return p.resolve().as_uri()


def _relative(path: str) -> str | None:
    try:
        return Path(path).resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return None


def _md(text: str) -> str:
    """Plain text for a Markdown table cell: no pipes, no line breaks, no HTML."""
    return (text.replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")
            .replace("\n", " ").replace("\r", " "))


def config_to_markdown(files: list[ConfigFile], findings: list[ConfigFinding]) -> str:
    """A short report for a GitHub job summary or a pull-request comment."""
    n_servers = sum(len(cf.entries) for cf in files)
    counts = summary_counts(findings)
    parts = [f"{counts[s.value]} {s.value}" for s in reversed(list(Severity)) if counts[s.value]]
    lines = ["### mcpaudit config", "",
             f"{len(files)} file(s), {n_servers} server(s): " + (", ".join(parts) if parts else "no findings") + ".", ""]
    errors = [cf for cf in files if cf.error]
    for cf in errors:
        lines.append(f"- Could not check `{_md(_relative(str(cf.path)) or cf.path.name)}`: {_md(cf.error or '')}")
    if errors:
        lines.append("")
    if findings:
        lines += ["| Severity | Rule | File | Server | Finding | Fix |", "|---|---|---|---|---|---|"]
        for f in _sorted(findings):
            where = (_relative(f.file) or Path(f.file).name) + (f":{f.line}" if f.line else "")
            lines.append(f"| {f.severity.value} | {f.rule} | `{_md(where)}` | `{_md(f.server)}` | "
                         f"{_md(f.title)}: {_md(f.detail)} | {_md(f.fix)} |")
        lines.append("")
    lines.append("Checks configuration only; `mcpaudit scan` checks what each server's tools say. "
                 "[Rules](https://github.com/Pyhroff/mcpaudit#check-your-mcp-config)")
    return "\n".join(lines) + "\n"


def _gh_escape(text: str, prop: bool = False) -> str:
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if prop else text


def config_to_annotations(findings: list[ConfigFinding]) -> list[str]:
    """GitHub Actions workflow commands, so each finding shows on the file in a pull request."""
    command = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "notice"}
    out = []
    for f in _sorted(findings):
        props = []
        rel = _relative(f.file)
        if rel:
            props.append(f"file={_gh_escape(rel, prop=True)}")
            if f.line:
                props.append(f"line={f.line}")
        props.append("title=" + _gh_escape(f"{f.rule} {f.title} ({f.server})", prop=True))
        out.append(f"::{command[f.severity]} {','.join(props)}::{_gh_escape(f'{f.detail} Fix: {f.fix}')}")
    return out


def config_to_sarif(findings: list[ConfigFinding]) -> str:
    from mcpaudit import __version__

    level = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note"}
    rules = [{"id": rid, "name": slug, "shortDescription": {"text": title},
              "helpUri": "https://github.com/Pyhroff/mcpaudit#check-your-mcp-config"}
             for rid, (slug, title) in RULES.items()]
    results = []
    for f in _sorted(findings):
        loc: dict[str, Any] = {"artifactLocation": {"uri": _artifact_uri(f.file)}}
        if f.line:
            loc["region"] = {"startLine": f.line}
        results.append({
            "ruleId": f.rule, "level": level[f.severity],
            "message": {"text": f"{f.tool}: {f.detail} Fix: {f.fix}"},
            "locations": [{"physicalLocation": loc, "logicalLocations": [{"name": f.server, "kind": "member"}]}],
            "properties": {"severity": f.severity.value, "client": f.client},
        })
    return json.dumps({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "mcpaudit", "version": __version__,
                                      "informationUri": "https://github.com/Pyhroff/mcpaudit", "rules": rules}},
                  "results": results}],
    }, indent=2)
