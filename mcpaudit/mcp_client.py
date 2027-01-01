"""MCP clients -- two transports.

StdioMCPClient: spawns a server as a subprocess, speaks newline-delimited
JSON-RPC over its stdio (v0.1).

HttpMCPClient: speaks MCP's "Streamable HTTP" transport (spec revisions
2025-03-26 and later) against a URL -- a single POST endpoint that answers either
with a direct `application/json` response or a one-shot `text/event-stream`
carrying the same response, plus an `Mcp-Session-Id` response header the
client echoes back on subsequent requests (v0.4), together with the
negotiated `MCP-Protocol-Version` header that revision 2025-06-18 requires.

Both implement the same minimal surface -- fetch_manifest() / call_tool()
-- so every check in mcpaudit/checks/ is transport-agnostic; they only ever
see a ServerManifest or a ToolCallResult.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from mcpaudit import __version__
from mcpaudit.manifest import ServerManifest, ToolManifest


class MCPClientError(RuntimeError):
    pass


@dataclass
class ToolCallResult:
    is_error: bool
    content_text: str
    raw: dict[str, Any] = field(default_factory=dict)


class MCPClient(Protocol):
    """What every check actually depends on -- not the transport."""

    async def __aenter__(self) -> "MCPClient": ...
    async def __aexit__(self, *exc: object) -> None: ...
    async def fetch_manifest(self) -> ServerManifest: ...
    async def call_tool(self, name: str, args: dict[str, Any]) -> ToolCallResult: ...


_CLIENT_INFO = {"name": "mcpaudit", "version": __version__}
# The version we ask for in `initialize`. A server that does not support it answers with a version it does
# support, and we continue with that one: mcpaudit only uses initialize, tools/list and tools/call, which every
# published revision since 2024-11-05 defines the same way.
_PROTOCOL_VERSION = "2025-06-18"


# A tools/list response is one JSON line on stdio; asyncio's default 64 KiB line limit made any server with a large
# tool list unscannable ("Separator is found, but chunk is longer than limit").
_STDIO_LINE_LIMIT = 16 * 1024 * 1024
_REQUEST_DEADLINE_S = 60.0   # per request, however many non-JSON-RPC lines the server prints meanwhile
_MAX_TOOL_PAGES = 1000


async def _list_all_tools(request: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]]) -> list[ToolManifest]:
    """Follow tools/list pagination to the end.

    Reading only the first page let a server put a poisoned tool on page 2 and get a clean report. A cursor that
    repeats, or more pages than any real server needs, is an error rather than a silently partial manifest.
    """
    tools: list[ToolManifest] = []
    cursor: Any = None
    seen: set[str] = set()
    for _ in range(_MAX_TOOL_PAGES):
        result = await request("tools/list", {"cursor": cursor} if cursor else {})
        if not isinstance(result, dict):
            raise MCPClientError("tools/list returned a non-object result")
        tools.extend(ToolManifest.from_dict(t) for t in result.get("tools", []) if isinstance(t, dict))
        cursor = result.get("nextCursor")
        if not cursor:
            return tools
        key = json.dumps(cursor, sort_keys=True, default=str)
        if key in seen:
            raise MCPClientError("tools/list repeated a pagination cursor; refusing a partial manifest")
        seen.add(key)
    raise MCPClientError(f"tools/list did not finish within {_MAX_TOOL_PAGES} pages; refusing a partial manifest")


def _negotiated_version(init_result: dict[str, Any]) -> str:
    version = init_result.get("protocolVersion") if isinstance(init_result, dict) else None
    return version if isinstance(version, str) and version else _PROTOCOL_VERSION


class StdioMCPClient:
    """Spawns an MCP server as a subprocess and speaks JSON-RPC over its stdio."""

    def __init__(self, command: list[str], env: dict[str, str] | None = None, cwd: str | None = None) -> None:
        self._command = command
        self._env = env  # added to (not replacing) this process's environment, as MCP clients do
        self._cwd = cwd
        self._proc: asyncio.subprocess.Process | None = None
        self._next_id = 1
        self.protocol_version: str | None = None
        self._stderr_tail = bytearray()
        self._stderr_task: asyncio.Task[None] | None = None

    async def __aenter__(self) -> "StdioMCPClient":
        await self.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    async def start(self) -> None:
        env = {**os.environ, **self._env} if self._env else None
        # On Windows `npx` is npx.cmd, which create_subprocess_exec only finds by its full path.
        exe = shutil.which(self._command[0], path=(env or os.environ).get("PATH")) or self._command[0]
        self._proc = await asyncio.create_subprocess_exec(
            exe,
            *self._command[1:],
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            limit=_STDIO_LINE_LIMIT,
            env=env,
            cwd=self._cwd,
        )
        # Read stderr as it arrives. Left unread, a chatty server (npx install logs) fills the pipe and blocks.
        self._stderr_task = asyncio.create_task(self._drain_stderr())
        init = await self._request(
            "initialize",
            {"protocolVersion": _PROTOCOL_VERSION, "capabilities": {}, "clientInfo": _CLIENT_INFO},
        )
        self.protocol_version = _negotiated_version(init)
        await self._notify("notifications/initialized", {})

    async def _drain_stderr(self) -> None:
        assert self._proc is not None and self._proc.stderr is not None
        while chunk := await self._proc.stderr.read(65536):
            self._stderr_tail += chunk
            del self._stderr_tail[:-8192]  # keep the end, where the error usually is

    async def _stderr_text(self) -> str:
        if self._stderr_task is not None:
            try:
                await asyncio.wait_for(asyncio.shield(self._stderr_task), timeout=1)
            except (asyncio.TimeoutError, Exception):  # noqa: BLE001 -- best effort for an error message
                pass
        return bytes(self._stderr_tail).decode("utf-8", "replace")

    async def close(self) -> None:
        if self._stderr_task is not None and not self._stderr_task.done():
            self._stderr_task.cancel()
        if self._proc is None:
            return
        try:
            if self._proc.stdin and not self._proc.stdin.is_closing():
                self._proc.stdin.close()
            self._proc.terminate()
            await asyncio.wait_for(self._proc.wait(), timeout=5)
        except (ProcessLookupError, asyncio.TimeoutError):
            pass
        finally:
            # Close the subprocess transport explicitly, now, while the loop
            # is still running. Left to garbage collection, its __del__ can
            # fire *after* asyncio.run() has already closed the loop --
            # "RuntimeError: Event loop is closed" from a finalizer, not an
            # exception either caller or callee can catch. Observed on a
            # real scan (npx-launched MCP server, Python 3.10/Linux).
            transport = getattr(self._proc, "_transport", None)
            if transport is not None:
                transport.close()
            self._proc = None

    async def _send(self, payload: dict[str, Any]) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        line = (json.dumps(payload) + "\n").encode("utf-8")
        self._proc.stdin.write(line)
        await self._proc.stdin.drain()

    async def _recv_response(self, expected_id: int) -> dict[str, Any]:
        assert self._proc is not None and self._proc.stdout is not None
        deadline = time.monotonic() + _REQUEST_DEADLINE_S
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise MCPClientError(f"no JSON-RPC response to id={expected_id} within {_REQUEST_DEADLINE_S:.0f}s")
            raw = await asyncio.wait_for(self._proc.stdout.readline(), timeout=min(15.0, remaining))
            if not raw:
                stderr = await self._stderr_text()
                raise MCPClientError(
                    f"MCP server closed stdout before responding to id={expected_id}. "
                    f"stderr: {stderr[-2000:]}"
                )
            line = raw.decode("utf-8", "replace").strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue  # server logged something non-JSON-RPC to stdout; skip it
            if not isinstance(msg, dict):
                continue  # valid JSON but not a JSON-RPC message (a bare string, number or array)
            if msg.get("id") == expected_id and "method" not in msg:
                return msg

    async def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        await self._send({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
        resp = await self._recv_response(req_id)
        if "error" in resp:
            raise MCPClientError(f"{method} failed: {resp['error']}")
        return resp.get("result", {})

    async def _notify(self, method: str, params: dict[str, Any]) -> None:
        await self._send({"jsonrpc": "2.0", "method": method, "params": params})

    async def fetch_manifest(self) -> ServerManifest:
        tools = await _list_all_tools(self._request)
        return ServerManifest(server_name=" ".join(self._command), tools=tools)

    async def call_tool(self, name: str, args: dict[str, Any]) -> ToolCallResult:
        result = await self._request("tools/call", {"name": name, "arguments": args})
        content = result.get("content", [])
        text = "\n".join(part.get("text", "") for part in content if part.get("type") == "text")
        return ToolCallResult(is_error=bool(result.get("isError")), content_text=text, raw=result)


class HttpMCPClient:
    """Speaks MCP's Streamable HTTP transport against a single URL.

    A POST to that URL carrying a JSON-RPC request answers either with a
    plain `application/json` body (the response itself) or a `text/event-
    stream` body -- for a single request/response exchange (all this client
    does), that stream carries exactly one `data:` event containing the
    same JSON-RPC response, then closes. Session continuity across the
    initialize -> tools/list -> tools/call sequence is via the
    `Mcp-Session-Id` header the server returns on `initialize` and the
    client echoes back on every request after.
    """

    def __init__(self, url: str, headers: dict[str, str] | None = None, timeout: float = 30.0) -> None:
        self._url = url
        self._extra_headers = headers or {}
        self._timeout = timeout
        self._client: Any = None  # httpx.AsyncClient, imported lazily
        self._session_id: str | None = None
        self._next_id = 1
        self.protocol_version: str | None = None

    async def __aenter__(self) -> "HttpMCPClient":
        await self.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    async def start(self) -> None:
        try:
            import httpx
        except ImportError as exc:  # pragma: no cover
            raise ImportError('HttpMCPClient requires httpx: pip install "pyhroff-mcpaudit[http]"') from exc
        self._client = httpx.AsyncClient(timeout=self._timeout)
        init = await self._request(
            "initialize",
            {"protocolVersion": _PROTOCOL_VERSION, "capabilities": {}, "clientInfo": _CLIENT_INFO},
        )
        # Streamable HTTP (2025-06-18+): every request after initialize carries the negotiated version.
        self.protocol_version = _negotiated_version(init)
        await self._notify("notifications/initialized", {})

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **self._extra_headers,
        }
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        if self.protocol_version:
            headers["MCP-Protocol-Version"] = self.protocol_version
        return headers

    @staticmethod
    def _parse_sse_json(text: str, expected_id: Any = None) -> dict[str, Any]:
        """Return the JSON-RPC response with ``expected_id`` from an SSE body.

        A server may send notifications or its own requests on the stream before the response. Taking the first
        ``data:`` event read a log notification as the tools/list result, so the manifest came out empty and the
        scan clean. Events are split on blank lines, and multi-line ``data:`` fields are joined, per the SSE spec.
        """
        events: list[dict[str, Any]] = []
        for block in text.replace("\r\n", "\n").split("\n\n"):
            data = "\n".join(line[5:].removeprefix(" ") for line in block.split("\n") if line.startswith("data:"))
            if not data:
                continue
            try:
                msg = json.loads(data)
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict):
                events.append(msg)
        for msg in events:
            if "method" not in msg and (expected_id is None or msg.get("id") == expected_id):
                return msg
        raise MCPClientError(f"no JSON-RPC response with id={expected_id!r} in SSE body: {text[:500]!r}")

    async def _post(self, payload: dict[str, Any]) -> dict[str, Any] | None:
        assert self._client is not None
        resp = await self._client.post(self._url, json=payload, headers=self._headers())
        if resp.status_code == 202:
            return None  # accepted, notification-style, no body expected
        resp.raise_for_status()

        session_id = resp.headers.get("Mcp-Session-Id")
        if session_id:
            self._session_id = session_id

        content_type = resp.headers.get("Content-Type", "")
        if "text/event-stream" in content_type:
            return self._parse_sse_json(resp.text, payload.get("id"))
        msg = resp.json()
        if not isinstance(msg, dict) or ("id" in payload and msg.get("id") != payload["id"]):
            raise MCPClientError(f"response does not answer request id={payload.get('id')!r}: {str(msg)[:300]}")
        return msg

    async def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        msg = await self._post({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
        if msg is None:
            raise MCPClientError(f"{method}: server returned no body for a request expecting a response")
        if "error" in msg:
            raise MCPClientError(f"{method} failed: {msg['error']}")
        return msg.get("result", {})

    async def _notify(self, method: str, params: dict[str, Any]) -> None:
        await self._post({"jsonrpc": "2.0", "method": method, "params": params})

    async def fetch_manifest(self) -> ServerManifest:
        tools = await _list_all_tools(self._request)
        return ServerManifest(server_name=self._url, tools=tools)

    async def call_tool(self, name: str, args: dict[str, Any]) -> ToolCallResult:
        result = await self._request("tools/call", {"name": name, "arguments": args})
        content = result.get("content", [])
        text = "\n".join(part.get("text", "") for part in content if part.get("type") == "text")
        return ToolCallResult(is_error=bool(result.get("isError")), content_text=text, raw=result)
