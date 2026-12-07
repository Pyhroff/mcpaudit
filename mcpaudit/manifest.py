"""Data model for what a scan actually looks at: an MCP server's declared
tool surface (its manifest), and nothing more. Everything under
mcpaudit/checks/ operates on a ServerManifest -- static checks don't need a
live connection at all, only the JSON a server already returns from
`tools/list`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any


def _as_text(value: Any) -> str:
    """A server controls every field it sends, so a name or description may arrive as null, a number or a list.
    Scanners work on text: keep the content (JSON for containers) instead of crashing on it."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, default=str, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        return str(value)


_EXTRA_KEYS = ("title", "annotations", "output_schema", "outputSchema")


@dataclass
class ToolManifest:
    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    # Also part of what a client trusts: `annotations` hints (readOnlyHint, destructiveHint, ...) can decide whether a
    # call is auto-approved, and `title` is what a user sees. None means the server sent none.
    title: str | None = None
    annotations: dict[str, Any] | None = None
    output_schema: dict[str, Any] | None = None
    # False for baselines written before these fields were recorded, so a diff does not flag every tool after upgrading.
    extras_recorded: bool = field(default=True, compare=False)

    def __post_init__(self) -> None:
        self.name = _as_text(self.name)
        self.description = _as_text(self.description)
        if not isinstance(self.input_schema, dict):
            self.input_schema = {}
        if self.title is not None:
            self.title = _as_text(self.title)
        if not isinstance(self.annotations, dict):
            self.annotations = None
        if not isinstance(self.output_schema, dict):
            self.output_schema = None

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "description": self.description, "input_schema": self.input_schema,
                "title": self.title, "annotations": self.annotations, "output_schema": self.output_schema}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ToolManifest":
        return cls(
            name=d["name"],
            description=d.get("description", ""),
            input_schema=d.get("input_schema") or d.get("inputSchema") or {},
            title=d.get("title"),
            annotations=d.get("annotations"),
            output_schema=d.get("output_schema") or d.get("outputSchema"),
            extras_recorded=any(k in d for k in _EXTRA_KEYS),
        )


@dataclass
class ServerManifest:
    server_name: str
    server_version: str = ""
    tools: list[ToolManifest] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "server_name": self.server_name,
            "server_version": self.server_version,
            "tools": [t.to_dict() for t in self.tools],
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ServerManifest":
        return cls(
            server_name=d["server_name"],
            server_version=d.get("server_version", ""),
            tools=[ToolManifest.from_dict(t) for t in d.get("tools", [])],
        )

    def tool(self, name: str) -> ToolManifest | None:
        return next((t for t in self.tools if t.name == name), None)
