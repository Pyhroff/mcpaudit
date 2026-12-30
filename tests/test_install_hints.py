"""Install hints must name this project's PyPI package, `pyhroff-mcpaudit`. Plain `mcpaudit` on PyPI is a different
project, so a hint with the short name sends people to someone else's code."""

from __future__ import annotations

import asyncio
import re
import sys
from importlib.metadata import metadata
from pathlib import Path

import pytest

from mcpaudit.adapters.groq import GroqAdapter
from mcpaudit.mcp_client import HttpMCPClient

ROOT = Path(__file__).resolve().parent.parent
_SHORT_NAME = re.compile(r"""\b(?:install|uvx|pipx run)\s+(?:-(?!\S*pyhroff)\S+\s+)*["'`\\]*mcpaudit\b(?!-)""")
_EXTRA = re.compile(r"pyhroff-mcpaudit\[(\w+)\]")


def test_missing_httpx_hint(monkeypatch):
    monkeypatch.setitem(sys.modules, "httpx", None)  # makes `import httpx` raise ImportError
    with pytest.raises(ImportError, match=re.escape('pip install "pyhroff-mcpaudit[http]"')):
        asyncio.run(HttpMCPClient("https://example.test/mcp").start())


def test_missing_groq_hint(monkeypatch):
    monkeypatch.setitem(sys.modules, "groq", None)
    with pytest.raises(ImportError, match=re.escape('pip install "pyhroff-mcpaudit[dynamic]"')):
        GroqAdapter(api_key="unused")


def test_hints_in_code_and_docs():
    extras = set(metadata("pyhroff-mcpaudit").get_all("Provides-Extra") or [])
    for path in [ROOT / "README.md", *ROOT.glob("docs/*.md"), *ROOT.glob("mcpaudit/**/*.py")]:
        text = path.read_text(encoding="utf-8")
        assert not _SHORT_NAME.search(text), f"{path.name}: install hint names someone else's package"
        assert set(_EXTRA.findall(text)) <= extras, f"{path.name}: install hint names an extra that does not exist"
