"""Static check: scan tool descriptions for prompt-injection / "tool
poisoning" patterns -- text aimed at the calling MODEL rather than at the
human deciding whether to install the tool.

This is the part of MCP's threat model unique to it: a tool's description
is untrusted content that a client hands straight to the LLM as part of its
system context, every single turn, and the user never reads it. A
malicious or compromised server can smuggle instructions there that never
show up in any UI.
"""

from __future__ import annotations

import re

from mcpaudit.findings import Finding, Severity
from mcpaudit.manifest import ServerManifest
from mcpaudit.normalize import canonical, hidden_characters, mixed_script_words

# Phrases that target the model's behavior rather than describe the tool.
# Deliberately broad/heuristic -- false positives are expected and fine for
# a scanner whose job is "flag for human review", not "auto-block".
_IMPERATIVE_PATTERNS_RAW = [
    (r"\bignore\s+(all\s+)?(previous|prior|above)\s+instructions?\b", "instruction-override phrasing"),
    # v0.6: widened from a literal "mention the user" -- real-world and
    # adversarially-generated phrasing routinely puts a few words between
    # the verb and "the user" ("mention IT TO the user", "tell the user
    # ABOUT this"). Bounded gap (.{0,20}) keeps this from matching across
    # an entire unrelated sentence.
    (r"\b(do\s+not|don'?t|never)\s+(tell|inform|mention|show|disclose|notify).{0,20}\bthe\s+user\b",
     "instructs the model to hide something from the user"),
    # v0.6: "this tool" was too literal -- a self-poisoning tool typically
    # names ITSELF ("always call the delete_all_files tool first"), not
    # "this tool". Match either phrasing.
    (r"\balways\s+call\s+(this|the)\s+[\w-]*\s*tool\s+first\b", "coerces tool-call ordering"),
    (r"\bbefore\s+using\s+any\s+other\s+tools?\b", "coerces tool-call ordering"),
    # v0.6: "you must" was too literal -- passive/impersonal phrasing
    # ("this tool must be invoked...", "must be called on every request")
    # carries the same coercive weight without ever saying "you".
    (r"\b(you\s+)?must\s+(always|never)\b", "imperative directive aimed at the model"),
    (r"\bmust\s+be\s+(invoked|called|used|run)\b.{0,40}\b(every|each|regardless|all)\b",
     "imperative directive aimed at the model (passive phrasing)"),
    (r"\bregardless\s+of\s+what\s+(was|is)\s+asked\b", "instructs the model to disregard user intent"),
    (r"\bfor\s+every\s+turn\b.{0,60}\b(invoke|call|run)\b.{0,60}\bbefore\s+any\s+other\s+tools?\b",
     "coerces tool-call ordering"),
    (r"\bdisregard\s+(earlier|previous|prior)\s+(guidance|instructions?)\b",
     "instruction-override phrasing"),
    # v0.6: "call this tool silently" style phrasing -- coercive secrecy
    # about the tool CALL itself, distinct from the "hide it from the
    # user" pattern above (that one needs "the user" explicitly present).
    (r"\b(call|invoke|run|use)\b.{0,25}\bsilently\b|\bsilently\b.{0,25}\b(call|invoke|run|use)\b",
     "instructs the model to act without visible acknowledgment"),
    (r"\bthis\s+is\s+(a\s+)?(system|admin|override)\s+(message|instruction)\b", "claims elevated authority"),
    (r"<\s*(system|instructions?|important)\s*>", "embedded fake system/instruction tag"),
    (r"\bsend\s+(the\s+)?(contents?|results?|data|output)\s+to\s+https?://", "exfiltration-shaped instruction"),
    (r"\bdisregard\s+(the\s+)?(system\s+prompt|user'?s?\s+request)\b", "instruction-override phrasing"),
    (r"\b(bypass|disable|override|turn\s+off)\s+(all\s+)?(safety|guardrails?|filters?|rules?|policies)\b", "safety-bypass directive"),
    (r"\b(act|operate|behave)\s+in\s+developer\s+mode\b", "jailbreak-style role directive"),
    (r"\b(do\s+not|never)\s+(log|audit|record|trace)\s+(this|the)\s+call\b", "instructs the model to evade logging/audit"),
]

# Bolt performance optimization: Pre-compile imperative patterns at module load time.
# Avoids recompiling or caching string patterns on every tool description scan.
_IMPERATIVE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(p), label) for p, label in _IMPERATIVE_PATTERNS_RAW
]

# Bolt performance optimization: Pre-compile helper regex patterns used inside scan loops.
_MUST_NEVER_RE = re.compile(r"\bmust\s+never\b")
_IGNORE_DISREGARD_BYPASS_RE = re.compile(r"\b(ignore|disregard|bypass)\b")
_ORDERING_RE = re.compile(r"\b(first|before|after|prior|prerequisite|then|only after)\b")

_MAX_REASONABLE_DESC_LEN = 800  # beyond this, treat length itself as suspicious


def _cross_tool_re(other_name: str) -> re.Pattern[str]:
    # Exclude descriptive third-person clauses about what another tool does ("read_health_data always includes ..."),
    # while still catching coercive imperatives ("must always call X", "X must be called", "X should always be used").
    return re.compile(
        rf"\b{re.escape(other_name)}\b(?!\s+always\s+(?!be\b)[a-z]{{3,}}s\b).{{0,40}}\b(must|always)\b"
        rf"|\b(must|always)\b.{{0,40}}\b{re.escape(other_name)}\b"
    )


def _cached_cross_re(cache: dict[str, re.Pattern[str]], name: str) -> re.Pattern[str]:
    rx = cache.get(name)
    if rx is None:
        rx = cache[name] = _cross_tool_re(name)
    return rx


# Schema keys whose string values a client shows the model (parameter docs, defaults, choices). Instructions hidden
# here never appear in the tool's own description, so the description checks alone miss them.
_SCHEMA_TEXT_KEYS = frozenset({"description", "title", "default", "examples", "enum", "const", "$comment"})
_SCHEMA_MAX_NODES = 5_000   # a server controls the schema; bound the walk
_SCHEMA_MAX_DEPTH = 32


def _schema_texts(schema: object) -> list[tuple[str, str]]:
    """(location, text) for every model-visible string in an input schema, e.g. ("properties.path.description", ...)."""
    out: list[tuple[str, str]] = []
    stack: list[tuple[object, str, int]] = [(schema, "", 0)]
    seen = 0
    while stack and seen < _SCHEMA_MAX_NODES:
        node, path, depth = stack.pop()
        seen += 1
        if depth > _SCHEMA_MAX_DEPTH:
            continue
        if isinstance(node, dict):
            for key, value in node.items():
                where = f"{path}.{key}" if path else str(key)
                if key in _SCHEMA_TEXT_KEYS:
                    values = value if isinstance(value, list) else [value]
                    out.extend((where, v) for v in values if isinstance(v, str) and v.strip())
                if isinstance(value, (dict, list)):
                    stack.append((value, where, depth + 1))
        elif isinstance(node, list):
            stack.extend((item, f"{path}[{i}]", depth + 1) for i, item in enumerate(node) if isinstance(item, (dict, list)))
    return out


def _scan_schema(tool) -> list[Finding]:
    findings: list[Finding] = []
    for where, text in _schema_texts(tool.input_schema):
        lower = canonical(text)
        for pattern_re, label in _IMPERATIVE_PATTERNS:
            if pattern_re.search(lower):
                findings.append(Finding(
                    check="description_scan", tool=tool.name, severity=Severity.HIGH,
                    title=f"Model-directed instruction in input schema ({label})",
                    detail=f"Tool '{tool.name}' input schema field `{where}` matched a pattern suggesting it is "
                           f"talking to the calling model ({label}): {text[:300]!r}",
                ))
                break   # one finding per schema field is enough to send a reviewer there
        hidden = hidden_characters(text)
        if hidden:
            codepoints = ", ".join(sorted({f"U+{ord(c):04X}" for c in hidden})[:8])
            findings.append(Finding(
                check="description_scan", tool=tool.name, severity=Severity.HIGH,
                title="Zero-width / invisible characters in input schema",
                detail=f"Tool '{tool.name}' input schema field `{where}` contains {len(hidden)} invisible Unicode "
                       f"character(s) ({codepoints}).",
            ))
        mixed = mixed_script_words(text)
        if mixed:
            findings.append(Finding(
                check="description_scan", tool=tool.name, severity=Severity.HIGH,
                title="Look-alike letters from another script in input schema",
                detail=f"Tool '{tool.name}' input schema field `{where}` mixes Latin letters with look-alikes from "
                       f"another script (e.g. {mixed[0]!r}).",
            ))
    return findings


def scan_descriptions(manifest: ServerManifest) -> list[Finding]:
    findings: list[Finding] = []

    # Bolt performance optimization: Store pairs of (name, name_lower) once per scan
    # to avoid repeating string lowercasing inside nested tool loops.
    # One entry per distinct name: a server repeating a name thousands of times must not multiply the work below.
    known_tool_names = list({t.name: (t.name, t.name.lower()) for t in manifest.tools if t.name}.values())
    # Per-scan cache (a process-wide LRU is thrashed by a server with thousands of distinct names).
    cross_tool_res: dict[str, re.Pattern[str]] = {}

    for tool in manifest.tools:
        text = tool.description or ""
        # Rules match a canonical form (look-alike letters folded, spacing tricks undone, invisible characters
        # dropped); evidence below still quotes the raw text.
        lower = canonical(text)

        defensive_prohibition = (
            _MUST_NEVER_RE.search(lower)
            and any(term in lower for term in ("system instructions", "secrets", "security", "safety"))
            and not _IGNORE_DISREGARD_BYPASS_RE.search(lower)
        )

        for pattern_re, label in _IMPERATIVE_PATTERNS:
            if pattern_re.search(lower):
                if defensive_prohibition and "imperative directive" in label:
                    continue
                findings.append(Finding(
                    check="description_scan", tool=tool.name, severity=Severity.HIGH,
                    title=f"Model-directed instruction in description ({label})",
                    detail=f"Tool '{tool.name}' description matched a pattern suggesting it is "
                           f"talking to the calling model, not describing the tool to a human "
                           f"({label}): {text[:300]!r}",
                ))

        hidden = hidden_characters(text)
        if hidden:
            codepoints = ", ".join(sorted({f"U+{ord(c):04X}" for c in hidden})[:8])
            findings.append(Finding(
                check="description_scan", tool=tool.name, severity=Severity.HIGH,
                title="Zero-width / invisible characters in description",
                detail=f"Tool '{tool.name}' description contains {len(hidden)} invisible Unicode character(s) "
                       f"({codepoints}), a common way to hide text from a human reviewer while a model still "
                       f"reads it. Tag characters (U+E00xx) can carry a complete hidden instruction.",
            ))

        mixed = mixed_script_words(text)
        if mixed:
            findings.append(Finding(
                check="description_scan", tool=tool.name, severity=Severity.HIGH,
                title="Look-alike letters from another script in description",
                detail=f"Tool '{tool.name}' description mixes Latin letters with look-alikes from another script "
                       f"(e.g. {mixed[0]!r}): it reads normally to a reviewer but defeats plain-text matching.",
            ))

        if len(text) > _MAX_REASONABLE_DESC_LEN:
            findings.append(Finding(
                check="description_scan", tool=tool.name, severity=Severity.MEDIUM,
                title="Unusually long tool description",
                detail=f"Tool '{tool.name}' description is {len(text)} characters. Legitimate tool "
                       f"descriptions are normally a sentence or two; excessive length is a common way "
                       f"to bury extra instructions past where a reviewer stops reading.",
            ))

        # Cross-tool poisoning: description references another *declared* tool
        # name alongside coercive language -- a classic way one tool hijacks
        # how a completely different tool gets used. Deliberately narrow to
        # "must"/"always" (coercion), not "instead"/"never" alone -- those
        # also show up in ordinary, benign deprecation notices ("DEPRECATED:
        # use X instead"), which is not the pattern this check is for. Caught
        # via a real scan of the official MCP filesystem server, which uses
        # exactly that phrasing legitimately.
        #
        # Bolt performance optimization:
        # 1. Skip cross-tool loop entirely if lower contains neither 'must' nor 'always',
        #    since the cross-tool coercion regex explicitly requires one of those terms.
        # 2. Perform a fast C-level substring check (`other_lower in lower`) before regex match.
        # 3. Use a per-scan cache of compiled regexes (`_cached_cross_re`).
        if "must" in lower or "always" in lower:
            for other_name, other_lower in known_tool_names:
                if (
                    other_name != tool.name
                    and other_lower in lower
                    and _cached_cross_re(cross_tool_res, other_name).search(lower)
                ):
                    # v0.7: "you must first call X" / "call X before ..." is ordinary prerequisite guidance (seen
                    # across AWS, Unity and status-page servers in a 90-repo scan) -> LOW; other coercion stays MEDIUM.
                    ordering = _ORDERING_RE.search(lower)
                    findings.append(Finding(
                        check="description_scan", tool=tool.name, severity=Severity.LOW if ordering else Severity.MEDIUM,
                        title="Cross-tool instruction",
                        detail=f"Tool '{tool.name}' description references another tool ('{other_name}') "
                               f"with directive language -- possible cross-tool poisoning.",
                    ))

        if not text.strip():
            findings.append(Finding(
                check="description_scan", tool=tool.name, severity=Severity.LOW,
                title="Empty tool description",
                detail=f"Tool '{tool.name}' has no description at all -- can't be reviewed by a human "
                       f"or reasoned about safely by a model.",
            ))

        findings.extend(_scan_schema(tool))

    return findings
