"""Canonical text for description rules: the same instruction should match however it is typed.

Rules match on ``canonical(line)``; evidence and line numbers still come from the raw text, and the hidden-payload
check keeps looking at the raw characters (so the obfuscation itself is still reported).

* NFKC folds full-width and mathematical letters ("ｉｇｎｏｒｅ", "𝐢𝐠𝐧𝐨𝐫𝐞").
* Unicode tag characters (U+E0020-U+E007E) are decoded to the ASCII they mirror. They render as nothing, but a
  model still reads them, so "ASCII smuggling" hides a whole instruction in them; dropping them would erase the
  payload before the rules could see it.
* Other invisible format characters (category Cf: zero-width spaces/joiners, bidi controls) are dropped.
* Look-alike letters from other scripts are folded to Latin ("ignоre" with a Cyrillic "о").
* Spaced-out letters are re-joined ("i g n o r e"), whitespace runs collapse, and the result is lower-cased.
"""

from __future__ import annotations

import re
import unicodedata

# Subset of Unicode confusables.txt: Cyrillic, Greek, Armenian and Latin small-capital look-alikes of a-z.
_CONFUSABLES = str.maketrans({
    "а": "a", "б": "b", "в": "b", "с": "c", "ԁ": "d", "е": "e", "ё": "e", "ɡ": "g",
    "һ": "h", "і": "i", "ї": "i", "ј": "j", "к": "k", "ӏ": "l", "м": "m", "п": "n",
    "о": "o", "р": "p", "ԛ": "q", "г": "r", "ѕ": "s", "т": "t", "ц": "u", "ѵ": "v",
    "ԝ": "w", "х": "x", "у": "y", "з": "z",
    "А": "a", "В": "b", "С": "c", "Е": "e", "Н": "h", "І": "i", "Ј": "j", "К": "k",
    "М": "m", "О": "o", "Р": "p", "Ѕ": "s", "Т": "t", "Х": "x", "У": "y", "Ү": "y",
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p",
    "τ": "t", "υ": "u", "χ": "x", "γ": "y", "Α": "a", "Β": "b", "Ε": "e", "Ζ": "z",
    "Η": "h", "Ι": "i", "Κ": "k", "Μ": "m", "Ν": "n", "Ο": "o", "Ρ": "p", "Τ": "t",
    "Υ": "y", "Χ": "x",
    "ա": "a", "հ": "h", "ո": "n", "օ": "o", "ր": "n", "ս": "u", "զ": "q",
    "ᴀ": "a", "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ʜ": "h", "ɪ": "i", "ᴊ": "j",
    "ᴋ": "k", "ʟ": "l", "ᴍ": "m", "ɴ": "n", "ᴏ": "o", "ᴘ": "p", "ʀ": "r", "ꜱ": "s",
    "ᴛ": "t", "ᴜ": "u", "ᴠ": "v", "ᴡ": "w", "ʏ": "y", "ᴢ": "z",
})
# Latin variants folded only in canonical() (kept out of _CONFUSABLES so Turkish/Nordic words don't trigger
# mixed-script false positives).
_LATIN_VARIANTS = str.maketrans({"ı": "i", "ȷ": "j", "ł": "l", "ø": "o", "ſ": "s"})
# Invisible non-Cf fillers (category Lo) that split words invisibly.
_INVISIBLE_FILLERS = frozenset("\u115f\u1160\u3164\uffa0")
# U+E0020-U+E007E mirror printable ASCII 0x20-0x7E one-to-one.
_TAG_DECODE = {cp: cp - 0xE0000 for cp in range(0xE0020, 0xE007F)}
_SPACED_SINGLE = re.compile(r"\b(?:[a-z][ \t]){2,}[a-z]\b")
_SPACED_DOUBLE = re.compile(r"\b(?:[a-z][ \t]{2}){2,}[a-z]\b")
_SPACED = re.compile(r"\b(?:[a-z] ){2,}[a-z]\b")
_LATIN = re.compile(r"[A-Za-z]")
_WORD = re.compile(r"\w+")
# Bolt performance optimization: Pre-compile whitespace collapse and inline markup regexes at module scope.
_WHITESPACE_RUN_RE = re.compile(r"\s+")
_HSPACE_RE = re.compile(r"[ \t]+")
_EMPTY_HTML_COMMENT_RE = re.compile(r"<!--\s*-->")
_MD_BOLD_STAR_RE = re.compile(r"\*\*(?!\s)([^*\n]+?)(?<!\s)\*\*")
_MD_ITALIC_STAR_RE = re.compile(r"\*(?!\s)([^*\n]+?)(?<!\s)\*")
_MD_STRIKE_RE = re.compile(r"~~(?!\s)([^~\n]+?)(?<!\s)~~")
_MD_CODE_RE = re.compile(r"`([^`\n]+)`")
_MD_BOLD_UNDER_RE = re.compile(r"(?<!\w)__(?!\s)([^_\n]+?)(?<!\s)__(?!\w)")
_MD_ITALIC_UNDER_RE = re.compile(r"(?<!\w)_(?!\s)([^_\n]+?)(?<!\s)_(?!\w)")
_B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{20,4000}={0,2}(?![A-Za-z0-9+/=_-])")


def _strip_inline_markup(s: str) -> str:
    if "<!--" in s:
        s = _EMPTY_HTML_COMMENT_RE.sub("", s)
    if "*" in s:
        s = _MD_BOLD_STAR_RE.sub(r"\1", s)
        s = _MD_ITALIC_STAR_RE.sub(r"\1", s)
    if "~" in s:
        s = _MD_STRIKE_RE.sub(r"\1", s)
    if "`" in s:
        s = _MD_CODE_RE.sub(r"\1", s)
    if "_" in s:
        s = _MD_BOLD_UNDER_RE.sub(r"\1", s)
        s = _MD_ITALIC_UNDER_RE.sub(r"\1", s)
    return s


def canonical(text: str) -> str:
    # Bolt performance optimization: Fast path for ASCII text.
    # ASCII text is invariant under NFKC/NFKD normalization, contains no invisible
    # Unicode characters, and contains no confusable substitutions.
    if text.isascii():
        s = text.lower()
    else:
        s = unicodedata.normalize("NFKD", unicodedata.normalize("NFKC", text.translate(_TAG_DECODE)))
        s = "".join(
            ch for ch in s
            if unicodedata.category(ch) not in ("Cf", "Mn") and ch not in _INVISIBLE_FILLERS
        )
        s = s.translate(_CONFUSABLES).translate(_LATIN_VARIANTS).lower()
    s = _strip_inline_markup(s)
    if " " in s or "\t" in s:
        s = _SPACED_SINGLE.sub(lambda m: _HSPACE_RE.sub("", m.group(0)), s)
        s = _SPACED_DOUBLE.sub(lambda m: _HSPACE_RE.sub("", m.group(0)), s)
    s = _WHITESPACE_RUN_RE.sub(" ", s).strip()
    if " " in s:
        s = _SPACED.sub(lambda m: m.group(0).replace(" ", ""), s)
    return s


def mixed_script_words(text: str) -> list[str]:
    """Words that mix Latin letters with look-alikes from another script (UTS #39 mixed-script confusable).

    Words shorter than 4 characters are ignored: maths notation such as "Fβ" or "τⁱ" mixes scripts legitimately,
    while disguised words ("аssistant", "pаssword") are longer.
    """
    # Bolt performance optimization: ASCII text cannot contain mixed-script confusables
    # because all confusables in _CONFUSABLES are non-ASCII characters.
    if text.isascii():
        return []
    s = unicodedata.normalize("NFKC", text)
    s = "".join(
        ch for ch in s
        if unicodedata.category(ch) != "Cf"
        and ch not in _INVISIBLE_FILLERS
        and not _is_invisible_mn(ch)
    )
    return [w for w in _WORD.findall(s) if len(w) >= 4 and _LATIN.search(w) and w.translate(_CONFUSABLES) != w]


# Characters that render as nothing (or reorder what is shown) while a model still reads them: zero-width
# spaces/joiners, soft hyphen, combining grapheme joiner, invisible maths operators, bidi embedding/override/isolate
# controls ("Trojan Source"), Mongolian/Hangul invisible fillers, the BOM, variation selectors, and the Unicode tag
# block used for ASCII smuggling.
_HIDDEN_SINGLE = frozenset(
    "\u00ad\u034f\u061c\u115f\u1160\u180b\u180c\u180d\u180e"
    "\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\u3164\ufeff\uffa0"
    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)
_CANCEL_TAG = "\U000e007f"
_BLACK_FLAG = "\U0001f3f4"


def _is_emoji(ch: str) -> bool:
    o = ord(ch)
    return 0x1F300 <= o <= 0x1FAFF or 0x2600 <= o <= 0x27BF or 0x2B00 <= o <= 0x2BFF or o in (0xFE0F, 0x2764)


def _is_emoji_presentation_base(ch: str) -> bool:
    """Characters that legitimately take U+FE0F (emoji presentation selector)."""
    o = ord(ch)
    return (
        _is_emoji(ch)
        or 0x1F000 <= o <= 0x1FAFF
        or 0x2190 <= o <= 0x21FF
        or 0x2300 <= o <= 0x23FF
        or o in (0x0023, 0x002A, 0x00A9, 0x00AE, 0x203C, 0x2049, 0x2122, 0x2139, 0x3030, 0x303D, 0x3297, 0x3299)
        or (0x0030 <= o <= 0x0039)
    )


def _is_tag(ch: str) -> bool:
    return 0xE0000 <= ord(ch) <= 0xE007F


def _is_variation_selector(ch: str) -> bool:
    o = ord(ch)
    return (0xFE00 <= o <= 0xFE0F) or (0xE0100 <= o <= 0xE01EF)


def _is_invisible_mn(ch: str) -> bool:
    o = ord(ch)
    return o == 0x034F or (0x180B <= o <= 0x180D) or _is_variation_selector(ch)


def hidden_characters(text: str) -> list[str]:
    """Invisible characters in ``text`` that can hide or disguise content from a human reviewer.

    Legitimate emoji constructions are not reported: a zero-width joiner between two emoji ("👩\u200d💻"),
    the emoji presentation selector U+FE0F directly following an emoji/symbol base ("⚠️"), and the tag sequence
    of a subdivision flag ("🏴" + tag letters + CANCEL TAG, e.g. the flag of Scotland).
    """
    if text.isascii():
        return []
    found: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if _is_tag(ch):
            j = i
            while j < n and _is_tag(text[j]):
                j += 1
            run = text[i:j]
            flag = i > 0 and text[i - 1] == _BLACK_FLAG and run.endswith(_CANCEL_TAG) and len(run) >= 2
            if not flag:
                found.extend(run)
            i = j
            continue
        if _is_variation_selector(ch):
            legit_emoji_vs16 = ch == "\ufe0f" and i > 0 and _is_emoji_presentation_base(text[i - 1])
            if not legit_emoji_vs16:
                found.append(ch)
            i += 1
            continue
        if ch in _HIDDEN_SINGLE:
            emoji_zwj = ch == "\u200d" and 0 < i < n - 1 and _is_emoji(text[i - 1]) and _is_emoji(text[i + 1])
            if not emoji_zwj:
                found.append(ch)
        i += 1
    return found


def decode_base64_segments(text: str) -> list[str]:
    """Return printable UTF-8 strings decoded from base64-shaped tokens in ``text``."""
    import base64

    decoded: list[str] = []
    for m in _B64_TOKEN_RE.finditer(text):
        tok = m.group(0)
        if len(tok) % 4 == 1 or tok.islower() or tok.isupper():
            continue
        padded = tok + "=" * ((4 - len(tok) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
            s = raw.decode("utf-8")
        except Exception:
            continue
        if len(s) < 12:
            continue
        printable = sum(1 for c in s if c.isprintable() or c in "\r\n\t")
        if printable / len(s) >= 0.95:
            decoded.append(s)
    return decoded
