"""Lightweight JavaScript/TypeScript lexing helpers.

Permiscope does not build a full AST for JS/TS. Extractors work on derived
views of a file that keep every character offset aligned with the original
source, so a match in a view maps straight back to a line in the file:

* ``strip_comments_js`` blanks comments and keeps everything else.
* ``skeleton_js`` also blanks the *contents* of string, template, and regular
  expression literals. Delimiters stay, and so does the code inside template
  ``${...}`` substitutions.

Bracket matching and argument splitting run on the skeleton, so brackets and
commas inside literals or comments never confuse them. Both views have exactly
the same length as the input and keep every ``\\r`` and ``\\n`` in place.

The scanner is a single forward pass with a small state machine (code, quoted
string, template with a ``${`` depth stack, line comment, block comment, and
regex literal). Malformed input never raises: unterminated constructs run to
the end of the line (strings, regexes) or the end of the file (templates,
block comments).
"""

from __future__ import annotations

import bisect
import io
import re
import tokenize
from functools import lru_cache
from typing import Dict, Iterator, List, Optional, Tuple, Union

__all__ = [
    "LineIndex",
    "find_matching",
    "find_opening",
    "iter_calls",
    "lex_js",
    "skeleton_js",
    "skeleton_py",
    "split_args",
    "string_literal",
    "strip_comments_js",
    "strip_comments_py",
]

# Characters that can start something other than plain code.
_CODE_STOP = re.compile(r"[\"'`/{}]")
# Inside a template literal: an escape, the closing backtick, or a substitution.
_TEMPLATE_STOP = re.compile(r"\\(?:\r\n|[\s\S])|`|\$\{")
# Inside quoted strings: an escape (incl. line continuations), the quote, or a raw newline.
_SQ_STOP = re.compile(r"\\(?:\r\n|[\s\S])|'|[\r\n]")
_DQ_STOP = re.compile(r'\\(?:\r\n|[\s\S])|"|[\r\n]')
_LINE_END = re.compile(r"[\r\n\u2028\u2029]")
_NOT_NEWLINE = re.compile(r"[^\r\n]")
_NEWLINE = re.compile(r"\r\n|\r|\n")
_BRACKETS = re.compile(r"[()\[\]{}]")
_ARG_TOKENS = re.compile(r"[()\[\]{},]")

_OPENERS = "([{"
_CLOSER_FOR = {")": "(", "]": "[", "}": "{"}

# A "/" after one of these characters (or keywords) starts a regex literal.
_REGEX_PREV_CHARS = frozenset("(,=:[!&|?{};+-*%<>~^")
_REGEX_PREV_KEYWORDS = frozenset(
    "return typeof case do else in of new delete void throw yield await".split()
)
# The alternatives start with different characters, so a failed match costs one pass.
_REGEX_LITERAL = re.compile(
    r"/(?:[^/\\\[\r\n\u2028\u2029]|\\[^\r\n\u2028\u2029]|\[(?:[^\]\\\r\n\u2028\u2029]|\\[^\r\n\u2028\u2029])*\])+/")
# Regex literals longer than this are treated as division to bound runtime.
_MAX_REGEX_LEN = 8192
# A line with this many slashes that start no regex is not regex-heavy code but input made to be slow.
_MAX_REGEX_MISSES = 200

_QUOTES = "'\"`"
_SIMPLE_ESCAPES = {
    "n": "\n",
    "t": "\t",
    "r": "\r",
    "b": "\b",
    "f": "\f",
    "v": "\v",
    "0": "\0",
}
_HEX = frozenset("0123456789abcdefABCDEF")


def _blank(text: str) -> str:
    return _NOT_NEWLINE.sub(" ", text)


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_" or ch == "$"


_CONDITION_WINDOW = 400
_BEFORE_CONDITION = re.compile(r"(?<![\w$.])(?:if|while|for|with)\s*$")


def _ends_condition(code: str) -> bool:
    """Whether the ``)`` that ``code`` (a skeleton) ends with closes ``if (...)``, ``while (...)``, ``for (...)``, or ``with (...)``."""
    depth = 0
    for k in range(len(code) - 1, -1, -1):
        if code[k] == ")":
            depth += 1
        elif code[k] == "(":
            depth -= 1
            if depth == 0:
                return bool(_BEFORE_CONDITION.search(code, max(0, k - 20), k))
    return False


_JSX_TAG = re.compile(r"<(?:/?[A-Za-z][\w.:-]*(?=[\s/>])|/?>)")
_JSX_WINDOW = 2000
_JSX_STOP = re.compile(r"[<{}]")


def _jsx_text_start(src: str, at: int) -> int:
    """Offset of the ``>`` before ``at`` when only text lies between them and a tag or an expression follows; otherwise -2."""
    back = src.rfind(">", max(0, at - _JSX_WINDOW), at)
    if back < 1 or src[back - 1] == "=" or _JSX_STOP.search(src, back, at) or src[back + 1: at].lstrip()[:1] == "(":
        return -2
    after = _JSX_STOP.search(src, at)
    return back if after is not None and (after.group() == "{" or _JSX_TAG.match(src, after.start())) else -2


_JSX_EVENT = re.compile(_JSX_TAG.pattern + r"|=>|/?>|[{};()]")


class _JsxElements:
    """Which JSX elements are open, from the skeleton of the code so far."""

    def __init__(self) -> None:
        self.read = 0  # everything before this offset has been read
        self.tag_end = -1  # offset of the ``>`` of the last tag
        self.levels: List[List[int]] = [[0, 0]]  # [open elements, 1 in an opening and -1 in a closing tag] inside each open brace

    def advance(self, code: str) -> None:
        """Read ``code``, the skeleton from ``read`` on."""
        for m in _JSX_EVENT.finditer(code):
            event, level, at = m.group(), self.levels[-1], self.read + m.start()
            if event == "{":
                self.levels.append([0, 0])
            elif event == "}":
                if len(self.levels) > 1:
                    self.levels.pop()
            elif event in (";", "(", ")"):
                level[1] = 0  # `a <b` was a comparison
            elif event.startswith("<"):
                before = code[m.start() - 1: m.start()] if m.start() else ""
                if event[1] != "/" and not level[0] and before and (_is_ident_char(before) or before in ")]\"'"):
                    continue  # type arguments, or a comparison
                level[1] = -1 if event[1] == "/" else 1
                if event[-1] == ">":  # a fragment
                    self._end(level, at + len(event) - 1, code[m.end(): m.end() + 1])
            elif event == "/>" and level[1]:
                self.tag_end, level[1] = at + 1, 0
            elif event == ">" and level[1]:
                self._end(level, at, code[m.end(): m.end() + 1])
        self.read += len(code)

    def _end(self, level: List[int], at: int, following: str) -> None:
        if not (level[1] > 0 and following == "("):  # `<T extends object>(x: T) =>` opens nothing
            level[0] = max(0, level[0] + level[1])
        self.tag_end, level[1] = at, 0


def _regex_allowed(src: str, prev: int, slash: int) -> bool:
    """Decide whether the ``/`` at ``slash`` starts a regex literal.

    ``prev`` is the index of the previous significant code character, or -1
    at the start of the file.
    """
    if prev < 0:
        return True
    ch = src[prev]
    nxt = src[slash + 1] if slash + 1 < len(src) else ""
    if ch in _REGEX_PREV_CHARS:
        # JSX closing tags (`</div>`, `</>`) and self-closing tags after an
        # expression attribute (`<Foo bar={x} />`).
        if ch == "<" and prev == slash - 1 and (nxt == ">" or _is_ident_char(nxt)):
            return False
        if ch == "}" and nxt == ">":
            return False
        return True
    if _is_ident_char(ch):
        k = prev
        while k >= 0 and _is_ident_char(src[k]):
            k -= 1
        word = src[k + 1 : prev + 1]
        if word in _REGEX_PREV_KEYWORDS and (k < 0 or src[k] != "."):
            return True
    return False


def _regex_end(src: str, slash: int) -> int:
    """Return the index just past the closing ``/`` of a regex literal, or -1.

    A regex literal cannot contain a raw line break, so hitting one (or EOF)
    means the ``/`` was not a regex after all.
    """
    m = _REGEX_LITERAL.match(src, slash, min(len(src), slash + _MAX_REGEX_LEN))
    return m.end() if m else -1


def lex_js(src: str, jsx: bool = False) -> Tuple[str, str, Optional[int]]:
    """Return ``(strip_comments_js(src), skeleton_js(src), unterminated)`` in one pass.

    ``unterminated`` is the offset of a comment, string, or template that runs to the end of the file. With
    ``jsx``, quotes and comment markers in the text between tags are text.
    """
    n = len(src)
    unterminated: Optional[int] = None
    stripped: List[str] = []
    skeleton: List[str] = []
    mark = 0  # start of the pending verbatim region
    prev = -1  # index of the last significant code character
    stack: List[List[int]] = []  # [brace depth, start, 1 for a JSX expression] inside each open `${ ... }` or JSX `{ ... }`
    misses, misses_until = 0, 0  # failed regex attempts on the line that ends at `misses_until`

    def comment(a: int, b: int) -> None:
        nonlocal mark
        chunk = src[mark:a]
        stripped.append(chunk)
        skeleton.append(chunk)
        blank = _blank(src[a:b])
        stripped.append(blank)
        skeleton.append(blank)
        mark = b

    def literal(a: int, b: int) -> None:
        nonlocal mark
        if b <= a:
            return
        chunk = src[mark:a]
        stripped.append(chunk)
        skeleton.append(chunk)
        stripped.append(src[a:b])
        skeleton.append(_blank(src[a:b]))
        mark = b

    def template(start: int) -> Tuple[int, int]:
        """Consume template text from ``start``; return (resume_at, prev)."""
        nonlocal unterminated
        m = _TEMPLATE_STOP.search(src, start)
        while m is not None and m.group()[0] == "\\":
            m = _TEMPLATE_STOP.search(src, m.end())
        if m is None:
            literal(start, n)
            unterminated = start - 1
            return n, start - 1
        k = m.start()
        literal(start, k)
        if m.group() == "`":
            return k + 1, k
        stack.append([0, start - 1, 0])
        return k + 2, k + 1

    def jsx_text(start: int) -> Tuple[int, int]:
        """Consume JSX text from ``start``; return (resume_at, prev)."""
        stop = _JSX_STOP.search(src, start)
        end = stop.start() if stop else start
        literal(start, end)
        if stop is None or stop.group() != "{":
            return end, end - 1
        stack.append([0, end, 1])
        return end + 1, end

    def code_before(at: int, window: int) -> str:
        """The skeleton of about the last ``window`` characters before ``at``."""
        pieces = [src[max(mark, at - window): at]]
        size = len(pieces[0])
        for piece in reversed(skeleton):
            if size >= window:
                break
            pieces.append(piece[-window:])
            size += len(pieces[-1])
        return "".join(reversed(pieces))

    elements = _JsxElements()

    def in_jsx_text(at: int) -> bool:
        start = _jsx_text_start(src, at)
        if start < 0:
            return False
        size = at - elements.read
        elements.advance(code_before(at, size)[-size:] if size else "")
        return elements.tag_end == start and elements.levels[-1][0] > 0

    i = 0
    if src.startswith("#!"):
        m = _LINE_END.search(src)
        end = m.start() if m else n
        comment(0, end)
        i = end

    while i < n:
        m = _CODE_STOP.search(src, i)
        if m is None:
            break
        j = m.start()
        k = j - 1
        while k >= i and src[k].isspace():
            k -= 1
        if k >= i:
            prev = k
        c = src[j]

        if jsx and c != "}" and in_jsx_text(j):
            i, prev = jsx_text(j)
            continue

        if c == "/":
            nxt = src[j + 1] if j + 1 < n else ""
            if nxt == "/":
                m2 = _LINE_END.search(src, j)
                end = m2.start() if m2 else n
                comment(j, end)
                i = end
                continue
            if nxt == "*":
                end = src.find("*/", j + 2)
                if end < 0:
                    unterminated = j
                end = n if end < 0 else end + 2
                comment(j, end)
                i = end
                continue
            if j >= misses_until:
                line_end = _LINE_END.search(src, j)
                misses, misses_until = 0, line_end.start() if line_end else n
            after_paren = prev >= 0 and src[prev] == ")"
            if misses < _MAX_REGEX_MISSES and (after_paren or _regex_allowed(src, prev, j)):
                end = _regex_end(src, j)
                if end > 0 and (not after_paren or _ends_condition(code_before(j, _CONDITION_WINDOW).rstrip())):
                    literal(j + 1, end - 1)
                    prev = end - 1
                    i = end
                    continue
                misses += 1
            prev = j
            i = j + 1
            continue

        if c == '"' or c == "'":
            pat = _DQ_STOP if c == '"' else _SQ_STOP
            m2 = pat.search(src, j + 1)
            while m2 is not None and m2.group()[0] == "\\":
                m2 = pat.search(src, m2.end())
            if m2 is None:
                literal(j + 1, n)
                unterminated = j
                prev = j
                i = n
                continue
            k2 = m2.start()
            literal(j + 1, k2)
            if src[k2] == c:
                prev = k2
                i = k2 + 1
            else:
                # Unterminated string: stop at the line break and resume as code.
                prev = j
                i = k2
            continue

        if c == "`":
            i, prev = template(j + 1)
            continue

        if c == "{":
            if stack:
                stack[-1][0] += 1
            prev = j
            i = j + 1
            continue

        # c == "}"
        if stack:
            if stack[-1][0] == 0:
                i, prev = jsx_text(j + 1) if stack.pop()[2] else template(j + 1)
                continue
            stack[-1][0] -= 1
        prev = j
        i = j + 1

    tail = src[mark:]
    stripped.append(tail)
    skeleton.append(tail)
    open_template = next((start for _, start, is_jsx in stack if not is_jsx), None)
    return "".join(stripped), "".join(skeleton), open_template if unterminated is None else unterminated


def strip_comments_js(src: str) -> str:
    """Blank ``//`` and ``/* */`` comments (and a leading ``#!`` line).

    The result has the same length as ``src``; comment characters become
    spaces and line breaks are kept.
    """
    return lex_js(src)[0]


def skeleton_js(src: str) -> str:
    """Blank comments and the contents of string, template, and regex literals.

    Quote characters, backticks, regex slashes, ``${``/``}``, and the code
    inside template substitutions are kept, so offsets align with ``src``.
    """
    return lex_js(src)[1]


def find_matching(skel: str, open_idx: int) -> int:
    """Return the index of the bracket closing the one at ``open_idx``.

    Works on a skeleton. Returns -1 if ``open_idx`` is not an opening bracket,
    if a mismatched closer is found, or if the end of input is reached.
    """
    if open_idx < 0 or open_idx >= len(skel) or skel[open_idx] not in _OPENERS:
        return -1
    return _matching(skel).get(open_idx, -1)


@lru_cache(maxsize=16)
def _matching(skel: str) -> Dict[int, int]:
    """Every closed bracket pair, found in one pass, so that looking up each opener of a broken file stays cheap."""
    pairs: Dict[int, int] = {}
    stack: List[int] = []
    for m in _BRACKETS.finditer(skel):
        ch = m.group()
        if ch in _OPENERS:
            stack.append(m.start())
        elif stack and skel[stack[-1]] == _CLOSER_FOR[ch]:
            pairs[stack.pop()] = m.start()
        else:
            stack.clear()  # a mismatched closer: nothing that is open can be closed
    return pairs


def find_opening(skel: str, close_idx: int) -> int:
    """Return the index of the bracket that the one at ``close_idx`` closes, or -1."""
    return _opening(skel).get(close_idx, -1)


@lru_cache(maxsize=4)
def _opening(skel: str) -> Dict[int, int]:
    return {close: open_idx for open_idx, close in _matching(skel).items()}


def _trim(text: str, a: int, b: int) -> Tuple[int, int]:
    while a < b and text[a].isspace():
        a += 1
    while b > a and text[b - 1].isspace():
        b -= 1
    return a, b


@lru_cache(maxsize=16)
def _nesting(skel: str) -> Tuple[List[int], List[int], Dict[int, int]]:
    """Where the brackets are, the innermost one open after each, and each opening bracket's own (-1 for none)."""
    places: List[int] = []
    inner: List[int] = []
    parent: Dict[int, int] = {}
    stack: List[int] = []
    for m in _BRACKETS.finditer(skel):
        if m.group() in "([{":
            parent[m.start()] = stack[-1] if stack else -1
            stack.append(m.start())
        elif stack:
            stack.pop()
        places.append(m.start())
        inner.append(stack[-1] if stack else -1)
    return places, inner, parent


def openers(skel: str, offset: int, limit: int = 3) -> List[int]:
    """Indices of the unclosed brackets around ``offset``, innermost first."""
    places, inner, parent = _nesting(skel)
    i = bisect.bisect_left(places, offset) - 1
    at = inner[i] if i >= 0 else -1
    out: List[int] = []
    while at >= 0 and len(out) < limit:
        out.append(at)
        at = parent[at]
    return out


def split_args(skel: str, open_idx: int, close_idx: int) -> List[Tuple[int, int]]:
    """Split the text between two brackets into top-level comma spans.

    Spans are ``(start, end)`` offsets (end exclusive), trimmed of whitespace.
    Commas nested in ``()``, ``[]``, or ``{}`` do not split. An empty trailing
    argument (a trailing comma, or no arguments at all) is dropped.
    """
    spans: List[Tuple[int, int]] = []
    depth = 0
    start = open_idx + 1
    for m in _ARG_TOKENS.finditer(skel, open_idx + 1, close_idx):
        ch = m.group()
        if ch in _OPENERS:
            depth += 1
        elif ch in _CLOSER_FOR:
            if depth > 0:
                depth -= 1
        elif depth == 0:
            spans.append(_trim(skel, start, m.start()))
            start = m.end()
    last = _trim(skel, start, close_idx)
    if last[1] > last[0]:
        spans.append(last)
    return spans


def string_literal(src: str, start: int, end: int) -> Optional[str]:
    """Return the value of ``src[start:end]`` if it is exactly one literal.

    Accepts a single ``'...'``, ``"..."``, or backtick literal (surrounding
    whitespace is ignored). Templates with a ``${`` substitution, concatenations,
    identifiers, and unterminated literals return ``None``. Simple escapes
    (``\\n \\t \\r \\b \\f \\v \\0 \\' \\" \\\\``), ``\\xHH``, ``\\uHHHH``, and
    ``\\u{...}`` are decoded; other escaped characters stand for themselves.
    """
    a, b = _trim(src, max(0, start), min(len(src), end))
    if b - a < 2:
        return None
    quote = src[a]
    if quote not in _QUOTES or src[b - 1] != quote:
        return None
    last = b - 1
    out: List[str] = []
    k = a + 1
    while k < last:
        ch = src[k]
        if ch == "\\":
            k += 1
            if k >= last:
                return None  # the final quote is escaped
            e = src[k]
            if e in _SIMPLE_ESCAPES:
                out.append(_SIMPLE_ESCAPES[e])
                k += 1
            elif e == "x":
                digits = src[k + 1 : k + 3]
                if k + 3 <= last and len(digits) == 2 and all(d in _HEX for d in digits):
                    out.append(chr(int(digits, 16)))
                    k += 3
                else:
                    out.append(e)
                    k += 1
            elif e == "u":
                value = None
                if k + 1 < last and src[k + 1] == "{":
                    close = src.find("}", k + 2, last)
                    digits = src[k + 2 : close] if close > 0 else ""
                    if digits and all(d in _HEX for d in digits) and int(digits, 16) <= 0x10FFFF:
                        value = chr(int(digits, 16))
                        k = close + 1
                else:
                    digits = src[k + 1 : k + 5]
                    if k + 5 <= last and len(digits) == 4 and all(d in _HEX for d in digits):
                        value = chr(int(digits, 16))
                        k += 5
                if value is None:
                    out.append(e)
                    k += 1
                else:
                    out.append(value)
            elif e == "\r":
                k += 1
                if k < last and src[k] == "\n":
                    k += 1
            elif e in "\n\u2028\u2029":
                k += 1
            else:
                out.append(e)
                k += 1
            continue
        if ch == quote:
            return None  # the literal closed before the end of the span
        if quote == "`":
            if ch == "$" and k + 1 < last and src[k + 1] == "{":
                return None
            if ch == "\r":
                out.append("\n")
                k += 1
                if k < last and src[k] == "\n":
                    k += 1
                continue
        elif ch in "\r\n":
            return None
        out.append(ch)
        k += 1
    return "".join(out)


class LineIndex:
    """Map character offsets to 1-based line numbers.

    ``\\r\\n``, ``\\r``, and ``\\n`` each count as one line break.
    """

    __slots__ = ("starts",)

    def __init__(self, src: str) -> None:
        self.starts: List[int] = [0]
        self.starts.extend(m.end() for m in _NEWLINE.finditer(src))

    def line_of(self, offset: int) -> int:
        if offset <= 0:
            return 1
        return bisect.bisect_right(self.starts, offset)

    def line_start(self, line: int) -> int:
        """Return the offset of the first character of a 1-based line."""
        if line <= 1:
            return 0
        return self.starts[min(line, len(self.starts)) - 1]


def iter_calls(
    skel: str, regex: Union[str, re.Pattern[str]], start: int = 0
) -> Iterator[Tuple[re.Match[str], int, int]]:
    """Yield ``(match, open_idx, close_idx)`` for call sites in a skeleton, from ``start`` on.

    A match counts as a call when its last character is ``(`` or when it is
    followed by optional whitespace and ``(``. ``close_idx`` is the matching
    ``)``; matches whose parentheses do not balance are skipped.
    """
    pattern = re.compile(regex) if isinstance(regex, str) else regex
    n = len(skel)
    for m in pattern.finditer(skel, start):
        end = m.end()
        if end > m.start() and skel[end - 1] == "(":
            open_idx = end - 1
        else:
            k = end
            while k < n and skel[k].isspace():
                k += 1
            if k >= n or skel[k] != "(":
                continue
            open_idx = k
        close_idx = find_matching(skel, open_idx)
        if close_idx < 0:
            continue
        yield m, open_idx, close_idx


def strip_comments_py(src: str) -> str:
    """Blank Python ``#`` comments using ``tokenize``; strings are kept.

    The result has the same length as ``src``. If the source cannot be
    tokenized, it is returned unchanged.
    """
    if "#" not in src:
        return src
    buf = io.StringIO(src, newline="")
    line_starts: List[int] = []
    consumed = 0

    def readline() -> str:
        nonlocal consumed
        line = buf.readline()
        line_starts.append(consumed)
        consumed += len(line)
        return line

    spans: List[Tuple[int, int]] = []
    try:
        for tok in tokenize.generate_tokens(readline):
            if tok.type != tokenize.COMMENT:
                continue
            row, col = tok.start
            a = line_starts[row - 1] + col
            b = a + len(tok.string)
            if src[a:b] != tok.string:
                return src
            spans.append((a, b))
    except Exception:  # tokenize raises TokenError, SyntaxError, and others
        return src
    if not spans:
        return src
    pieces: List[str] = []
    last = 0
    for a, b in spans:
        pieces.append(src[last:a])
        pieces.append(" " * (b - a))
        last = b
    pieces.append(src[last:])
    return "".join(pieces)


_PY_TOKEN = re.compile(r"#[^\n]*|\"\"\"|\'\'\'|[\"']")
_PY_STRING_END = {
    q: re.compile(r"(?:[^\\" + q[0] + r"]|\\[\s\S]" + (r"|" + q[0] + r"(?!" + q[0] * 2 + r")" if len(q) == 3 else "") + r")*")
    for q in ('"""', "'''", '"', "'")
}


def skeleton_py(src: str) -> str:
    """Blank Python comments and the contents of string literals.

    Quotes are kept, so offsets align with ``src``. An f-string is blanked
    whole. Works on a fragment such as an indented function body, which the
    ``tokenize`` module may reject; an unterminated string ends at the line
    break, or at the end of the input when it is triple-quoted.
    """
    out: List[str] = []
    pos = 0
    while True:
        m = _PY_TOKEN.search(src, pos)
        if m is None:
            break
        quote = m.group()
        out.append(src[pos : m.start()])
        if quote[0] == "#":
            out.append(_blank(quote))
            pos = m.end()
            continue
        end = _PY_STRING_END[quote].match(src, m.end()).end()
        if len(quote) == 1:
            line_end = _unescaped_newline(src, m.end(), end)
            end = line_end if line_end >= 0 else end
        out.append(quote)
        out.append(_blank(src[m.end() : end]))
        pos = end
        if src.startswith(quote, end):
            out.append(quote)
            pos = end + len(quote)
    out.append(src[pos:])
    return "".join(out)


def _unescaped_newline(src: str, start: int, end: int) -> int:
    for m in _NEWLINE.finditer(src, start, end):
        if src[m.start() - 1] != "\\":
            return m.start()
    return -1
