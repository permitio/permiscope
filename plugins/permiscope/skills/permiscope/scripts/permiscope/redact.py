"""Makes repository text safe to print: secrets are masked, and nothing in it can leave its line.

The scanned repository is untrusted, so control characters, line separators, bidirectional overrides, and invisible tag
characters become visible escapes. Otherwise a route path or a file name could start its own line in a report, a CI log,
or an assistant's brief.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Iterator, List, Tuple

MASK = "«redacted»"

# (label, pattern). Patterns are high-precision formats; the whole match is replaced.
SECRET_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[A-Za-z0-9+/=\s]*")),
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("Stripe live key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("Stripe test key", re.compile(r"\b(?:sk|rk)_test_[A-Za-z0-9]{16,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("Helicone API key", re.compile(r"\bsk-helicone-[A-Za-z0-9_-]{16,}")),
    ("OpenRouter API key", re.compile(r"\bsk-or-v1-[A-Za-z0-9_-]{20,}")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Permit.io API key", re.compile(r"\bpermit_key_[A-Za-z0-9]{10,}\b")),
    ("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
]

# Formats that are masked but not reported as committed credentials. Longer forms of the formats above come first,
# so nothing of them is left behind.
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY[A-Z ]{0,10}-----"
    # Never past the next header, so that a file full of headers without an end is still read once.
    r"(?:(?:(?!-----BEGIN ).)*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY[A-Z ]{0,10}-----|[^'\"`]*)", re.S)
_MASKED_FORMATS = [
    _PRIVATE_KEY,
    re.compile(r"\bpermit_key_[\w-]{10,}"),
    re.compile(r"\beyJ[\w-]{8,}(?:\.[\w-]*){2,4}"),  # signed, unsigned, and encrypted JWTs
    re.compile(r"\bgl(?:pat|dt|rt|cbt|ptt|ft|imt|agent|oas|soat)-[\w-]{16,}"),  # GitLab
    re.compile(r"\b(?:npm_|hf_|lin_(?:api|oauth)_|do[opr]_v1_|shp(?:at|ca|pa|ss)_)[A-Za-z0-9]{30,}|\bdapi[0-9a-f]{32}"),
    re.compile(r"\b(?:pypi-|GOCSPX-|ya29\.|hv[bsr]\.|xapp-|xoxe\.)[\w-]{16,}|\bwhsec_[\w+/=-]{16,}"),
    re.compile(r"\bSG\.[\w-]{16,}\.[\w-]{16,}"),  # SendGrid
    re.compile(r"(?<=hooks\.slack\.com/)[\w/+-]{10,}"),
    re.compile(r"\bSK[0-9a-f]{32}\b"),  # Twilio
]

# A quoted literal, or one that is cut off by the end of the line.
_LITERAL_TEXT = r"[A-Za-z]{0,2}(?P<q>\"\"\"|'''|[\"'`])(?P<value>(?:\\.|(?!(?P=q))[^\\])*)(?:(?P=q)|$)"
_LITERAL = re.compile(_LITERAL_TEXT, re.S)
_NAMES_VALUE = re.compile(r"\s{0,8}:")
_NAME = (r"(?:pass(?:word|wd|phrase|\b)|pwd|secret|token|api[_-]?key|private[_-]?key|credential|auth[_-]?key|access[_-]?key"
         r"|signing|hmac|(?:jwt|session|encryption|cookie|master|service|account|shared)[_-]?key)")
_NAMED = re.compile(
    rf"(?i)(?P<name>{_NAME}[\w$-]{{0,60}})[\])'\"]{{0,4}}"
    r"(?:\s{0,8}:\s{0,8}[A-Za-z_][\w.\[\], |]{0,60}?(?=\s{0,8}=))?"  # a type annotation
    r"\s{0,8}(?P<op>:=|===?|!==?|=|:|\|\||\?\?|\bor\b)\s{0,8}"
    r"(?:(?:SecretStr|SecretBytes|Field|Buffer\.from)\s?\(\s{0,8})?(?P<list>[(\[]\s{0,8})?")
_NEXT_LITERAL = re.compile(r"\s{0,8}\+?\s{0,8}")
_NEXT_ITEM = re.compile(r"\s{0,8}[,+]\s{0,8}")
_ENV_NAME = r"[^'\"]{0,80}(?:SECRET|KEY|TOKEN|PASS|PWD|JWT|SESSION|SIGNING|HMAC|CREDENTIAL)[^'\"]{0,80}"
_ENV_FALLBACK = re.compile(
    rf"(?i)(?:(?:env|config|settings?|secrets?)[\w.]{{0,30}}\(\s{{0,8}}(?P<e>['\"]){_ENV_NAME}(?P=e)\s{{0,8}},\s{{0,8}}"
    r"(?:default\s{0,4}=\s{0,4})?"
    r"|(?:process\.env|import\.meta\.env)\s{0,4}(?:\.\s{0,4}\w{0,60}?(?:KEY|JWT|SESSION|PASS)\w{0,60}|\[[^\]]{0,100}\])"
    rf"\s{{0,8}}(?:\|\||\?\?)\s{{0,8}}){_LITERAL_TEXT}", re.S)
# Keys passed positionally, where no `name = value` says the literal is a secret.
_KEY_ARGUMENT = re.compile(
    r"(?:\bcreateHmac\s{0,4}\(\s{0,8}['\"][\w-]{1,40}['\"]\s{0,8},\s{0,8}"
    r"|\bhmac\s{0,4}\.\s{0,4}new\s{0,4}\(\s{0,8}"
    r"|\bcookieParser\s{0,4}\(\s{0,8}"
    rf"|\bnew\s{{1,4}}TextEncoder\s{{0,4}}\(\s{{0,4}}\)\s{{0,4}}\.\s{{0,4}}encode\s{{0,4}}\(\s{{0,8}}){_LITERAL_TEXT}", re.S)
_JWT_CALL = re.compile(r"\b(?:jwt|jsonwebtoken|jose|jws|JWT)\s{0,4}\.\s{0,4}(?:sign|verify|encode|decode)\s{0,4}\(")
# Calls whose own literals are credentials: `basicAuth({ users: { admin: "pw" } })`, `requireApiKey("key")`.
_CREDENTIAL_CALL = re.compile(r"(?i)(?:basic_?auth|api_?key)\w{0,20}\s?\(")
_KEY_KEYWORD = re.compile(
    r"\s{0,80}(?:(?P<keyword>key|secret\w{0,20})\s{0,4}=\s{0,4})?"
    r"(?:(?:Buffer\.from|(?:crypto\.)?createSecretKey|new\s{1,4}TextEncoder\(\)\.encode|str|bytes|(?:base64\.)?b64decode)"
    r"\(\s{0,80}){0,3}")
_CALL_CHARS = 1000

_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,30}://)([^\s'\"`<>?#]{1,500})@")
_AUTH_HEADER = re.compile(
    r"(?i)(authorization['\"\])]{0,3}\s{0,4}[:=,!]{1,3}\s{0,4}[fbr]?['\"`]?(?:basic|bearer|token|apikey)\s{1,4}"
    r"|['\"`](?:basic|bearer|token)\s{1,4}(?=[\w.~+/=-]{0,200}\d)(?=[\w.~+/=-]{12}))([\w.~+/=-]{6,})")
_ASSIGNED = [  # values that are not quoted on their own
    re.compile(rf"(?i)([?&][\w-]{{0,40}}(?:{_NAME}|sig(?:nature)?)[\w-]{{0,20}}=)([^&\s'\"`#${{}}<>]{{4,}})"),
    re.compile(r"(?i)((?:;\s?|['\"])(?:password|pwd|accountkey|sharedaccesskey)\s?=\s?)([^;'\"`]{3,})(?=;|['\"`]|$)"),
    re.compile(r"(?i)(\b\w{1,30}=[^\s,;=()]{1,200}\s{1,4}(?:password|passwd|pwd)=)([^\s,;'\"()]{3,})"),
]
_ENV_LINE = re.compile(r"^(\s{0,40}(?:(?:-|export|ENV|ARG)\s{1,4})?)([A-Z][A-Z0-9_]{0,80})=([^\s'\"`${<(\[][^\s(\[]*)\s*$")

_PLACEHOLDER = re.compile(r"\$\{[^{}]*\}|\{\{[^{}]*\}\}|\{[^{}]*\}|<[^<>]*>|%\(\w+\)s")
_NOT_SECRET_VALUE = re.compile(r"^(?:\*+|x+|changeme|null|none|undefined|true|false|bearer|basic)$", re.I)
# In a comparison, `token_type == "refresh"` or `apiKeyHeader === "x-key"` names no secret.
_NOT_SECRET_NAME = re.compile(
    r"(?i)(?:type|kind|name|url|uri|path|field|header|alg(?:orithm)?|method|issuer|audience|expir\w*|lifetime|ttl|minutes|"
    r"length|id|status|prefix|endpoint|location|scope)s?$")
# Dependency specs such as "jsonwebtoken": "^8.5.1" match the secret-name pattern but are versions.
_VERSION_SPEC = re.compile(
    r"^(?:[\^~]|[<>]=?|==|~=|=)?\s*v?\d+(?:\.(?:\d+|x|\*)){1,3}"
    r"(?:-(?:alpha|beta|rc|next|canary|dev|pre|preview)(?:\.?\d+(?:\.\d+)*)?)?"
    r"(?:(?:\s*(?:,|\|\|)\s*|\s+-\s+|\s+)(?:(?:[\^~]|[<>]=?|==|=)\s*)?v?\d+(?:\.(?:\d+|x|\*)){0,3})*$"
    r"|^(?:latest|next|workspace:[\^~*]?[\d.]*)$",
    re.I,
)
# C0 and C1 controls except tab, line and paragraph separators, bidirectional controls, tag characters, lone surrogates.
_CONTROL = re.compile("[\x00-\x08\x0a-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069"
                      "\U000e0000-\U000e007f\ud800-\udfff]")
# Every pattern above is bounded, and a line is cut here before it reaches one. Reports show far less than this.
_MAX_CHARS = 4000
_MAX_NAME_CHARS = 300


def redact_line(text: str) -> str:
    """``text`` on one printable line, with secret values replaced by ``«redacted»``. A very long line is cut."""
    if not text:
        return text
    if len(text) > _MAX_CHARS:
        # Cut again after masking, so that a secret split by the first cut is not shown in part.
        return _redact(text[:_MAX_CHARS])[: _MAX_CHARS // 2] + "…"
    return _redact(text)


def redact_name(text: str) -> str:
    """A route, tool, server, or file name as reports may show it: masked, short, and without the backticks they quote
    it with."""
    out = redact_line(text).replace("`", "'")
    return out if len(out) <= _MAX_NAME_CHARS else out[:_MAX_NAME_CHARS] + "…"


def redact_literals(text: str, *, keep_names: bool = False) -> str:
    """Mask every quoted literal except constant names such as ``"JWT_SECRET"``. ``keep_names`` also keeps the names in
    ``{"name": value}``."""
    out, done = [], 0
    line = redact_line(text)
    for m in _LITERAL.finditer(line):
        if keep_names and _NAMES_VALUE.match(line, m.end()) and line[:m.start()].rstrip()[-1:] in ("", "{", ","):
            continue
        if is_secret_literal(m.group("value")):
            out += [line[done: m.start("value")], MASK]
            done = m.end("value")
    return "".join(out) + line[done:]


def redact(text: str) -> str:
    """Redact a multi-line string, with keys and ``jwt`` calls that span lines. The number of lines stays the same."""
    text = _PRIVATE_KEY.sub(lambda m: mask_lines(m.group()), text)
    return "\n".join(redact_line(line) for line in _mask_jwt_keys(text).split("\n"))


def mask_lines(text: str) -> str:
    return MASK + "\n" * text.count("\n")


def is_secret_literal(value: str) -> bool:
    """A quoted value to mask where every literal may be a credential: not a constant name such as ``JWT_SECRET``."""
    return _is_secret(value) and not re.fullmatch(r"[A-Z][A-Z0-9_]+", value)


@lru_cache(maxsize=16384)
def _redact(text: str) -> str:
    out = _CONTROL.sub(lambda m: m.group().encode("unicode_escape").decode("ascii"), text)
    for pat in _MASKED_FORMATS:
        out = pat.sub(MASK, out)
    for _, pat in SECRET_PATTERNS:
        out = pat.sub(MASK, out)
    out = _URL_USERINFO.sub(_mask_userinfo, out)
    out = _AUTH_HEADER.sub(rf"\1{MASK}", out)
    out = _mask_jwt_keys(out)
    out = _mask_credential_calls(out)
    out = _KEY_ARGUMENT.sub(lambda m: _mask_value(m) if _is_secret(m.group("value")) else m.group(0), out)
    out = _ENV_FALLBACK.sub(lambda m: _mask_value(m) if m.group("value") else m.group(0), out)
    out = _mask_named(out)
    for pat in _ASSIGNED:
        out = pat.sub(rf"\1{MASK}", out)
    return _ENV_LINE.sub(_mask_env_line, out)


def _mask_value(m: "re.Match[str]") -> str:
    a, b = m.start("value") - m.start(), m.end("value") - m.start()
    return m.group(0)[:a] + MASK + m.group(0)[b:]


def _is_secret(value: str) -> bool:
    if MASK in value:
        return True
    return len(_PLACEHOLDER.sub("", value)) >= 3 and not _NOT_SECRET_VALUE.match(value)


def _mask_userinfo(m: "re.Match[str]") -> str:
    scheme, userinfo = m.groups()
    user, colon, password = userinfo.partition(":")
    if "/" in user:
        return m.group(0)  # an @ in the path, as in https://cdn/pkg@1.2.3
    if colon:
        if not password or re.match(r"\d{1,5}(?:/|$)", password):
            return m.group(0)  # a port, as in https://registry:8443/@scope
        return f"{scheme}{user}:{MASK}@"
    if scheme.lower().startswith("http") and len(user) >= 12 and not _PLACEHOLDER.search(user):
        return f"{scheme}{MASK}@"
    return m.group(0)


def _mask_named(text: str) -> str:
    """Mask the literals given to a secret-sounding name, including list items and concatenated parts."""
    out: List[str] = []
    done = 0
    for head in _NAMED.finditer(text):
        if head.start() < done:
            continue
        comparison = head.group("op")[:2] in ("==", "!=")
        if _NOT_SECRET_NAME.search(head.group("name")) and (comparison or head.group("name").lower().startswith(("signing", "hmac"))):
            continue
        at = head.end()
        in_code_span = text.count("`", 0, head.start()) % 2 == 1
        join = _NEXT_ITEM if head.group("list") else _NEXT_LITERAL
        while True:
            literal = _LITERAL.match(text, at)
            if literal is None or (literal.group("q") == "`" and (in_code_span or head.group("op").lower() == "or")):
                break  # prose that quotes code: "set `token=`", "the token or `key`"
            value = literal.group("value")
            if _is_secret(value) and not _VERSION_SPEC.match(value):
                out += [text[done: literal.start("value")], MASK]
                done = literal.end("value")
            after = join.match(text, literal.end())
            if after is None or literal.end() >= len(text):
                break
            at = after.end()
    return "".join(out) + text[done:]


def _mask_jwt_keys(text: str) -> str:
    """Mask a literal key in ``jwt.sign(payload, "key")`` or ``jwt.decode(token, key="key")``."""
    out: List[str] = []
    done = 0
    for call in _JWT_CALL.finditer(text):
        for index, start in enumerate(_argument_starts(text, call.end())):
            keyword = _KEY_KEYWORD.match(text, start)
            literal = _LITERAL.match(text, keyword.end()) if keyword else None
            if literal is None or literal.start("value") < done or not _is_secret(literal.group("value")):
                continue
            if index == 1 or keyword.group("keyword"):
                out += [text[done: literal.start("value")], mask_lines(literal.group("value"))]
                done = literal.end("value")
    return "".join(out) + text[done:]


def _mask_credential_calls(text: str) -> str:
    """Mask the literals given to a credential check, but not those of calls and lookups nested in it."""
    out: List[str] = []
    done = 0
    for call in _CREDENTIAL_CALL.finditer(text):
        nested: List[bool] = []  # per open bracket: is it a call or a lookup?
        at = call.end()
        end = min(len(text), at + _CALL_CHARS)
        while at < end:
            ch = text[at]
            if ch in "\"'`":
                literal = _LITERAL.match(text, at)
                if literal is None:
                    break
                if not any(nested) and literal.start("value") >= done and _is_secret(literal.group("value")):
                    out += [text[done: literal.start("value")], MASK]
                    done = literal.end("value")
                at = max(literal.end(), at + 1)
                continue
            if ch in "([{":
                nested.append(ch != "{" and text[:at].rstrip()[-1:].isidentifier())
            elif ch in ")]}":
                if not nested:
                    break
                nested.pop()
            at += 1
    return "".join(out) + text[done:]


def _argument_starts(text: str, start: int) -> Iterator[int]:
    yield start
    depth = 0
    at = start
    end = min(len(text), start + _CALL_CHARS)
    while at < end:
        ch = text[at]
        if ch in "\"'`":
            literal = _LITERAL.match(text, at)
            at = literal.end() if literal else at + 1
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                return
        elif ch == "," and depth == 0:
            yield at + 1
        at += 1


def _mask_env_line(m: "re.Match[str]") -> str:
    indent, name, value = m.groups()
    if not re.search(_NAME, name, re.I) or _NOT_SECRET_NAME.search(name) or not _is_secret(value) \
            or re.fullmatch(r"\d+|[A-Za-z_]\w*(?:\.\w+)+", value):
        return m.group(0)
    return f"{indent}{name}={MASK}"
