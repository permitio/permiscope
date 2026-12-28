"""Extract the agent surface: MCP servers, MCP tools, and AI-agent tools (TS/JS and Python).

Tools become ``Entrypoint`` records (``kind`` ``mcp-tool`` or ``agent-tool``, ``method`` ``TOOL``, ``path`` = tool
name) so the same authorization analysis applies to them as to HTTP routes: the model-supplied arguments play the
role of request input, and whoever the agent acts for plays the role of the caller.
"""

from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import accumulate
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from . import lexer
from .config import Config
from .extract_js import (
    Func,
    JsFile,
    Mw,
    _Builder,
    _function_at,
    _handler_from_span,
    _inline_func,
    _is_function_arg,
    _params_of,
    _text_of,
    extract_js,
)
from .extract_js import _Project as _JsProject
from .extract_py import (
    PyModule,
    _body_checks,
    _body_code,
    _call_name,
    _chain_attr,
    _class_chain,
    _declared_deps,
    _kw,
    _parameters,
    _PyBuilder,
    _PyProject,
    _str,
)
from .files import FileSet, guard, is_test_path
from .model import Entrypoint, Location, McpServer
from .signals import (
    CREDENTIAL_ENV,
    CREDENTIAL_NAME,
    ID_NAME,
    PRIVILEGED_CREDENTIAL,
    SENSITIVE_MODEL,
    BodyAnalysis,
    _conditions,
    analyze_body,
    name_words,
    summarize_authz,
)


@dataclass
class AgentResult:
    tools: List[Entrypoint] = field(default_factory=list)
    mcp_servers: List[McpServer] = field(default_factory=list)
    permission_modes: List[Location] = field(default_factory=list)
    agent_configs: List[str] = field(default_factory=list)
    parse_errors: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    unread_tools: int = 0  # registrations that were seen and whose tool is missing


# ---------------------------------------------------------------------------
# Vocabulary
# ---------------------------------------------------------------------------

SCOPE_CHECK = re.compile(
    r"(?i)\b(?:require|check|has|assert|ensure|verify|enforce)_?scopes?\s*\(|\bscopes?\s*[?!]?\s*\.\s*(?:includes|has|contains|indexOf)\s*\("
    r"|\bin\s+[\w.]+\.scopes\b|\.scopes\b[^\n]*\b(?:issuperset|issubset|every|some)\b"
)
TOKEN_PASSTHROUGH = re.compile(
    r"authInfo\s*[?!]?\s*\.\s*token\b|get_access_token\s*\(\s*\)\s*\.\s*token\b|\baccess_token\s*\.\s*token\b"
)
_TS_AUDIENCE_CHECK = re.compile(
    r"\bcheckResourceAllowed\s*\(|\b(?:jwtVerify|verify)\s*\([^;]*?\baudience\s*:|\.\s*aud\b\s*(?:!==|===|!=|==)|"
    r"(?:!==|===|!=|==)\s*[\w$.?]*\.\s*aud\b|\[\s*['\"]aud['\"]\s*\]",
    re.S,
)
_IDENTITY_SOURCE = re.compile(
    r"authInfo|get_access_token\s*\(|\b(?:ctx|context|wrapper)\s*\.\s*(?:context|deps|user|session|principal)\b|\bconfigurable\b"
)
_CTX_ANNOTATION = re.compile(
    r"RunContextWrapper|RunContext|ToolContext|ToolRuntime|RunnableConfig|InjectedToolArg|InjectedState|CallbackManager\w*|\bContext\b"
)
_CTX_PARAM_NAMES = {"self", "cls", "ctx", "context", "config", "run_manager", "callbacks", "runtime", "tool_context", "wrapper"}
_FETCH_CALL = re.compile(
    r"(?<![\w$.])fetch\s*\(|\baxios\s*(?:\.\s*(?:get|post|request)\s*)?\(|\b(?:requests|httpx|client|session)\s*\.\s*(?:get|post|request)\s*\("
    r"|\burlopen\s*\(|\bpage\s*\.\s*goto\s*\("
)
# In a tool's description, "inbox" alone can be a state of the app's own records ("Inbox tasks become 'todo'"): it
# counts only as someone's mailbox (`reads the user's inbox`).
_UNTRUSTED_SOURCE = re.compile(
    r"(?i)\b(?:browse|scrape|crawl|read_?emails?|readInbox|(?:the|your|my|their|his|her|a|an|user'?s?|person'?s?)\s+(?:e-?mail\s+)?inbox|"
    r"search_?web|web_?search|tavily|serpapi|similarity_?search|similaritySearch|load_?url|playwright|puppeteer)\b"
)
_READ_ONLY_TOOL_NAME = re.compile(
    r"^(?!check[_-]?(?:[oO]ut|[iI]n)(?![a-z]))(?:(?:get|list|read|check|fetch|find|search|query|view|show|describe|inspect|count|status)(?:_|-|[A-Z])|"
    r"(?:get|list|read|check|fetch|find|search|query|view|show|describe|inspect|count|status)$)"
)
# A name that starts with a word for reading and goes on to something else: `get_or_delete_user`, `findThenRemove`, `fetch_delete`.
_ALSO_ACTS = re.compile(
    r"_(?:and|or|then|plus)_|_(?:delete|remove|destroy|drop|purge|revoke|wipe|erase|truncate)"
    r"(?!_(?:status|polic|histor|log|event|request|permission|option|preview|marker))(?:_|\Z)")
# Parts of a name that only look like a word for deleting or for running code.
_LOOKALIKES = {
    "destructive": re.compile(r"[dD]rop(?:box|down|zone)|(?i:drag[_-]?and[_-]?drop|(?:back|tear|rain)drop)"),
    "code-execution": re.compile(
        r"(?i)execution_(?:summary|output|log|status|history|result|info|detail|report)|symbolic_execution|"
        r"evaluate_(?:candidate|plan|response|answer|quality|score|metric|result|model)|self_evaluate|retrieval|revalidate|medieval"),
}
# A tool that takes one of these runs it, whatever its name goes on to say: `get_execution_result(code)`.
_TAKES_CODE = re.compile(r"(?i)(?:(?:source|python|js|javascript|shell|bash)_?)?(?:code|script|command|cmd|expression|expr|program|snippet)s?|python|javascript|js|shell|bash")
_NAME_CAPS = {
    "destructive": re.compile(r"(?i)delete|remove|destroy|drop|purge|revoke|wipe|erase|truncate"),
    "payments": re.compile(r"(?i)refund|charge|payout|transfer_?funds|send_?money|capture_?payment|issue_?credit"),
    "external-communication": re.compile(r"(?i)send|e_?mail|notify|post_?message|sms|tweet|publish"),
    "untrusted-input": re.compile(r"(?i)fetch_?url|read_?url|browse|scrape|crawl|search.*web|web.*search|read_?e?mails?|inbox"),
    "code-execution": re.compile(r"(?i)exec|shell|bash|terminal|eval|python_?repl|run_?(?:code|command|script|python|sql|query)"),
}
PERMISSION_MODE = re.compile(
    r"permissionMode\s*:\s*['\"]bypassPermissions['\"]|permission_mode\s*=\s*['\"]bypassPermissions['\"]"
    r"|allowDangerouslySkipPermissions\s*:\s*true|allow_dangerously_skip_permissions\s*=\s*True|--dangerously-skip-permissions"
)

_JS_TOOL_SPECS = {
    "ai": "vercel-ai",
    "@openai/agents": "openai-agents",
    "@langchain/core/tools": "langchain",
    "langchain/tools": "langchain",
    "@anthropic-ai/claude-agent-sdk": "claude-agent-sdk",
    "@mastra/core/tools": "mastra",
    "@mastra/core": "mastra",
}
_JS_FILE_APPROVAL = {
    "vercel-ai": re.compile(r"\btoolApproval\b|\bexperimental_toolApproval\b|\bonToolApproval\b"),
    "claude-agent-sdk": re.compile(r"\bcanUseTool\s*:"),
    "langchain": re.compile(r"\bHumanInTheLoop\w*\s*\(|\bhumanInTheLoop\w*\s*\(|\binterruptBefore\s*:"),
}
_PY_FILE_APPROVAL = {
    "langchain": re.compile(r"\bHumanInTheLoopMiddleware\s*\(|\binterrupt_before\s*="),
    "claude-agent-sdk": re.compile(r"\bcan_use_tool\s*="),
}
_JS_TRANSPORTS = [
    (re.compile(r"\bnew\s+(?:Node|WebStandard)?StreamableHTTPServerTransport\s*\("), "streamable-http"),
    (re.compile(r"\bnew\s+SSEServerTransport\s*\("), "sse"),
    (re.compile(r"\bnew\s+StdioServerTransport\s*\("), "stdio"),
    (re.compile(r"\bcreateMcpHandler\s*\(|\bcreateMcpExpressApp\s*\("), "streamable-http"),
]
_JS_SERVER_CTOR = re.compile(r"(?:(?<![\w$.])(?:this\s*\.\s*)?([A-Za-z_$][\w$]*)\s*(?::\s*[\w$<>]+\s*)?=\s*)?\bnew\s+(McpServer|Server)\s*\(")
_JS_TOOL_REG = re.compile(r"(?<![\w$.])((?:this\s*\.\s*)?[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)\s*\.\s*(registerTool|tool)\s*\(")
_JS_CALL_HANDLER = re.compile(r"\.\s*setRequestHandler\s*\(\s*CallToolRequestSchema\b")
_JS_BOUND = re.compile(r"((?:this\s*\.\s*)?[A-Za-z_$][\w$.]*)\s*\.\s*bind\s*\(")
_EXPOSURE = {"stdio": 0, "unknown": 1, "sse": 2, "streamable-http": 3}
_JS_ROUTE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\.\s*(post|get|all|use|delete|route)\s*\(")
_PY_MCP_CTORS = {"FastMCP", "MCPServer", "Server"}
_PY_LOW_LEVEL = ((re.compile(r"\bStreamableHTTPSessionManager\s*\("), "streamable-http"), (re.compile(r"\bSseServerTransport\s*\("), "sse"),
                 (re.compile(r"\bstdio_server\s*\("), "stdio"))
_PY_RUNS = {"run", "run_async", "run_stdio_async", "streamable_http_app", "http_app", "sse_app", "run_streamable_http_async", "run_sse_async",
            "run_http_async"}
_PY_TOOL_BASES = (("langchain", "BaseTool", "langchain"), ("crewai", "BaseTool", "crewai"), ("smolagents", "Tool", "smolagents"))
_PY_TOOL_METHODS = ("_run", "_arun", "forward")
_PY_ROUTE_DECORATORS = {"get", "post", "put", "patch", "delete", "route", "api_route", "websocket"}
_REQUEST_PARAMS = {"request", "req", "ctx", "c", "event"}
_JS_IMPORT = re.compile(r"\bimport\s+(?:type\s+)?\{([^}]*)\}\s*from\s*['\"]([^'\"]+)['\"]")
_JS_CLASS = re.compile(r"(?<![\w$.])(abstract\s+)?class\s+([A-Za-z_$][\w$]*)\s*(?:<[^{}]*?>)?\s*extends\s+([A-Za-z_$][\w$]*)[^{;]*\{")
_JS_TOOL_METHOD = re.compile(r"(?<![\w$.])_call\s*\(")
_JS_CLASS_FIELD = re.compile(r"(?m)^[ \t]*(?:(?:public|protected|override|readonly|static)\s+)*(name|description|schema)\s*(?::[^=\n]+)?=")
_JS_FUNCTION = re.compile(r"(?:\b(\w+)\s*)?\(|(?<![\w$.])[A-Za-z_$][\w$]*\s*=>")
_JS_NOT_A_FUNCTION = {"if", "for", "while", "switch", "catch", "return", "with"}
_JS_DECLARED = re.compile(r"\b(?:const|let|var)\s+(\{[^=;]*\}|[A-Za-z_$][\w$]*)")
_JS_ROUTE_CALL = re.compile(r"\.\s*(?:get|post|put|patch|delete|all|use|route)\s*\([^(){}]*$")
_JS_HTTP_EXPORT = re.compile(r"^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|handler|default)$")
_JS_SERVER_ACTION = re.compile(r"\A\s*\{?\s*['\"]use server['\"]")
_JS_NAME = re.compile(r"[A-Za-z_$][\w$]*")
# The person a toolset is made for: a name such as ``userId``, ``current_user``, or ``org_id``.
_CALLER = (r"_?(?:(?:current|auth|authenticated|logged_?in|session)_?)?(?:user|caller|principal|actor|member|customer|owner|viewer|org|"
           r"organi[sz]ation|tenant|workspace|team|company|account)(?:_?(?:id|uuid))?")
_CALLER_NAME = re.compile(rf"(?i)^{_CALLER}$")
# A parameter of the function that makes the tools, such as ``createTools(session)`` or ``buildTools(ctx)``, may hold the
# caller, but these names also name a database session or a request. Only their caller fields count: ``session.orgId``,
# ``ctx.user``, never ``session.get(...)``, ``ctx.request.body`` or ``ctx.query``.
_HOLDS_A_CALLER = re.compile(r"^(?:session|auth|identity|claims|ctx|context)$")
_DB_SESSION_TYPE = re.compile(r"\b(?:Session|AsyncSession|ClientSession|Connection|Engine|sessionmaker|PrismaClient)\b")


def _caller_fields(name: str, code: str) -> List[str]:
    """``session.orgId`` and ``ctx.user`` in ``code``: the fields of ``name`` that hold the caller, read but never called."""
    found = re.finditer(rf"(?<![\w$.]){re.escape(name)}\s*[?!]?\.\s*({_CALLER})\b(?!\s*\()", code, re.I)
    return sorted({f"{name}.{m.group(1)}" for m in found})
_CALLER_FIELD = re.compile(rf"(?i)\b(?:self|this)\s*\.\s*({_CALLER})\b(?!\s*(?:\(|=(?!=)))")
# ``user = await get_user()``: nothing the client chose goes in, so what comes back is the caller.
_CALLER_LOOKUP = re.compile(
    r"(?im)^[ \t{]*(?:(?:const|let|var)\s+)?(\{[^=;\n]*\}|[A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*(?:await\s+)?[\w$.]*"
    r"(?:user|session|auth|viewer|caller|principal|tenant|org|account)\w*\s*\(\s*(?:req|request|headers\s*\(\s*\)|cookies\s*\(\s*\))?\s*\)")
_AUTH_MIDDLEWARE_WORDS = {"auth", "authentication", "jwt", "bearer", "oauth", "login", "token"}
_PY_ASSIGNMENT = re.compile(r"^([A-Za-z_]\w*)[ \t]*(?::[^=\n]+)?=[ \t]*(.+)$", re.M)
_JS_ASSIGNMENT = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*((?:(?!\b(?:const|let|var)\s)[^;]){1,2000}?)(?:;|\n\S)", re.S)
# A client that an object keeps: `this.stripe = new Stripe(...)`, `private stripe = new Stripe(...)`, `self.client = ...`.
_FIELD_ASSIGNMENT = re.compile(
    r"^[ \t]*(?:(?:this|self)\.|(?:(?:private|protected|public|readonly)[ \t]+)+)([A-Za-z_$][\w$]*)[ \t]*(?::[^=\n]+)?=[ \t]*(.+)$", re.M)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _capabilities(body: BodyAnalysis, name: str, description: str, inputs: Sequence[str], handler_code: str,
                  lang: str) -> List[str]:
    caps = set(body.capabilities)
    if "untrusted-input" in caps and not _reads_untrusted(handler_code, inputs, lang):
        caps.discard("untrusted-input")
    read_only = bool(_READ_ONLY_TOOL_NAME.search(name)) and not _ALSO_ACTS.search("_".join(name_words(name)))
    for cap, pat in _NAME_CAPS.items():
        if cap in ("destructive", "payments") and read_only:
            continue
        lookalike = None if cap == "code-execution" and any(map(_TAKES_CODE.fullmatch, inputs)) else _LOOKALIKES.get(cap)
        if pat.search(lookalike.sub(" ", name) if lookalike else name):
            caps.add(cap)
    if description and _UNTRUSTED_SOURCE.search(description):
        caps.add("untrusted-input")
    return sorted(caps)


def _reads_untrusted(code: str, inputs: Sequence[str], lang: str) -> bool:
    """Untrusted content enters when the model picks the URL, or the tool reads web/mail/search sources."""
    skel = lexer.skeleton_py(code) if lang == "python" else lexer.skeleton_js(code)
    if _UNTRUSTED_SOURCE.search(skel):
        return True
    names = set(inputs)
    for m in _FETCH_CALL.finditer(skel):
        open_idx = m.end() - 1
        close = lexer.find_matching(skel, open_idx)
        if close < 0:
            continue
        spans = lexer.split_args(skel, open_idx, close)
        if not spans:
            continue
        first = code[spans[0][0]: spans[0][1]].strip()
        head = re.match(r"[`'\"]?(?:\$\{|f?['\"]?\{)?\s*([A-Za-z_$][\w$]*)", first)
        if head and head.group(1) in names and not re.match(r"[`'\"][^$`{]", first):
            return True
        if first.startswith("f") and re.match(r"f['\"]\{(\w+)", first) and re.match(r"f['\"]\{(\w+)", first).group(1) in names:
            return True
    return False


def _file_approval(pattern: re.Pattern, skel: str, code: str, name: str) -> bool:
    """Whether an agent in the file asks a person before ``name`` runs. A list of tools limits it to those tools."""
    if not pattern.search(skel):
        return False
    listed = [m for m in re.finditer(r"\binterrupt_?[oO]n\s*[:=]\s*\{", skel)]
    named: Dict[str, str] = {}
    for m in listed:
        close = lexer.find_matching(skel, m.end() - 1)
        named.update(re.findall(r"['\"]?([A-Za-z_][\w-]*)['\"]?\s*:\s*([A-Za-z_{\[]+)", code[m.end(): close]) if close > 0 else [])
    return named[name].lower() != "false" if name in named else not named


def _approval_in_config(text: str) -> bool:
    return bool(
        re.search(r"\bneedsApproval\s*:\s*(?!false\b|undefined\b|null\b)\S", text)
        or re.search(r"\bneeds_approval\s*=\s*(?!False\b|None\b)\S", text)
    )


_SAFE_ROOTS = {"JSON", "Math", "String", "Number", "Boolean", "Date", "crypto", "uuid", "undefined", "null", "true", "false",
               "None", "True", "False", "os", "settings", "config", "env", "len", "str", "int", "float", "await", "new"}
# Model inputs that a shared credential can take as they come: they name no record, address, or query.
_PLAIN_INPUT = re.compile(r"(?i)(?:amount|currency|quantity|reason|notes?|description|comment|memo)(?:_?(?:cents|minor|text))?")
_CALLED = re.compile(r"(?<![\w$.])(?:(?:this|self)\s*\.\s*)?([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)\s*\(")
_CALLED_ON_NEW = re.compile(r"(?<![\w$.])([A-Z][\w$]*)\s*\([^()]*\)\s*\.\s*([A-Za-z_$][\w$]*)\s*\(")  # `new Billing().purge(`, `Billing().purge(`
_HTTP_CALL = re.compile(r"(?<![\w$.])(?:fetch|(?:axios|got|ky|superagent|requests|httpx)(?:\s*\.\s*[a-z]+)?)\s*\(")
_CHAIN = r"(?<![\w$.])[A-Za-z_$][\w$]*(?:\s*[?!]?\.\s*[A-Za-z_$][\w$]*)*"
_COMPARED = re.compile(rf"({_CHAIN})\s*!==?\s*({_CHAIN})")


_MAX_CREDENTIAL_CALLS = 50  # in one tool, and the calls of project functions and the checks of one record; more than that are not read
_Helper = Callable[[Any, str], Optional[Tuple[Any, str, Dict[str, str]]]]  # (file, name of a call) -> its file, code, and credential variables


def _credential_uses(code: str, skel: str, cred_vars: Dict[str, str]) -> List[int]:
    """Where a privileged shared credential is read, or the client that was made with it is named."""
    names = [var for var, env in cred_vars.items() if PRIVILEGED_CREDENTIAL.search(env)]
    uses = [m.start() for var in names for m in re.finditer(rf"(?<![\w$.]){re.escape(var)}(?![\w$])", skel)]
    return uses + [m.start() for m in CREDENTIAL_ENV.finditer(code) if any(g and PRIVILEGED_CREDENTIAL.search(g) for g in m.groups())]


def _credential_call_tags(code: str, lang: str, cred_vars: Dict[str, str], identity: Sequence[str], at: Any, helper: _Helper) -> List[str]:
    """``credential-call-checked-ids`` when the code uses a shared credential only to call its client or to send an HTTP
    request, and every value these calls take is one the tool can vouch for: a literal, a plain model input (``amount``),
    the caller's own field, or a field of a record that the code compared with the caller first (``charge.stripeId``).
    Nothing when there is any other use or value (``s = stripe``, ``input.customerId``, ``...input``, a template), or when
    a function of the project that the code calls uses such a credential itself."""
    is_py = lang == "python"
    skel = lexer.skeleton_py(code) if is_py else lexer.skeleton_js(code)
    uses = _credential_uses(code, skel, cred_vars)
    clients = "|".join(map(re.escape, cred_vars)) or "$^"
    calls = list(re.finditer(rf"(?<![\w$.])(?:{clients})(?:\s*[?!]?\.\s*[\w$]{{1,60}}){{1,7}}\s*\(", skel)) + list(_HTTP_CALL.finditer(skel))
    if not uses or len(calls) > _MAX_CREDENTIAL_CALLS or len(uses) > _MAX_CREDENTIAL_CALLS:
        return []
    checks = _record_checks(code, skel, is_py, identity)
    spans = []
    for m in calls:
        open_idx, close = m.end() - 1, -1
        while open_idx >= 0:  # and what is called on its result: `client.from("t").delete().eq("id", id)`
            close = lexer.find_matching(skel, open_idx)
            records = _records_taken(code[open_idx + 1: close], skel[open_idx + 1: close], is_py, identity) if close > 0 else None
            if records is None or not all(_still_checked(skel, is_py, record, checks.get(record, []), m.start()) for record in records):
                return []
            following = re.compile(r"\s*[?!]?\.\s*[\w$]+\s*\(").match(skel, close + 1)
            open_idx = following.end() - 1 if following else -1
        spans.append((m.start(), close))
    if not all(any(a <= use < b for a, b in spans) for use in uses):
        return []
    todo, seen = [(at, skel, 0)], {code}
    while todo:
        at, skel, depth = todo.pop()
        called = {re.sub(r"\s+", "", name) for name in _CALLED.findall(skel)} | {".".join(names) for names in _CALLED_ON_NEW.findall(skel)}
        if len(called) > _MAX_CREDENTIAL_CALLS:
            return []
        for name in called:
            found = helper(at, name)
            if found is None or found[1] in seen:
                continue
            seen.add(found[1])
            inner = lexer.skeleton_py(found[1]) if is_py else lexer.skeleton_js(found[1])
            if _credential_uses(found[1], inner, found[2]):
                return []
            if depth < 2:
                todo.append((found[0], inner, depth + 1))
    return ["credential-call-checked-ids"]


def _records_taken(code: str, args: str, is_py: bool, identity: Sequence[str]) -> Optional[Set[str]]:
    """The records that the arguments of a call take fields of, when every other value is a literal, plain, or the
    caller's; None when one is not."""
    if re.search(r"\.\.\.|=>|\b(?:function|lambda|if)\b|(?<![?])\?(?![.?])|(?:^|[,(\[{])\s*\*", args) or (
            re.search(r"(?i)\b(?:f|fr|rf)['\"]", code) if is_py else "${" in code):
        return None
    args = re.sub(r"(?<![\w$.])[\w$]+\s*" + (r"=(?!=)" if is_py else r":(?!:)"), " ", args)  # `customer=`, `customer:`
    records: Set[str] = set()
    for m in re.finditer(rf"({_CHAIN})(\s*\()?", args):
        names = re.split(r"\s*[?!]?\.\s*", m.group(1))
        if names[0] in _SAFE_ROOTS or names[:2] == ["process", "env"]:
            continue
        names = names[:-1] if m.group(2) else names  # `charge.stripeId.toString()`
        if names and (_PLAIN_INPUT.fullmatch(names[-1]) or _is_the_caller(names, identity)):
            continue
        if len(names) < 2:
            return None
        records.add(names[0])
    return records


def _is_the_caller(names: Sequence[str], identity: Sequence[str]) -> bool:
    """Whether a chain reads the caller: ``user.id``, ``session.orgId``, never ``ctx.request.body.userId``."""
    for known in [*(one.split(".") for one in identity), ["self"], ["this"]]:
        if list(names[: len(known)]) == known and (_CALLER_NAME.match(known[-1]) or _CALLER_NAME.match("".join(names[len(known): len(known) + 1]))):
            return True
    return False


def _record_checks(code: str, skel: str, is_py: bool, identity: Sequence[str]) -> Dict[str, List[Tuple[int, int]]]:
    """Where the code leaves, whatever else holds, when a field of a record is not the caller's: record -> (start, end)."""
    out: Dict[str, List[Tuple[int, int]]] = {}
    for start, end, then, then_end in _conditions(code, skel, is_py):
        outcome = skel[then:then_end]
        if re.search(r"&&|\band\b", skel[start:end]) or not re.search(r"\b(?:throw|raise|return)\b", outcome) or re.search(
                r"\b(?:if|for|while|switch)\b", outcome) or re.search(r"\belse\s+if\s*\($|\belif$", skel[max(0, start - 40):start]):
            continue
        then_end += skel.startswith("}", then_end)
        for m in _COMPARED.finditer(skel, start, end):
            a, b = (re.split(r"\s*[?!]?\.\s*", side) for side in m.groups())
            for record, caller in ((a, b), (b, a)):
                if len(record) > 1 and _is_the_caller(caller, identity):
                    out.setdefault(record[0], []).append((start, then_end))
    return out


def _still_checked(skel: str, is_py: bool, record: str, checks: Sequence[Tuple[int, int]], at: int) -> bool:
    """Whether one of the checks of a record covers the code at ``at``: not in a branch that ended, nor of an older value."""
    for start, then_end in checks[:_MAX_CREDENTIAL_CALLS]:
        between = skel[then_end:at]
        indent = len(re.compile(r"[ \t]*").match(skel, skel.rfind("\n", 0, start) + 1).group())  # type: ignore[union-attr]
        left = re.search(rf"^[ \t]{{0,{indent - 1}}}\S", between, re.M) if is_py and indent else not is_py and _closes(between)
        if then_end <= at and not left and not re.search(rf"(?<![\w$.]){re.escape(record)}(?:\s*\.\s*[\w$]+)*\s*=(?![=>])", between):
            return True
    return False


def _closes(skel: str) -> bool:
    """Whether a piece of code closes a block that it did not open."""
    return min(accumulate((1 if ch == "{" else -1 for ch in re.findall(r"[{}]", skel)), initial=0)) < 0


def _tags(body: BodyAnalysis, name: str, code: str, caps: Sequence[str]) -> List[str]:
    tags: Set[str] = set()
    if any(op.op in ("create", "update", "delete") for op in body.data_ops) or {"destructive", "payments"} & set(caps):
        tags.add("state-changing")
    if any(op.model and SENSITIVE_MODEL.search(op.model) for op in body.data_ops) or SENSITIVE_MODEL.search(name):
        tags.add("sensitive")
    if body.exec_from_input:
        tags.add("input-reaches-execution")
    if TOKEN_PASSTHROUGH.search(code):
        tags.add("token-passthrough")
    return sorted(tags)


_TABLE_ENTRY_NAME = re.compile(r"([A-Za-z_$][\w$]*)\s*\.\s*name$")
_TABLE_HANDLER_KEYS = ("handler", "execute", "run", "callback", "cb", "fn", "service")
_NOT_DESTRUCTIVE = re.compile(r"\bdestructive_?[Hh]int['\"]?\s*[:=]\s*(?:false|False)\b")


def _annotation_tags(config_text: str) -> List[str]:
    """What an MCP tool's annotations declare about it: ``destructiveHint: false`` means its writes only add."""
    return ["declared-additive"] if _NOT_DESTRUCTIVE.search(config_text) else []


@lru_cache(maxsize=64)
def _cred_vars_from(code: str, assign: re.Pattern) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for m in assign.finditer(code) if CREDENTIAL_ENV.search(code) else ():
        names = [next((g for g in mm.groups() if g), "") for mm in CREDENTIAL_ENV.finditer(m.group(2))]
        names = [n for n in names if n and CREDENTIAL_NAME.search(n)]
        if names:
            out[m.group(1)] = next((n for n in names if PRIVILEGED_CREDENTIAL.search(n)), names[0])
    return out


def _helper_credentials(code: str, assign: re.Pattern, imports: Iterable[Tuple[str, str, Optional[str]]]) -> Dict[str, str]:
    """The credential variables of a helper's file, also those that its objects keep (``this.stripe``) and those that it
    ``imports``: (name, code of the file it is from, name there, if not the file itself). A database client that it
    imports is the app's own, not a shared account."""
    fields = _cred_vars_from(code, _FIELD_ASSIGNMENT)
    out = {**_cred_vars_from(code, assign), **{f"{this}.{name}": env for name, env in fields.items() for this in ("this", "self")}}
    for name, origin, there in imports:
        held = {var: env for var, env in _cred_vars_from(origin, assign).items() if not re.search(r"DATABASE|DB_", env)}
        env = held.get(there) if there else next((env for env in held.values() if PRIVILEGED_CREDENTIAL.search(env)), None)
        if env:
            out.setdefault(name, env)
    return out


def _authz(body: BodyAnalysis, scope_ev: List[str], via: List[str], unresolved: bool) -> Tuple[str, List[str]]:
    base = "permission" if scope_ev else "none"
    authz, ev = summarize_authz(body, base)
    ev = scope_ev + ev + via
    if authz == "none" and unresolved and not body.data_ops:
        authz = "unknown"
        ev.append("data access is delegated to code that could not be resolved")
    return authz, ev


def _dedupe(items: Iterable[str]) -> List[str]:
    seen: Set[str] = set()
    out = []
    for it in items:
        if it not in seen:
            seen.add(it)
            out.append(it)
    return out


def _tool_authn(server: Optional[McpServer], kind: str) -> Tuple[str, List[str]]:
    if kind == "agent-tool":
        return "unknown", ["runs inside an agent; authentication happens where the agent is invoked"]
    if server is None:
        return "unknown", ["MCP server for this tool was not found"]
    where = f"{server.transport_file or server.file}:{server.auth_line or server.transport_line or server.line}"
    if server.auth == "enforced":
        return "enforced", [f"MCP server requires a bearer token ({where})"]
    if server.auth == "none":
        return "none", [f"MCP server on {server.transport} transport has no authentication ({where})"]
    if server.auth == "not-applicable":
        return "unknown", ["stdio transport: the client that launches the server controls access"]
    return "unknown", ["MCP server transport or authentication could not be resolved"]


# ---------------------------------------------------------------------------
# TypeScript / JavaScript
# ---------------------------------------------------------------------------


class _Js:
    def __init__(self, files: FileSet, config: Config, result: AgentResult,
                 project: Optional[_JsProject] = None, http: Optional[Sequence[Entrypoint]] = None) -> None:
        self.p = project if project is not None else _JsProject(files, config)
        self.http = http if http is not None else extract_js(files, config).entrypoints
        self.unread: List[str] = []
        self.functions: Dict[str, List[Func]] = {}  # every function of a file, once a tool in it needs them
        self.tool_classes: Dict[Tuple[str, str], str] = {}  # (file, name) of an imported tool class -> framework
        self.credentials: Dict[str, Dict[str, str]] = {}  # file of a helper -> its credential variables
        self.b = _Builder(self.p)
        self.config = config
        self.result = result
        self.servers: Dict[Tuple[str, int], McpServer] = {}
        self.server_vars: Dict[str, Dict[str, McpServer]] = {}

    # -- MCP servers ---------------------------------------------------------
    def servers_and_transports(self) -> None:
        for path, f in self.p.files.items():
            if re.search(r"@modelcontextprotocol|mcp-handler|@vercel/mcp-adapter|\bMcpServer\b", f.code):
                with guard(self.result.parse_errors, path, "MCP server extraction"):
                    self._file_servers(path, f)
        found: Dict[int, List[Tuple[int, JsFile, int, str]]] = {}
        servers = {id(srv): srv for srv in self.servers.values()}
        for path, f in self.p.files.items():
            with guard(self.result.parse_errors, path, "MCP transport extraction"):
                for pat, transport in _JS_TRANSPORTS:
                    for m in pat.finditer(f.skel):
                        for srv in self._servers_for_transport(f):
                            found.setdefault(id(srv), []).append((_EXPOSURE[transport], f, m.start(), transport))
        for key, transports in found.items():
            _, f, off, transport = max(transports, key=lambda t: t[0])  # the most exposed one; the first of equals
            with guard(self.result.parse_errors, f.path, "MCP transport extraction"):
                self._apply_transport(servers[key], f, off, transport)

    def _file_servers(self, path: str, f: JsFile) -> None:
        for m in _JS_SERVER_CTOR.finditer(f.skel):
            if m.group(2) == "Server" and "@modelcontextprotocol/sdk/server" not in f.code:
                continue
            open_idx = m.end() - 1
            close = lexer.find_matching(f.skel, open_idx)
            args = f.code[open_idx + 1: close] if close > 0 else ""
            nm = re.search(r"\bname\s*:\s*['\"]([^'\"]+)['\"]", args)
            ctor_off = f.skel.find("new", m.start())
            srv = McpServer(file=path, line=f.line(ctor_off), sdk="mcp-typescript", name=nm.group(1) if nm else None)
            self.servers[(path, srv.line)] = srv
            if m.group(1):
                self.server_vars.setdefault(path, {})[m.group(1)] = srv
        for m in re.finditer(r"\bcreateMcpHandler\s*\(", f.skel):
            srv = McpServer(file=path, line=f.line(m.start()), sdk="mcp-handler")
            self.servers[(path, srv.line)] = srv

    def _servers_for_transport(self, f: JsFile) -> List[McpServer]:
        local = [s for (p, _), s in self.servers.items() if p == f.path]
        if local:
            return local
        imported = {t[0] for t in f.imports.values() if t[0]}
        linked = [s for (p, _), s in self.servers.items() if p in imported]
        if linked:
            return linked
        return list(self.servers.values()) if len(self.servers) == 1 else []

    def _apply_transport(self, srv: McpServer, f: JsFile, off: int, transport: str) -> None:
        srv.transport = transport
        srv.transport_file = f.path
        srv.transport_line = f.line(off)
        if transport == "stdio":
            srv.auth = "not-applicable"
            srv.origin_validation = "not-applicable"
            srv.evidence.append(f"stdio transport ({f.path}:{srv.transport_line})")
            return
        srv.evidence.append(f"{transport} transport ({f.path}:{srv.transport_line})")
        code = f.code
        bearer_vars = {m.group(1) for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*requireBearerAuth\s*\(", code)}
        route = self._enclosing_route(f, off)
        served_by = self._http_entrypoints(f, off)
        if not served_by and "createMcpHandler" in code:
            served_by = [ep for ep in self.http if ep.file == f.path and ep.kind == "http"]
        auth_blob = " ".join(route[0] + route[1]) if route is not None else code if "createMcpHandler" in code else ""
        auth_blob += " " + " ".join(name for ep in served_by for name in ep.middleware)
        bearer_ref = re.search(r"\brequireBearerAuth\s*\(|\bverifyBearerToken\b|\bwithMcpAuth\s*\(", auth_blob) or any(
            re.search(rf"(?<![\w$.]){re.escape(v)}\b", auth_blob) for v in bearer_vars
        )
        if bearer_ref:
            call = re.search(r"\b(requireBearerAuth|withMcpAuth)\s*\(", code)
            optional = bool(re.search(r"\bwithMcpAuth\s*\([^;]*\brequired\s*:\s*false", code, re.S))
            srv.auth = "none" if optional else "enforced"
            if call:
                srv.auth_line = f.line(call.start())
                close = lexer.find_matching(f.skel, call.end() - 1)
                options = code[call.end(): close] if close > 0 else ""
                srv.audience_validated = bool(
                    re.search(r"\bexpectedResource\b|\bresourceUrl\b|\baudience\b", options)
                    or _TS_AUDIENCE_CHECK.search(code + "\n" + (self.p.files[srv.file].code if srv.file in self.p.files else ""))
                )
            srv.evidence.append("bearer token required" if not optional else "withMcpAuth(required: false)")
        elif served_by:
            weakest = min(served_by, key=lambda ep: {"none": 0, "public": 0, "unknown": 1}.get(ep.authn, 2))
            srv.auth = {"enforced": "enforced", "unknown": "unknown"}.get(weakest.authn, "none")
            srv.evidence.append(f"served by {weakest.id} ({weakest.file}:{weakest.line})")
            srv.evidence.extend(weakest.authn_evidence)
        elif route is not None:
            authn, _, ev, _ = self.p.classify_mw(f, [Mw("", re.sub(r"\s+", " ", t).strip()[:120], f.path, f.line(off)) for t in route[0] if t.strip()])
            srv.auth = "enforced" if authn == "enforced" else "unknown"
            srv.evidence.extend(ev or ["what runs before the route that serves this transport could not be resolved"])
        else:
            srv.auth = "unknown"
            srv.evidence.append("could not find the HTTP route that serves this transport")
        bind = re.search(r"\.\s*listen\s*\([^)]*?['\"](0\.0\.0\.0|::)['\"]|\bhost(?:name)?\s*:\s*['\"](0\.0\.0\.0|::)['\"]", code)
        if bind:
            srv.bind_all_interfaces = True
            quote = code.find("'" + (bind.group(1) or bind.group(2)), bind.start())
            if quote < 0:
                quote = code.find('"' + (bind.group(1) or bind.group(2)), bind.start())
            srv.bind_line = f.line(quote if quote >= 0 else bind.start())
        server_code = self.p.files[srv.file].code if srv.file in self.p.files else ""
        both = code + "\n" + server_code
        if re.search(r"\benableDnsRebindingProtection\s*:\s*false\b", both):
            srv.origin_validation = "disabled"
        elif re.search(
            r"\ballowedHosts\b|\ballowedOrigins\b|\bhostHeaderValidation\b|\benableDnsRebindingProtection\s*:\s*true|"
            r"\bvalidateOrigin\b|headers\s*\.\s*origin\b|\.get\s*\(\s*['\"]origin['\"]|\bcreateMcpExpressApp\s*\(",
            both,
        ):
            srv.origin_validation = "enabled"
        else:
            srv.origin_validation = "none"

    def _http_entrypoints(self, f: JsFile, off: int) -> List[Entrypoint]:
        """The HTTP entrypoints whose handler contains ``off``."""
        line = f.line(off)
        here = [ep for ep in self.http if ep.file == f.path and ep.kind == "http" and ep.line <= line <= ep.end_line]
        if here:
            return here
        enclosing = [fn for fn in f.funcs.values() if fn.body_start < off < fn.body_end and fn.name]
        names = {fn.name for fn in enclosing}
        return [ep for ep in self.http if ep.kind == "http" and ep.handler and ep.handler.split(".")[-1] in names
                and (ep.file == f.path or any(target == f.path for target, _ in self.p.files[ep.file].imports.values()))]

    def _enclosing_route(self, f: JsFile, off: int) -> Optional[Tuple[List[str], List[str]]]:
        """Return (middleware arg texts, earlier app.use() arg texts) for the route whose handler contains ``off``."""
        best = None
        for m in _JS_ROUTE.finditer(f.skel):
            open_idx = m.end() - 1
            close = lexer.find_matching(f.skel, open_idx)
            if close < 0 or not (open_idx < off < close):
                continue
            if best is None or open_idx > best[0]:
                best = (open_idx, close, m)
        if best is None:
            return None
        open_idx, close, m = best
        spans = lexer.split_args(f.skel, open_idx, close)
        texts = [f.code[a:b] for a, b in spans]
        if texts and re.match(r"\s*['\"`]", texts[0]):
            texts = texts[1:]
        mws = texts[:-1]
        before = []
        for u in re.finditer(rf"(?<![\w$.]){re.escape(m.group(1))}\s*\.\s*use\s*\(", f.skel[: m.start()]):
            c = lexer.find_matching(f.skel, u.end() - 1)
            if c > 0:
                before.append(f.code[u.end(): c])
        return mws, before

    # -- tools ---------------------------------------------------------------
    def tools(self) -> None:
        for path, f in self.p.files.items():
            with guard(self.result.parse_errors, path, "tool extraction"):
                self.file_tools(path, f)
        for path, f in self.p.files.items() if self.tool_classes else ():
            with guard(self.result.parse_errors, path, "tool class extraction"):
                self._class_tools(f)

    def file_tools(self, path: str, f: JsFile) -> None:
        cred_vars = _cred_vars_from(f.code, _JS_ASSIGNMENT)
        self._mcp_tools(f, cred_vars)
        self._agent_tools(f, cred_vars)
        for m in PERMISSION_MODE.finditer(f.code):
            ln = f.line(m.start())
            self.result.permission_modes.append(Location(path=path, line=ln, snippet=f.text_line(m.start()).strip()[:200]))

    def _server_for(self, f: JsFile, recv: str, off: int) -> Optional[McpServer]:
        by_var = self.server_vars.get(f.path, {})
        if recv in by_var:
            return by_var[recv]
        local = sorted((s for (p, _), s in self.servers.items() if p == f.path), key=lambda s: s.line)
        before = [s for s in local if s.line <= f.line(off)]
        if before:
            return before[-1]
        if local:
            return local[0]
        return next(iter(self.servers.values())) if len(self.servers) == 1 else None

    def _mcp_tools(self, f: JsFile, cred_vars: Dict[str, str]) -> None:
        if not re.search(r"@modelcontextprotocol|mcp-handler|@vercel/mcp-adapter|\bMcpServer\b", f.code):
            return
        for m in _JS_TOOL_REG.finditer(f.skel):
            open_idx = m.end() - 1
            close = lexer.find_matching(f.skel, open_idx)
            spans = lexer.split_args(f.skel, open_idx, close) if close > 0 else []
            if len(spans) < 2:
                continue
            name = _text_of(self.p, f, spans[0])
            fn = self._handler(f, spans[-1])
            if not name and self._table_tools(f, m, spans, cred_vars):
                continue
            if not name or "\0" in name or fn is None:
                if m.group(2) == "registerTool" or (name and "\0" not in name):
                    self.unread.append(f"{f.path}:{f.line(m.start())}")
                continue
            config_text = " ".join(f.code[a:b] for a, b in spans[1:-1])
            self._mcp_tool(f, fn, name, m.start(), re.sub(r"\s+", "", m.group(1)).replace("this.", ""), self._inputs(f, fn, config_text), cred_vars, config_text)
        for m in _JS_CALL_HANDLER.finditer(f.skel):
            open_idx = f.skel.find("(", m.start())
            close = lexer.find_matching(f.skel, open_idx)
            spans = lexer.split_args(f.skel, open_idx, close) if close > 0 else []
            fn = self._handler(f, spans[-1]) if len(spans) > 1 else None
            if fn is None:
                self.unread.append(f"{f.path}:{f.line(m.start())}")
            else:
                self._mcp_tool(f, fn, "tools/call", m.start(), "", fn.params[:1], cred_vars, "")

    # -- tool tables: `for (const tool of TOOLS) server.registerTool(tool.name, ..., (args) => tool.run(args))` --------
    def _table_tools(self, f: JsFile, reg: "re.Match[str]", spans: Sequence[Tuple[int, int]], cred_vars: Dict[str, str]) -> bool:
        """Emit the tools of a table that one registration call registers in a loop. True when the table was read."""
        named = _TABLE_ENTRY_NAME.match(f.skel[spans[0][0]: spans[0][1]].strip())
        table = self._table(f, named.group(1), reg.start()) if named else None
        if table is None:
            return False
        g, open_idx, close = table
        recv = re.sub(r"\s+", "", reg.group(1)).replace("this.", "")
        srv = self._server_for(f, recv, reg.start())
        emitted = 0
        for a, b in lexer.split_args(g.skel, open_idx, close):
            brace = g.skel.find("{", a, b)
            if brace < 0 or not re.match(r"\s*(?:\{|[A-Za-z_$][\w$.]*\s*\(\s*\{)", g.skel[a:b]):
                continue
            obj_end = lexer.find_matching(g.skel, brace)
            obj_text = g.code[brace: obj_end + 1]
            name = self._prop_string(obj_text, ("name", "id"))
            fn = self._prop_func(g, (brace, obj_end + 1), _TABLE_HANDLER_KEYS)
            if not name:
                continue
            if srv is not None and name not in srv.tools:
                srv.tools.append(name)
            h = self.p.files[fn.file] if fn is not None else g
            params = _top_params(h, fn) if fn is not None else []
            # `run: (ctx, input) => ...` takes the caller's context first; `handler: (input) => ...` only the input.
            ctx_params, inputs = (params[:1], self._inputs(h, None, obj_text) + params[1:2]) if len(params) > 1 else (
                [], self._inputs(h, fn, obj_text))
            self._emit(h, fn, kind="mcp-tool", framework=(srv.sdk if srv else "mcp-typescript"), name=name, line=g.line(a),
                       inputs=inputs, ctx_params=ctx_params, cred_vars=cred_vars,
                       config_text=obj_text, server=srv, group=(srv.name or f"{srv.file}:{srv.line}") if srv else None,
                       file_approval=False, at=g)
            emitted += 1
        return emitted > 0

    def _table(self, f: JsFile, var: str, off: int, depth: int = 0) -> Optional[Tuple[JsFile, int, int]]:
        """(file, ``[``, ``]``) of the array a loop variable walks, here or in the caller that hands it over."""
        loops = [m for m in re.finditer(rf"\bfor\s*\(\s*(?:const|let|var)\s+{re.escape(var)}\s+of\s+([A-Za-z_$][\w$]*)\s*\)", f.skel)
                 if m.start() < off]
        if loops:
            return self._array(f, loops[-1].group(1))
        holder = min((fn for fn in f.funcs.values() if fn.body_start < off < fn.body_end and var in fn.params),
                     key=lambda fn: fn.body_end - fn.body_start, default=None)
        if holder is None or depth > 2:
            return None
        at = holder.params.index(var)
        local = holder.name.rpartition(".")[2]
        for call in re.finditer(rf"(?<![\w$.]){re.escape(local)}\s*\(", f.skel):
            if holder.body_start <= call.start() < holder.body_end:
                continue
            close = lexer.find_matching(f.skel, call.end() - 1)
            args = lexer.split_args(f.skel, call.end() - 1, close) if close > 0 else []
            given = f.skel[args[at][0]: args[at][1]].strip() if at < len(args) else ""
            if re.fullmatch(r"[A-Za-z_$][\w$]*", given):
                found = self._table(f, given, call.start(), depth + 1)
                if found:
                    return found
        return None

    def _array(self, f: JsFile, name: str) -> Optional[Tuple[JsFile, int, int]]:
        found = self.p.imported(f, name)
        g, local = found if found else (f, name)
        m = re.search(rf"\b(?:const|let|var)\s+{re.escape(local)}\s*(?::[^=;]{{0,200}})?=\s*\[", g.skel)
        if m is None:
            return None
        close = lexer.find_matching(g.skel, m.end() - 1)
        return (g, m.end() - 1, close) if close > 0 else None

    def _handler(self, f: JsFile, span: Tuple[int, int]) -> Optional[Func]:
        bound = _JS_BOUND.match(f.skel, span[0], span[1])
        if bound:
            return self.p.resolve_func(f, re.sub(r"\s+", "", bound.group(1)))
        fn = _handler_from_span(self.p, f, span, [])[0]
        if fn is not None and f.skel[span[0]: span[1]].lstrip().startswith("{"):
            return None
        return fn

    def _mcp_tool(self, f: JsFile, fn: Func, name: str, off: int, recv: str, inputs: Sequence[str], cred_vars: Dict[str, str], config_text: str) -> None:
        srv = self._server_for(f, recv, off)
        if srv is not None and name not in srv.tools:
            srv.tools.append(name)
        g = self.p.files[fn.file]
        self._emit(g, fn, kind="mcp-tool", framework=(srv.sdk if srv else "mcp-typescript"), name=name, line=f.line(off), inputs=inputs,
                   ctx_params=_top_params(g, fn)[1:], cred_vars=cred_vars, config_text=config_text, server=srv,
                   group=(srv.name or f"{srv.file}:{srv.line}") if srv else None, file_approval=False, at=f)

    def _inputs(self, f: JsFile, fn: Optional[Func], config_text: str) -> List[str]:
        names: List[str] = []
        if fn is not None:
            raw = f.code[fn.start: fn.body_start]
            first = re.match(r"\s*\(?\s*(\{[^}]*\})", raw)
            if first:
                names = _params_of(first.group(1))
            elif fn.params:
                names = [fn.params[0]]
        schema = re.search(r"(?:inputSchema|parameters|schema)\s*:\s*(?:z\s*\.\s*object\s*\(\s*)?\{", config_text)
        if schema:
            start = schema.end() - 1
            skel = lexer.skeleton_js(config_text)
            end = lexer.find_matching(skel, start)
            if end > 0:
                for key in re.findall(r"(?:^|[{,]\s*)([A-Za-z_$][\w$]*)\s*:", skel[start + 1: end]):
                    if key not in names:
                        names.append(key)
        elif not names or (fn is not None and len(names) == 1 and names == fn.params[:1]):
            for key in re.findall(r"(?:^|[{,]\s*)([A-Za-z_$][\w$]*)\s*:\s*z\s*\.", config_text):
                if key not in names:
                    names.append(key)
        return names

    def _agent_tools(self, f: JsFile, cred_vars: Dict[str, str]) -> None:
        frameworks: Dict[str, str] = {}
        for m in _JS_IMPORT.finditer(f.code):
            fw = _JS_TOOL_SPECS.get(m.group(2))
            if not fw:
                continue
            for part in m.group(1).split(","):
                part = part.strip()
                orig, _, local = part.partition(" as ")
                local = (local or orig).strip()
                if fw == "langchain" and orig.strip() in ("StructuredTool", "Tool"):
                    self.tool_classes[(f.path, local)] = fw
                if orig.strip() in ("tool", "createTool", "DynamicStructuredTool", "DynamicTool"):
                    frameworks[local] = fw
        if not frameworks:
            return
        approvals = [pat for fw, pat in _JS_FILE_APPROVAL.items() if fw in frameworks.values()]
        callee = "|".join(re.escape(k) for k in frameworks)
        for m in re.finditer(rf"(?<![\w$.])(new\s+)?({callee})\s*\(", f.skel):
            fw = frameworks[m.group(2)]
            open_idx = m.end() - 1
            close = lexer.find_matching(f.skel, open_idx)
            if close < 0:
                continue
            spans = lexer.split_args(f.skel, open_idx, close)
            if not spans:
                continue
            first = f.code[spans[0][0]: spans[0][1]].strip()
            name: Optional[str] = None
            fn: Optional[Func] = None
            config_text = ""
            if first.startswith("{"):
                config_text = first
                name = self._prop_string(first, ("name", "id"))
                fn = self._prop_func(f, spans[0], ("execute", "func", "handler"))
            elif first[:1] in ("'", '"', "`"):
                name = lexer.string_literal(f.code, spans[0][0], spans[0][1])
                if _is_function_arg(f, spans[-1]):
                    fn = _inline_func(f, spans[-1], name or "tool")
                config_text = " ".join(f.code[a:b] for a, b in spans[1:-1])
            elif _is_function_arg(f, spans[0]):
                fn = _inline_func(f, spans[0], "tool")
                config_text = f.code[spans[1][0]: spans[1][1]] if len(spans) > 1 else ""
                name = self._prop_string(config_text, ("name",))
            if not name:
                name = self._binding_name(f, m.start())
            if not name:
                continue
            inputs = self._inputs(f, fn, config_text)
            ctx_params = _top_params(f, fn)[1:]
            self._emit(f, fn, kind="agent-tool", framework=fw, name=name, line=f.line(m.start()), inputs=inputs,
                       ctx_params=ctx_params, cred_vars=cred_vars, config_text=config_text, server=None,
                       group=self._group(f, m.start()), file_approval=any(_file_approval(pat, f.skel, f.code, name) for pat in approvals))

    def _tool_class(self, f: JsFile, name: str, depth: int = 0) -> Tuple[str, Optional[Func]]:
        """(framework, handler) of a class made from LangChain's tool class, directly or through other project classes."""
        if (f.path, name) in self.tool_classes or depth > 4:
            return self.tool_classes.get((f.path, name), ""), None
        m = next((m for m in _JS_CLASS.finditer(f.skel) if m.group(2) == name), None)
        if m is None:
            found = self.p.imported(f, name)
            path, orig = f.imports.get(name, (None, ""))
            g, local = found or (self.p.files.get(path or ""), orig)
            return self._tool_class(g, local, depth + 1) if g is not None and g is not f else ("", None)
        framework, inherited = self._tool_class(f, m.group(3), depth + 1)
        close = lexer.find_matching(f.skel, m.end() - 1) if framework else -1
        methods = [_function_at(f, call.end() - 1, f"{name}._call") for call in _JS_TOOL_METHOD.finditer(f.skel, m.end(), max(close, m.end()))]
        return framework, next((fn for fn in methods if fn is not None), inherited)

    def _class_tools(self, f: JsFile) -> None:
        cred_vars = _cred_vars_from(f.code, _JS_ASSIGNMENT)
        for m in _JS_CLASS.finditer(f.skel):
            framework, fn = self._tool_class(f, m.group(2))
            close = lexer.find_matching(f.skel, m.end() - 1) if framework else -1
            if close < 0:
                continue
            if fn is None:
                bases = {sub.group(3) for g in self.p.files.values() for sub in _JS_CLASS.finditer(g.skel)}
                if not m.group(1) and m.group(2) not in bases:
                    self.unread.append(f"{f.path}:{f.line(m.start())}")
                continue
            own = fn.file == f.path and m.end() <= fn.body_start < close
            fields = f.code[m.end(): fn.start] + f.code[fn.body_end: close] if own else f.code[m.end(): close]
            config_text = _JS_CLASS_FIELD.sub(r", \1:", fields)
            g = self.p.files[fn.file]
            name = self._prop_string(config_text, ("name",)) or m.group(2)
            self._emit(g, fn, kind="agent-tool", framework=framework, name=name, line=f.line(m.start()),
                       inputs=self._inputs(g, fn, config_text), ctx_params=_top_params(g, fn)[1:], cred_vars=cred_vars,
                       config_text=config_text, server=None, group=f.path, at=f,
                       file_approval=_file_approval(_JS_FILE_APPROVAL["langchain"], f.skel, f.code, name))

    def _closure_identity(self, f: JsFile, fn: Func, inputs: Sequence[str]) -> List[str]:
        """Names that hold the caller in the functions around a tool, as in ``toolsFor(userId)``."""
        code = f.code[fn.body_start: fn.body_end]
        out = [f"this.{m.group(1)}" for m in _CALLER_FIELD.finditer(code)]
        hidden = set(inputs) | set(fn.params) | _declared_js(code)
        if f.path not in self.functions:
            found = [_function_at(f, m.end() - 1 if m.group(0).endswith("(") else m.start(), m.group(1) or "")
                     for m in _JS_FUNCTION.finditer(f.skel) if m.group(1) not in _JS_NOT_A_FUNCTION]
            self.functions[f.path] = [g for g in found if g is not None]
        functions = self.functions[f.path]
        around = [g for g in functions if g.body_start < fn.start and fn.body_end <= g.body_end]
        for outer in sorted(around, key=lambda g: g.body_end - g.body_start):
            own = f.code[outer.body_start: fn.start]
            for inner in functions:
                a, b = inner.body_start - outer.body_start, inner.body_end - outer.body_start
                if 0 < a < b <= len(own):
                    own = own[:a] + re.sub(r"[^\n]", " ", own[a:b]) + own[b:]
            # `ctx` is the request in a handler, which the route and export checks find. Either way only its identity
            # fields (`ctx.user`, `ctx.orgId`) can be the caller, never `ctx.request.body.userId`.
            from_client = bool((_REQUEST_PARAMS - {"ctx"}) & set(outer.params) or _JS_HTTP_EXPORT.match(outer.name)
                               or _JS_ROUTE_CALL.search(f.skel[max(0, outer.start - 300): outer.start])
                               or _JS_SERVER_ACTION.match(f.code) or _JS_SERVER_ACTION.match(own))
            # Next to `ctx`, the other parameters are what the client sent (a Convex action's args, a resolver's
            # arguments); only `ctx`'s own identity fields are the caller.
            callers = [] if from_client or "ctx" in outer.params else [n for n in outer.params if _CALLER_NAME.match(n)]
            if not from_client:
                text = f.code[outer.body_start: outer.body_end]
                callers += [field for n in outer.params if _HOLDS_A_CALLER.match(n) for field in _caller_fields(n, text)]
            body = analyze_body(own, "javascript", id_params=[n for n in outer.params if n not in callers], identity_vars=callers,
                                line_offset=0, config=self.config)
            looked_up = {n for m in _CALLER_LOOKUP.finditer(own) for n in _JS_NAME.findall(m.group(1)) if _CALLER_NAME.match(n)}
            out += sorted((body.identity_names | looked_up | {c for c in callers if "." in c}) - hidden)
            hidden |= set(outer.params) | _declared_js(own)
        return out

    @staticmethod
    def _prop_string(obj_text: str, keys: Sequence[str]) -> Optional[str]:
        for key in keys:
            m = re.search(rf"(?:^|[{{,\s]){key}\s*:\s*['\"`]([^'\"`]+)['\"`]", obj_text)
            if m:
                return m.group(1)
        return None

    def _prop_func(self, f: JsFile, span: Tuple[int, int], keys: Sequence[str]) -> Optional[Func]:
        skel = f.skel
        open_idx = skel.find("{", span[0])
        close = lexer.find_matching(skel, open_idx) if open_idx >= 0 else -1
        if close < 0:
            return None
        for key in keys:
            for m in re.finditer(rf"(?:^|[{{,\s])(?:async\s+)?{key}\s*(:|\()", skel[open_idx:close + 1]):
                at = open_idx + m.end()
                if m.group(1) == "(":
                    return _function_at(f, at - 1, key)
                value = re.compile(r"\s*([A-Za-z_$][\w$.]*)\s*[,}\n]").match(skel, at)
                if value and value.group(1) not in ("async", "function"):
                    return self.p.resolve_func(f, value.group(1))
                end = at
                depth = 0
                while end < close:
                    ch = skel[end]
                    if ch in "([{":
                        depth += 1
                    elif ch in ")]}":
                        if depth == 0:
                            break
                        depth -= 1
                    elif ch == "," and depth == 0:
                        break
                    end += 1
                return _inline_func(f, (at, end), key)
        return None

    @staticmethod
    def _binding_name(f: JsFile, off: int) -> Optional[str]:
        line_start = f.skel.rfind("\n", 0, off) + 1
        head = f.skel[line_start:off]
        m = re.search(r"([A-Za-z_$][\w$]*)\s*(?::\s*[\w$<>\[\]. ]+)?[:=]\s*$", head)
        return m.group(1) if m else None

    def _group(self, f: JsFile, off: int) -> str:
        skel = f.skel
        best: Optional[Tuple[int, str]] = None
        for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*\{", skel[:off]):
            open_idx = m.end() - 1
            close = lexer.find_matching(skel, open_idx)
            if open_idx < off < close and (best is None or open_idx > best[0]):
                best = (open_idx, m.group(1))
        if best:
            return best[1]
        enclosing = [fn for fn in f.funcs.values() if fn.body_start < off < fn.body_end]
        if enclosing:
            return min(enclosing, key=lambda fn: fn.body_end - fn.body_start).name
        return f.path

    def _helper(self, f: JsFile, name: str) -> Optional[Tuple[JsFile, str, Dict[str, str]]]:
        fn = self.p.resolve_func(f, name)
        if fn is None:
            return None
        g = self.p.files[fn.file]
        if g.path not in self.credentials:
            found = ((local, self.p.imported(g, local)) for local in g.imports)
            self.credentials[g.path] = _helper_credentials(
                g.code, _JS_ASSIGNMENT, ((local, at[0].code, at[1] if at[1] != "*" else None) for local, at in found if at))
        return g, g.code[fn.body_start: fn.body_end], self.credentials[g.path]

    def _emit(self, f: JsFile, fn: Optional[Func], *, kind: str, framework: str, name: str, line: int,
              inputs: Sequence[str], ctx_params: Sequence[str], cred_vars: Dict[str, str], config_text: str,
              server: Optional[McpServer], group: Optional[str], file_approval: bool, at: Optional[JsFile] = None) -> None:
        """Emit a tool. ``f`` holds its handler; ``at`` is the file that registers it, when that is another one."""
        path = (at or f).path
        code = f.code[fn.body_start: fn.body_end] if fn else ""
        identity = list(ctx_params) + _identity_vars(code, "javascript") + (self._closure_identity(f, fn, inputs) if fn else [])
        ids = [n for n in inputs if ID_NAME.match(n)]
        body, via, unresolved = self.b.analyze_handler(fn, id_params=ids, identity_vars=identity, request_vars=inputs,
                                                       credential_vars=cred_vars)
        scope_ev = self._scope_evidence(f, fn, body)
        authn, authn_ev = _tool_authn(server, kind)
        authz, authz_ev = _authz(body, scope_ev, via, unresolved)
        description = self._prop_string(config_text, ("description",)) or ""
        caps = _capabilities(body, name, description, inputs, code, "javascript")
        self.result.tools.append(Entrypoint(
            id=f"TOOL {name}", kind=kind, method="TOOL", path=name, framework=framework, file=path, line=line,
            end_line=fn.end_line if fn and fn.file == path and fn.end_line >= line else line, handler=fn.name if fn else None, authn=authn,
            authn_evidence=authn_ev, authz=authz, authz_evidence=_dedupe(authz_ev), id_params=ids,
            data_ops=body.data_ops, tags=_tags(body, name, code, caps) + _annotation_tags(config_text)
            + _credential_call_tags(code, "javascript", cred_vars, identity, f, self._helper), capabilities=caps,
            approval=body.approval or _approval_in_config(config_text) or file_approval,
            credentials=_dedupe(h.text for h in body.credentials), server=group,
        ))

    def _scope_evidence(self, f: JsFile, fn: Optional[Func], body: BodyAnalysis) -> List[str]:
        if fn is None:
            return []
        code = f.code[fn.body_start: fn.body_end]
        m = SCOPE_CHECK.search(code)
        if m:
            ln = f.line(fn.body_start + m.start())
            return [f"line {ln}: scope check `{f.text_line(fn.body_start + m.start()).strip()[:60]}`"]
        for name, ln, _ in body.calls[:20]:
            target = self.p.resolve_func(f, name)
            if target is None or target is fn:
                continue
            g = self.p.files[target.file]
            if SCOPE_CHECK.search(g.code[target.body_start: target.body_end]):
                return [f"line {ln}: scope check via {target.name} ({target.file}:{target.line})"]
        return []


def _declared_js(code: str) -> Set[str]:
    return {n for m in _JS_DECLARED.finditer(code) for n in _JS_NAME.findall(m.group(1))}


def _top_params(f: JsFile, fn: Optional[Func]) -> List[str]:
    """Top-level parameter names; a destructured parameter yields ``""`` so positions are preserved."""
    if fn is None:
        return []
    if f.skel[fn.start] != "(":
        return list(fn.params[:1])
    close = lexer.find_matching(f.skel, fn.start)
    out = []
    for a, b in lexer.split_args(f.skel, fn.start, close) if close > 0 else []:
        m = re.match(r"\s*([A-Za-z_$][\w$]*)", f.code[a:b])
        out.append(m.group(1) if m else "")
    return [p for i, p in enumerate(out) if p or i == 0]


def _identity_vars(code: str, lang: str) -> List[str]:
    if lang == "python":
        pat = re.compile(r"^\s*([A-Za-z_]\w*)\s*(?::[^=\n]+)?=\s*(?!=)(.+)$", re.M)
    else:
        pat = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*([^;\n]+)")
    return [m.group(1) for m in pat.finditer(code) if _IDENTITY_SOURCE.search(m.group(2))]


# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------


def _own_statements(fn: ast.AST) -> Iterator[ast.AST]:
    """The nodes of a function, without those inside the functions and classes it holds."""
    todo: List[ast.AST] = list(getattr(fn, "body", []))
    while todo:
        node = todo.pop()
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            todo.extend(ast.iter_child_nodes(node))


def _bound_names(fn: ast.AST) -> Set[str]:
    return {n.id for n in _own_statements(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}


def _own_code(mod: PyModule, fn: ast.AST) -> str:
    """The source of a function, with the lines of the functions and classes in it left blank."""
    code, offset = _body_code(mod, fn)
    lines = code.split("\n")
    for node in _own_statements(fn):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for i in range(max(0, node.lineno - 1 - offset), min((node.end_lineno or node.lineno) - offset, len(lines))):
                lines[i] = ""
    return "\n".join(lines)


class _Py:
    def __init__(self, files: FileSet, config: Config, result: AgentResult) -> None:
        self.p = _PyProject(files, config)
        self.b = _PyBuilder(self.p)
        self.config = config
        self.result = result
        self.servers: Dict[Tuple[str, str], McpServer] = {}
        self.calls: Dict[Tuple[str, str], Tuple[PyModule, ast.Call]] = {}
        self.unread: List[str] = []
        self.parents: Dict[int, Dict[int, ast.AST]] = {}  # module -> its syntax tree, upwards
        self.credentials: Dict[str, Dict[str, str]] = {}  # module of a helper -> its credential variables
        self.functions: Dict[str, Dict[str, List[Tuple[int, int]]]] = {}  # module -> the lines of its functions by name, once a tool calls one
        self.extended: Optional[Set[int]] = None
        self.factories: Dict[Tuple[str, str], str] = {}  # function that makes a server -> key of that server
        self.local: Dict[int, Dict[str, Optional[McpServer]]] = {}  # function -> servers in scope; None for one that is passed in

    def _import_of(self, mod: PyModule, local: str) -> str:
        return mod.imports.get(local.split(".")[0], "")

    def _is_mcp_ctor(self, mod: PyModule, call: ast.Call) -> bool:
        full = _call_name(call)
        short = full.split(".")[-1]
        if short not in _PY_MCP_CTORS:
            return False
        origin = self._import_of(mod, full)
        return origin.startswith(("mcp", "fastmcp"))

    def servers_and_transports(self) -> None:
        for path, mod in self.p.modules.items():
            if mod.tree is not None:
                with guard(self.result.parse_errors, path, "MCP server extraction"):
                    self._module_servers(path, mod)
        for path, mod in self.p.modules.items():
            if mod.tree is not None and self.servers and ".tool" in mod.src:
                with guard(self.result.parse_errors, path, "MCP server extraction"):
                    self._passed_servers(mod)
        runs: Dict[Tuple[str, str], List[Tuple[str, PyModule, ast.Call]]] = {}
        for path, mod in self.p.modules.items():
            if mod.tree is not None and self.servers and re.search(r"run|_app\b", mod.src):
                with guard(self.result.parse_errors, path, "MCP transport extraction"):
                    self._runs(mod, runs)
        for key, (mod, call) in self.calls.items():
            with guard(self.result.parse_errors, mod.path, "MCP transport extraction"):
                self._configure(mod, key[1], call, self.servers[key], runs.get(key, []))

    def _runs(self, mod: PyModule, runs: Dict[Tuple[str, str], List[Tuple[str, PyModule, ast.Call]]]) -> None:
        """Calls that start a server, with the method they call."""
        scopes: Dict[int, str] = {}
        for outer in ast.walk(mod.tree):  # type: ignore[arg-type]
            if isinstance(outer, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for node in ast.walk(outer):
                    if isinstance(node, ast.Call):
                        scopes[id(node)] = outer.name
        for node in ast.walk(mod.tree):  # type: ignore[arg-type]
            if not isinstance(node, ast.Call):
                continue
            base, _, method = _call_name(node).rpartition(".")
            if not base or method not in _PY_RUNS:
                continue
            local = (mod.path, f"{scopes.get(id(node), '')}:{base}")
            m, name = self.p.resolve_symbol(mod, base)
            keys = [local, (mod.path, base), (m.path, name) if m and name else local]
            keys += [(k[0], self.factories[k]) for k in (keys[1], keys[2]) if k in self.factories]
            key = next((k for k in keys if k in self.servers), None)
            if key is not None:
                runs.setdefault(key, []).append((method, mod, node))

    def _transport(self, mod: PyModule, node: Optional[ast.AST], depth: int = 0) -> str:
        """The transport a ``run()`` argument stands for: the most exposed one it may be, or unknown."""
        if node is None:
            return "stdio"
        literal = _str(node)
        if literal is not None:
            return {"http": "streamable-http", "streamable_http": "streamable-http"}.get(literal, literal if literal in _EXPOSURE else "unknown")
        if isinstance(node, ast.IfExp):
            return max((self._transport(mod, part, depth + 1) for part in (node.body, node.orelse)), key=_EXPOSURE.__getitem__)
        if isinstance(node, ast.Call) and _call_name(node).endswith((".getenv", ".environ.get", "getenv")) and len(node.args) > 1:
            return self._transport(mod, node.args[1], depth + 1)
        if isinstance(node, ast.Name) and node.id in mod.values and depth < 3:
            return self._transport(mod, mod.values[node.id], depth + 1)
        return "unknown"

    def _module_servers(self, path: str, mod: PyModule) -> None:
        for var, (_, call) in mod.objects.items():
            if self._is_mcp_ctor(mod, call):
                self._server(mod, var, call)
        for outer in ast.walk(mod.tree):  # type: ignore[arg-type]
            if isinstance(outer, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self._local_servers(mod, outer)

    def _server(self, mod: PyModule, key: str, call: ast.Call) -> McpServer:
        name = _str(call.args[0]) if call.args else _str(_kw(call, "name"))
        ctor = _call_name(call).split(".")[-1]
        sdk = "fastmcp-standalone" if self._import_of(mod, _call_name(call)).startswith("fastmcp") else "fastmcp" if ctor == "FastMCP" else "mcp-python"
        srv = McpServer(file=mod.path, line=call.lineno, sdk=sdk, name=name)
        self.servers[(mod.path, key)] = srv
        self.calls[(mod.path, key)] = (mod, call)
        return srv

    def _local_servers(self, mod: PyModule, outer: ast.AST) -> None:
        """Servers made inside a function (``mcp = FastMCP(...)``) or kept by a class (``self.mcp = FastMCP(...)``), and parameters that are one."""
        local: Dict[str, Optional[McpServer]] = {}
        is_class = isinstance(outer, ast.ClassDef)
        for node in ast.walk(outer):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and self._is_mcp_ctor(mod, node.value):
                for t in node.targets:
                    var = _call_name(t)
                    if var.startswith("self.") == is_class and var:
                        key = f"{outer.name}:{var}"  # type: ignore[attr-defined]
                        local[var] = self.servers.get((mod.path, key)) or self._server(mod, key, node.value)
                        if not is_class:
                            self.factories.setdefault((mod.path, outer.name), key)  # type: ignore[attr-defined]
        if not is_class:
            args = outer.args  # type: ignore[attr-defined]
            for a in list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs):
                if a.annotation is not None and _call_name(a.annotation).split(".")[-1] in ("FastMCP", "MCPServer") and a.arg not in local:
                    local[a.arg] = None
        for node in ast.walk(outer) if local else ():
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node is not outer:
                self.local.setdefault(id(node), {}).update(local)

    def _passed_servers(self, mod: PyModule) -> None:
        """Parameters without a type that a caller passes a server for: ``def register(server)`` and ``register(mcp)``."""
        for outer in ast.walk(mod.tree):  # type: ignore[arg-type]
            if not isinstance(outer, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            inner = [n for n in ast.walk(outer) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n is not outer]
            used = {_call_name(d).rpartition(".")[0] for n in inner for d in n.decorator_list}
            for i, (arg, _) in enumerate(_parameters(outer)):
                if arg.annotation is not None or arg.arg not in used:
                    continue
                srv = self._passed_to(outer, i, arg.arg)
                for n in inner if srv is not None else ():
                    self.local.setdefault(id(n), {}).setdefault(arg.arg, srv)

    def _passed_to(self, fn: ast.AST, index: int, name: str) -> Optional[McpServer]:
        short = getattr(fn, "name", "")
        for mod in self.p.modules.values():
            for node in ast.walk(mod.tree) if mod.tree is not None and short in mod.src else ():
                if isinstance(node, ast.Call) and _call_name(node).split(".")[-1] == short and self.p.resolve_func(mod, _call_name(node))[1] is fn:
                    given = _kw(node, name) or (node.args[index] if index < len(node.args) else None)
                    var = _call_name(given) if given is not None else ""
                    srv = self._server_of(mod, var) if var else None
                    around = self._parents(mod).get(id(node))
                    while srv is None and var and around is not None:  # a server made in the function that passes it on
                        srv = self.servers.get((mod.path, f"{getattr(around, 'name', '')}:{var}"))
                        around = self._parents(mod).get(id(around))
                    if srv is not None:
                        return srv
        return None

    def _configure(self, mod: PyModule, var: str, call: ast.Call, srv: McpServer, runs: Sequence[Tuple[str, PyModule, ast.Call]]) -> None:
        ctor_src = mod.seg(call)
        host_lines: List[Tuple[str, int]] = []
        host = _kw(call, "host")
        if _str(host) is not None:
            host_lines.append((_str(host) or "", host.lineno))  # type: ignore[union-attr]
        low_level = _call_name(call).split(".")[-1] == "Server"
        found: List[Tuple[str, PyModule, int]] = []
        for method, rmod, node in runs:
            if method in ("run", "run_async"):
                if low_level:
                    continue
                transport = self._transport(rmod, _kw(node, "transport") or (node.args[0] if node.args else None))
                h = _kw(node, "host")
                if _str(h) is not None:
                    host_lines.append((_str(h) or "", h.lineno))  # type: ignore[union-attr]
            else:
                transport = "stdio" if "stdio" in method else "sse" if "sse" in method else "streamable-http"
            found.append((transport, rmod, node.lineno))
        for pattern, transport in _PY_LOW_LEVEL if low_level else ():
            for rmod in [mod] + [m for m in self.p.modules.values() if m is not mod and any(t.startswith(mod.dotted + ".") for t in m.imports.values())]:
                m = pattern.search(rmod.code)
                if m:
                    found.append((transport, rmod, rmod.code.count("\n", 0, m.start()) + 1))
        for rmod in [mod] + [m for _, m, _ in runs if m is not mod]:
            for node in ast.walk(rmod.tree):  # type: ignore[arg-type]
                if isinstance(node, ast.Call):
                    cname = _call_name(node)
                    h = _kw(node, "host")
                    if _str(h) is not None and (cname.endswith("uvicorn.run") or (cname == "run" and self._import_of(rmod, "run").startswith("uvicorn"))):
                        host_lines.append((_str(h) or "", h.lineno))  # type: ignore[union-attr]
                elif isinstance(node, ast.Assign) and any(rmod.seg(t).endswith(".settings.host") for t in node.targets) and _str(node.value) is not None:
                    host_lines.append((_str(node.value) or "", node.lineno))
        if found:
            srv.transport, where, srv.transport_line = max(found, key=lambda t: _EXPOSURE[t[0]])
            srv.transport_file = where.path
            srv.evidence.append(f"{srv.transport} transport ({where.path}:{srv.transport_line})" if srv.transport != "unknown" else
                                f"the transport is chosen at run time ({where.path}:{srv.transport_line})")
        for value, ln in host_lines:
            if value in ("0.0.0.0", "::", ""):
                srv.bind_all_interfaces = True
                srv.bind_line = ln
        if srv.transport == "stdio":
            srv.auth = "not-applicable"
            srv.origin_validation = "not-applicable"
            return
        auth_mod, auth_node = mod, _kw(call, "token_verifier") or _kw(call, "auth") or _kw(call, "auth_server_provider")
        if auth_node is None or (isinstance(auth_node, ast.Constant) and auth_node.value is None):
            auth_mod, auth_node = next(iter(self._assigned_auth(srv)), (mod, None))
        if auth_node is not None:
            srv.auth = "enforced"
            srv.auth_line = auth_node.lineno
            verifier_src = ""
            target = _call_name(auth_node) if isinstance(auth_node, ast.Call) else ""
            klass = auth_mod.classes.get(target.split(".")[-1]) if target else None
            if klass is not None:
                verifier_src = auth_mod.seg(klass)
            srv.audience_validated = bool(
                all(self._is_static_verifier(m, node) for m, node in [(auth_mod, auth_node), *self._assigned_auth(srv)])
                or re.search(r"validate_(?:token_)?resource\s*=\s*True|\baudience\s*=", ctor_src + "\n" + auth_mod.seg(auth_node))
                or re.search(r"\baudience\s*=|['\"]aud['\"]|check_resource_allowed\s*\(", verifier_src)
            )
            srv.evidence.append("token verification configured")
        elif srv.transport in ("streamable-http", "sse"):
            srv.auth, evidence = self._middleware_auth(srv, var, mod, runs)
            srv.evidence += evidence or ["no token_verifier/auth configured"]
        sec = _kw(call, "transport_security")
        sec_src = mod.seg(sec) if sec is not None else ""
        if re.search(r"enable_dns_rebinding_protection\s*=\s*False", sec_src):
            srv.origin_validation = "disabled"
        elif re.search(r"enable_dns_rebinding_protection\s*=\s*True|allowed_hosts|allowed_origins", sec_src):
            srv.origin_validation = "enabled"
        elif srv.bind_all_interfaces:
            srv.origin_validation = "none"
        else:
            srv.origin_validation = "unknown"
            srv.evidence.append("no transport_security; recent MCP Python SDKs protect localhost hosts by default")

    def _is_static_verifier(self, mod: PyModule, node: Optional[ast.AST], depth: int = 0) -> bool:
        """Whether a value can only be a ``StaticTokenVerifier``, which compares with a list of tokens and so has no audience."""
        if depth > 3:
            return False
        if isinstance(node, ast.IfExp):
            return self._is_static_verifier(mod, node.body, depth + 1) and self._is_static_verifier(mod, node.orelse, depth + 1)
        if isinstance(node, ast.Name):
            values = self._values_in_scope(mod, node)
            return bool(values) and all(self._is_static_verifier(mod, value, depth + 1) for value in values)
        if not isinstance(node, ast.Call):
            return False
        name = _call_name(node)
        origin = self._import_of(mod, name) + name[len(name.split(".")[0]):]
        if origin.startswith("fastmcp."):
            return origin.endswith(".StaticTokenVerifier")
        helper_mod, helper = self.p.resolve_func(mod, name)
        if helper_mod is None or helper is None:
            return False
        returned = [n.value for n in _own_statements(helper) if isinstance(n, ast.Return)]
        return bool(returned) and all(self._is_static_verifier(helper_mod, value, depth + 1) for value in returned)

    def _values_in_scope(self, mod: PyModule, name: ast.Name) -> List[Optional[ast.AST]]:
        """Everything that is assigned to a name in the innermost function, or else the module, that assigns it. ``None`` stands
        for a value that isn't known, as when a function assigns it with ``global``."""
        if any(isinstance(n, ast.Global) and name.id in n.names for n in ast.walk(mod.tree)):
            return [None]
        around = self._parents(mod).get(id(name))
        while around is not None:
            if isinstance(around, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
                nodes = list(_own_statements(around))
                bound = sum(isinstance(n, ast.Name) and n.id == name.id and isinstance(n.ctx, ast.Store) for n in nodes)
                if not isinstance(around, ast.Module) and any(arg.arg == name.id for arg, _ in _parameters(around)):
                    return [None]
                if bound:
                    values: List[Optional[ast.AST]] = [n.value for n in nodes if isinstance(n, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and any(
                        isinstance(t, ast.Name) and t.id == name.id for t in (n.targets if isinstance(n, ast.Assign) else [n.target]))]
                    return values if len(values) == bound else [None]  # also bound by a loop, a `with`, or an unpacking
            around = self._parents(mod).get(id(around))
        return []

    def _assigned_auth(self, srv: McpServer) -> List[Tuple[PyModule, ast.AST]]:
        """The values of ``mcp.auth = JWTVerifier(...)``."""
        found: List[Tuple[PyModule, ast.AST]] = []
        for mod in self.p.modules.values():
            for node in ast.walk(mod.tree) if mod.tree is not None and ".auth" in mod.src else ():
                if isinstance(node, ast.Assign) and not (isinstance(node.value, ast.Constant) and node.value.value is None):
                    for t in node.targets:
                        if isinstance(t, ast.Attribute) and t.attr == "auth" and self._server_of(mod, _call_name(t.value)) is srv:
                            found.append((mod, node.value))
        return found

    def _middleware_auth(self, srv: McpServer, var: str, mod: PyModule, runs: Sequence[Tuple[str, PyModule, ast.Call]]) -> Tuple[str, List[str]]:
        """(authentication, evidence) of the HTTP middleware around a server: that of its least protected way in."""
        own = self._middleware_on(mod, var.rpartition(":")[2], set())
        results = []
        for method, rmod, node in runs:
            if "stdio" in method or (method in ("run", "run_async") and self._transport(
                    rmod, _kw(node, "transport") or (node.args[0] if node.args else None)) == "stdio"):
                continue
            verdict, evidence = "none", []
            for authn, ev in own + self._middleware_around(rmod, node, set()):
                if authn == "enforced" or (authn == "unknown" and verdict == "none"):
                    verdict, evidence = authn, [ev]
            results.append((verdict, evidence))
        return min(results, key=lambda r: ("none", "unknown", "enforced").index(r[0]), default=("none", []))

    def _parents(self, mod: PyModule) -> Dict[int, ast.AST]:
        if id(mod) not in self.parents:
            self.parents[id(mod)] = {id(c): n for n in ast.walk(mod.tree) for c in ast.iter_child_nodes(n)}  # type: ignore[arg-type]
        return self.parents[id(mod)]

    def _middleware_around(self, mod: PyModule, node: ast.AST, seen: Set[Tuple[str, str]]) -> List[Tuple[str, str]]:
        """Verdicts on the middleware that a request passes before it gets to the ASGI application ``node``: middleware
        it is made with, wrappers, and the applications it is assigned to or mounted in."""
        parents = self._parents(mod)
        out = self._middleware_list(mod, _kw(node, "middleware")) if isinstance(node, ast.Call) else []
        child, parent = node, parents.get(id(node))
        while parent is not None and not isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
            if isinstance(parent, ast.Call) and child is not parent.func:
                name = _call_name(parent)
                last = name.split(".")[-1]
                if last == "mount" and "." in name:
                    return out + self._middleware_on(mod, name.rpartition(".")[0], seen)
                out += self._middleware_list(mod, _kw(parent, "middleware"))
                if last not in ("Mount", "Host", "Starlette", "FastAPI", "Router") and (parent.args and child is parent.args[0] or isinstance(child, ast.keyword)):
                    out += self._middleware_verdict(mod, parent.func)
            elif isinstance(parent, (ast.Assign, ast.AnnAssign)):
                for t in parent.targets if isinstance(parent, ast.Assign) else [parent.target]:
                    out += self._middleware_on(mod, _call_name(t), seen)
            child, parent = parent, parents.get(id(parent))
        return out

    def _middleware_on(self, mod: PyModule, var: str, seen: Set[Tuple[str, str]]) -> List[Tuple[str, str]]:
        """Verdicts on the middleware added to the application ``var``, here or where it is imported or mounted."""
        home, local = self.p.resolve_symbol(mod, var)
        key = (home.path, local) if home and local else (mod.path, var)
        if not var or key in seen or len(seen) > 8:
            return []
        seen.add(key)
        out: List[Tuple[str, str]] = []
        for m in self.p.modules.values():
            names = {var} if m is mod else {n for n in m.imports if n.split(".")[0] in m.imports and self.p.resolve_symbol(m, n) == (home, local)} if home else set()
            for node in ast.walk(m.tree) if m.tree is not None and names else ():
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_middleware" and node.args:
                    if _call_name(node.func.value) in names:
                        out += self._middleware_verdict(m, node.args[0])
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for d in node.decorator_list:
                        if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr == "middleware" and _call_name(d.func.value) in names:
                            out += self._function_verdict(m, node, node.name)
                elif isinstance(node, ast.Call):
                    for arg in list(node.args) + [k.value for k in node.keywords]:
                        if isinstance(arg, (ast.Name, ast.Attribute)) and _call_name(arg) in names:
                            out += self._middleware_around(m, arg, seen)
        return out

    def _middleware_list(self, mod: PyModule, node: Optional[ast.AST]) -> List[Tuple[str, str]]:
        """``[Middleware(BearerAuth, ...), ...]``, or the name of such a list."""
        if isinstance(node, ast.Name):
            found = next((n.value for n in ast.walk(mod.tree) if isinstance(n, ast.Assign) and any(_call_name(t) == node.id for t in n.targets)), None)  # type: ignore[arg-type]
            home, local = (mod, node.id) if found is not None else self.p.resolve_symbol(mod, node.id)
            node = found if found is not None else home.values.get(local) if home and local else None
            mod = home or mod
        out: List[Tuple[str, str]] = []
        for e in node.elts if isinstance(node, (ast.List, ast.Tuple)) else []:
            wrapped = isinstance(e, ast.Call) and _call_name(e).split(".")[-1] == "Middleware" and e.args
            out += self._middleware_verdict(mod, e.args[0] if wrapped else e)  # type: ignore[attr-defined]
        return out

    def _middleware_verdict(self, mod: PyModule, node: ast.AST) -> List[Tuple[str, str]]:
        """What a middleware class or function does; its name counts only when the scan does not have its code."""
        name = _call_name(node)
        fmod, fn = self.p.resolve_func(mod, name)
        for method in ("dispatch", "__call__", "on_request", "on_message", "on_call_tool"):
            if fn is None:
                fmod, fn = self.p.resolve_func(mod, f"{name}.{method}")
        if fmod is not None and fn is not None:
            return self._function_verdict(fmod, fn, name)
        if set(name_words(name.split(".")[-1])) & _AUTH_MIDDLEWARE_WORDS:
            return [("unknown", f"HTTP middleware {name} may authenticate ({mod.path}:{node.lineno})")]  # type: ignore[attr-defined]
        return []

    def _function_verdict(self, mod: PyModule, fn: ast.AST, label: str) -> List[Tuple[str, str]]:
        found = [(authn, ev[0]) for authn, _, ev in _body_checks(self.p, mod, fn, f"HTTP middleware {label}")]
        code, _ = _body_code(mod, fn)
        if not found and re.search(r"\b401\b|HTTP_401", code):
            found = [("unknown", f"HTTP middleware {label} may authenticate ({mod.path}:{fn.lineno})")]  # type: ignore[attr-defined]
        return found

    def _only_server(self) -> Optional[McpServer]:
        return next(iter(self.servers.values())) if len(self.servers) == 1 else None

    def _server_of(self, mod: PyModule, var: str) -> Optional[McpServer]:
        if (mod.path, var) in self.servers:
            return self.servers[(mod.path, var)]
        m, local = self.p.resolve_symbol(mod, var)
        if m is not None and local and (m.path, local) in self.servers:
            return self.servers[(m.path, local)]
        return None

    def _pydantic_agent(self, mod: PyModule, var: str) -> bool:
        m, local = self.p.resolve_symbol(mod, var)
        target = m or mod
        obj = target.objects.get(local or var)
        return bool(obj and obj[0] == "Agent" and self._import_of(target, "Agent").startswith("pydantic_ai"))

    def tools(self) -> None:
        for path, mod in self.p.modules.items():
            with guard(self.result.parse_errors, path, "tool extraction"):
                self.module_tools(path, mod)

    def module_tools(self, path: str, mod: PyModule) -> None:
        for m in PERMISSION_MODE.finditer(mod.code):
            ln = mod.code.count("\n", 0, m.start()) + 1
            self.result.permission_modes.append(Location(path=path, line=ln, snippet=mod.line_text(ln).strip()[:200]))
        if mod.tree is None:
            return
        cred_vars = _cred_vars_from(mod.code, _PY_ASSIGNMENT)
        groups = self._groups(mod)
        decorators = {id(d) for n in ast.walk(mod.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) for d in n.decorator_list}
        for node in ast.walk(mod.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for deco in node.decorator_list:
                    info = self._classify_decorator(mod, deco, node)
                    if info:
                        self._emit(mod, node, deco, info, cred_vars, groups)
                        break
            elif isinstance(node, ast.Call) and _call_name(node).endswith("StructuredTool.from_function"):
                fn_node = _kw(node, "func") or _kw(node, "coroutine") or (node.args[0] if node.args else None)
                if isinstance(fn_node, ast.Name) and fn_node.id in mod.funcs:
                    name = _str(_kw(node, "name")) or fn_node.id
                    self._emit(mod, mod.funcs[fn_node.id], node, ("agent-tool", "langchain", name, None), cred_vars, groups)
            elif isinstance(node, ast.Call) and _call_name(node).endswith(".add_tool") and node.args:
                srv = self._server_of(mod, _call_name(node)[: -len(".add_tool")])
                target = node.args[0]
                if isinstance(target, ast.Call) and _call_name(target).endswith("from_function") and target.args:  # Tool.from_function(fn)
                    target = target.args[0]
                fmod, fn = self.p.resolve_func(mod, _call_name(target)) if srv is not None else (None, None)
                if srv is not None and fmod is not None and fn is not None:
                    name = _str(_kw(node, "name")) or getattr(fn, "name", "tool")
                    self._emit(fmod, fn, fn, ("mcp-tool", srv.sdk, name, srv), cred_vars, groups)
                elif srv is not None:
                    self.unread.append(f"{mod.path}:{node.lineno}")
            elif isinstance(node, ast.ClassDef):
                self._class_tool(mod, node, cred_vars, groups)
            elif isinstance(node, ast.Call) and node.args and id(node) not in decorators and isinstance(node.args[-1], (ast.Name, ast.Attribute)):
                fmod, fn = self.p.resolve_func(mod, _call_name(node.args[-1]))  # function_tool(fn), mcp.tool()(fn)
                if fmod is not None and fn is not None:
                    info = self._classify_decorator(mod, node.func if isinstance(node.func, ast.Call) else node, fn)
                    if info:
                        self._emit(fmod, fn, fn, info, cred_vars, groups)

    @staticmethod
    def _tool_framework(chain: Sequence[Tuple[PyModule, ast.ClassDef]]) -> str:
        """The framework whose tool class a class is made from."""
        for cmod, klass in chain:
            for base in klass.bases:
                first, _, rest = _call_name(base.value if isinstance(base, ast.Subscript) else base).partition(".")
                origin = ".".join(filter(None, (cmod.imports.get(first, ""), rest)))
                for package, name, framework in _PY_TOOL_BASES:
                    if origin.startswith(package) and origin.endswith("." + name):
                        return framework
        return ""

    def _class_tool(self, mod: PyModule, klass: ast.ClassDef, cred_vars: Dict[str, str], groups: Dict[str, str]) -> None:
        """A tool that is a class with a ``_run`` or ``forward`` method, its own or a project base's."""
        chain = _class_chain(self.p, mod, klass)
        framework = self._tool_framework(chain)
        if not framework:
            return
        methods = [(cmod, item) for name in _PY_TOOL_METHODS for cmod, owner in chain for item in owner.body
                   if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == name]
        written = [(cmod, fn) for cmod, fn in methods if not any(_call_name(d).endswith("abstractmethod") for d in fn.decorator_list)
                   and not re.match(r"\s*(?:raise NotImplementedError|pass\b|\.\.\.)", _body_code(cmod, fn)[0])]
        if not written:
            abstract = bool(methods) or any(_call_name(b).split(".")[-1] == "ABC" for b in klass.bases)
            if not abstract and id(klass) not in self._extended():
                self.unread.append(f"{mod.path}:{klass.lineno}")
            return
        fmod, fn = written[0]
        name = _str(_chain_attr(chain, "name")[1]) or klass.name
        self._emit(fmod, fn, klass, ("agent-tool", framework, name, None), cred_vars, groups, at=mod,
                   description=_str(_chain_attr(chain, "description")[1]) or ast.get_docstring(klass) or "")

    def _extended(self) -> Set[int]:
        """Project classes that another project class is made from."""
        if self.extended is None:
            self.extended = {id(base) for mod in self.p.modules.values() for klass in mod.classes.values()
                             for _, base in _class_chain(self.p, mod, klass)[1:]}
        return self.extended

    def _closure_identity(self, mod: PyModule, fn: ast.AST, inputs: Sequence[str]) -> List[str]:
        """Names that hold the caller in the functions around a tool, as in ``tools_for(user_id)``."""
        out = [f"self.{m.group(1)}" for m in _CALLER_FIELD.finditer(_body_code(mod, fn)[0])]
        hidden = set(inputs) | _bound_names(fn)
        parents = self._parents(mod)
        outer = parents.get(id(fn))
        while outer is not None:
            if isinstance(outer, (ast.FunctionDef, ast.AsyncFunctionDef)):
                params = _parameters(outer)
                names = {a.arg for a, _ in params}
                from_client = bool((_REQUEST_PARAMS - {"ctx"}) & names) or any(
                    "." in _call_name(d) and _call_name(d).split(".")[-1] in _PY_ROUTE_DECORATORS for d in outer.decorator_list)
                callers = [a.arg for a, default in params if _CALLER_NAME.match(a.arg)
                           and (not from_client and "ctx" not in names or _declared_deps(self.p, mod, a, default))]
                own = _own_code(mod, outer)
                if not from_client:
                    text = ast.get_source_segment(mod.code, outer) or own
                    callers += [field for a, _ in params if _HOLDS_A_CALLER.match(a.arg) and not _DB_SESSION_TYPE.search(
                        ast.unparse(a.annotation) if a.annotation is not None else "") for field in _caller_fields(a.arg, text)]
                body = analyze_body(own, "python", id_params=sorted(names - set(callers)), identity_vars=callers, line_offset=0,
                                    config=self.config)
                looked_up = {m.group(1) for m in _CALLER_LOOKUP.finditer(own) if _CALLER_NAME.match(m.group(1))}
                out += sorted((body.identity_names | looked_up | {c for c in callers if "." in c}) - hidden)
                hidden |= names | _bound_names(outer)
            outer = parents.get(id(outer))
        return out

    def _classify_decorator(self, mod: PyModule, deco: ast.AST, fn: ast.AST) -> Optional[Tuple[str, str, str, Optional[McpServer]]]:
        call = deco if isinstance(deco, ast.Call) else None
        full = _call_name(deco)
        base, _, attr = full.rpartition(".")
        fn_name = getattr(fn, "name", "tool")
        if attr in ("tool", "add_tool", "call_tool") and base:
            local = self.local.get(id(fn), {})
            srv = (local[base] or self._only_server()) if base in local else self._server_of(mod, base)
            if srv is not None or base in local:
                name = "tools/call" if attr == "call_tool" else (
                    (_str(_kw(call, "name")) or (_str(call.args[0]) if call.args else None)) if call else None) or fn_name
                return "mcp-tool", srv.sdk if srv else "fastmcp", name, srv
        if attr in ("tool", "tool_plain") and base and self._pydantic_agent(mod, base):
            return "agent-tool", "pydantic-ai", (_str(_kw(call, "name")) if call else None) or fn_name, None
        if base:
            return None
        origin = self._import_of(mod, attr)
        if attr == "function_tool" and origin.startswith("agents"):
            return "agent-tool", "openai-agents", (_str(_kw(call, "name_override")) if call else None) or fn_name, None
        if attr == "tool":
            fw = next((label for prefix, label in (("langchain", "langchain"), ("crewai", "crewai"),
                                                   ("claude_agent_sdk", "claude-agent-sdk"), ("strands", "strands"),
                                                   ("smolagents", "smolagents")) if origin.startswith(prefix)), None)
            if fw is None:
                return None
            name = None
            if call is not None:
                name = (_str(call.args[0]) if call.args else None) or _str(_kw(call, "name")) or _str(_kw(call, "name_or_callable"))
            return "agent-tool", fw, name or fn_name, None
        return None

    def _groups(self, mod: PyModule) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for node in ast.walk(mod.tree):  # type: ignore[arg-type]
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.List) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                for elt in node.value.elts:
                    if isinstance(elt, ast.Name):
                        out.setdefault(elt.id, node.targets[0].id)
        for node in ast.walk(mod.tree):  # type: ignore[arg-type]
            if not isinstance(node, ast.Call):
                continue
            func = node.func.value if isinstance(node.func, ast.Subscript) else node.func
            if _call_name(func).split(".")[-1] in ("Agent", "create_react_agent", "create_agent", "Crew"):
                tools = _kw(node, "tools")
                label = _str(_kw(node, "name")) or _str(_kw(node, "role"))
                if isinstance(tools, ast.List):
                    for elt in tools.elts:
                        if isinstance(elt, ast.Name):
                            out[elt.id] = label or out.get(elt.id) or mod.path
        return out

    def _inner_code(self, mod: PyModule, name: str) -> str:
        """The code of every function of that name in a module: closures, and methods of any class."""
        if mod.path not in self.functions:
            self.functions[mod.path] = {}
            for node in ast.walk(mod.tree) if mod.tree else ():
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.functions[mod.path].setdefault(node.name, []).append((node.body[0].lineno - 1, node.end_lineno or node.lineno))
        bodies = sorted(self.functions[mod.path].get(name, []))
        lines, out, done = mod.code.split("\n") if bodies else [], [], 0
        for start, end in bodies:
            out += lines[max(start, done): end]
            done = max(done, end)
        return "\n".join(out)

    def _helper(self, mod: PyModule, name: str) -> Optional[Tuple[PyModule, str, Dict[str, str]]]:
        found, fn = self.p.resolve_callable(mod, name)
        code = _body_code(found, fn)[0] if found and fn else self._inner_code(mod, name.rpartition(".")[2])
        if not code:
            return None
        found = found or mod
        if found.path not in self.credentials:
            at = ((local, *self.p.resolve_symbol(found, local)) for local in found.imports)
            self.credentials[found.path] = _helper_credentials(found.code, _PY_ASSIGNMENT, ((local, m.code, there) for local, m, there in at if m))
        return found, code, self.credentials[found.path]

    def _emit(self, mod: PyModule, fn: ast.AST, anchor: ast.AST, info: Tuple[str, str, str, Optional[McpServer]],
              cred_vars: Dict[str, str], groups: Dict[str, str], at: Optional[PyModule] = None, description: str = "") -> None:
        """Emit a tool. ``mod`` holds its handler; ``at`` is the module of its class, when that is another one."""
        kind, framework, name, srv = info
        at = at or mod
        args = getattr(fn, "args", None)
        params = (list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)) if args else []
        inputs, ctx = [], []
        for a in params:
            ann = ast.unparse(a.annotation) if a.annotation is not None else ""
            if a.arg in _CTX_PARAM_NAMES or _CTX_ANNOTATION.search(ann):
                if a.arg not in ("self", "cls"):
                    ctx.append(a.arg)
            else:
                inputs.append(a.arg)
        code, _ = _body_code(mod, fn)
        identity = ctx + _identity_vars(code, "python") + self._closure_identity(mod, fn, inputs)
        ids = [n for n in inputs if ID_NAME.match(n)]
        body, via, unresolved = self.b.analyze(mod, fn, id_params=ids, identity_vars=identity, request_vars=inputs,
                                               credential_vars=cred_vars)
        scope_ev = self._scope_evidence(mod, fn, body)
        if srv is not None and name not in srv.tools:
            srv.tools.append(name)
        authn, authn_ev = _tool_authn(srv, kind)
        authz, authz_ev = _authz(body, scope_ev, via, unresolved)
        doc = description or ast.get_docstring(fn) or ""  # type: ignore[arg-type]
        caps = _capabilities(body, name, doc, inputs, code, "python")
        anchor_src = at.seg(anchor)
        pattern = _PY_FILE_APPROVAL.get(framework)
        file_approval = pattern is not None and _file_approval(pattern, lexer.skeleton_py(at.code), at.code, name)
        made_by = anchor if isinstance(anchor, ast.ClassDef) else fn
        group = (srv.name or f"{srv.file}:{srv.line}") if srv else groups.get(getattr(made_by, "name", ""), at.path)
        if at is not mod:
            for op in body.data_ops:
                op.file = op.file or mod.path
        self.result.tools.append(Entrypoint(
            id=f"TOOL {name}", kind=kind, method="TOOL", path=name, framework=framework, file=at.path,
            line=anchor.lineno, end_line=(getattr(fn, "end_lineno", None) if at is mod else None) or anchor.lineno,
            handler=getattr(fn, "name", None), authn=authn, authn_evidence=authn_ev, authz=authz,
            authz_evidence=_dedupe(authz_ev), id_params=ids, data_ops=body.data_ops, tags=_tags(body, name, code, caps) + _annotation_tags(anchor_src)
            + _credential_call_tags(code, "python", cred_vars, identity, mod, self._helper),
            capabilities=caps, approval=body.approval or _approval_in_config(anchor_src) or file_approval,
            credentials=_dedupe(h.text for h in body.credentials), server=group,
        ))

    def _scope_evidence(self, mod: PyModule, fn: ast.AST, body: BodyAnalysis) -> List[str]:
        code, off = _body_code(mod, fn)
        m = SCOPE_CHECK.search(code)
        if m:
            ln = off + code.count("\n", 0, m.start()) + 1
            return [f"line {ln}: scope check `{mod.line_text(ln).strip()[:60]}`"]
        for name, ln, _ in body.calls[:20]:
            fmod, target = self.p.resolve_func(mod, name)
            if target is None or target is fn:
                continue
            tcode, _ = _body_code(fmod, target)
            if SCOPE_CHECK.search(tcode):
                return [f"line {ln}: scope check via {getattr(target, 'name', name)} ({fmod.path}:{target.lineno})"]
        return []


# ---------------------------------------------------------------------------
# AI coding-assistant permission configs and hooks
# ---------------------------------------------------------------------------

_AGENT_JSON_NAMES = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".cursor/cli.json",
    ".cursor/hooks.json",
    ".gemini/settings.json",
)
_BYPASS_MODES = {"bypassPermissions", "yolo", "autoApprove"}  # not "dontAsk", which denies what would prompt
_BYPASS_BOOL_KEYS = ("autoApprove", "dangerouslySkipPermissions", "skipPermissions", "yolo", "autoRun")
_WILDCARD_ALLOW = {"*", "Bash", "Bash(*)", "Bash(:*)", "Shell(*)"}
_TOML_APPROVAL = re.compile(r"^[ \t]*approval_policy[ \t]*=[ \t]*['\"]([^'\"]+)['\"]", re.M)
_TOML_SANDBOX = re.compile(r"^[ \t]*sandbox_mode[ \t]*=[ \t]*['\"]([^'\"]+)['\"]", re.M)


def _line_of_pattern(text: str, pattern: str) -> Tuple[int, str]:
    m = re.search(pattern, text)
    if not m:
        first = text.splitlines()[0].strip()[:200] if text else ""
        return 1, first
    ln = text.count("\n", 0, m.start()) + 1
    lines = text.splitlines()
    return ln, (lines[ln - 1].strip()[:200] if 0 < ln <= len(lines) else "")


def _is_agent_settings_json(path: str, data: object) -> bool:
    if not isinstance(data, dict):
        return False
    norm = path.replace("\\", "/")
    if any(norm == name or norm.endswith("/" + name) for name in _AGENT_JSON_NAMES):
        return True
    schema = data.get("$schema")
    if isinstance(schema, str) and "claude-code-settings" in schema.lower():
        return True
    perms = data.get("permissions")
    hooks = data.get("hooks")
    has_perms = isinstance(perms, dict) and bool({"allow", "deny", "defaultMode"} & set(perms))
    has_hooks = isinstance(hooks, dict) and bool({"PreToolUse", "PostToolUse", "beforeShellExecution", "preToolUse"} & set(hooks))
    return has_perms and (has_hooks or "/.claude/" in f"/{norm}" or "/hooks/" in f"/{norm}")


def _agent_tool_label(path: str, data: dict) -> str:
    norm = f"/{path.replace(chr(92), '/')}"
    schema = str(data.get("$schema") or "").lower()
    if "/.claude/" in norm or "claude-code" in schema:
        return "claude-code"
    if "/.cursor/" in norm:
        return "cursor"
    if "/.gemini/" in norm:
        return "gemini"
    hooks = data.get("hooks")
    if isinstance(hooks, dict) and ({"PreToolUse", "PostToolUse"} & set(hooks)):
        return "claude-code"
    return "coding-agent"


def _extract_agent_configs(files: FileSet, result: AgentResult) -> None:
    for language, read in (("json", _json_config), ("toml", _toml_config)):
        for path in files.paths({language}):
            if not is_test_path(path):
                with guard(result.parse_errors, path, "agent configuration"):
                    read(path, files.text(path), result)


def _json_config(path: str, text: str, result: AgentResult) -> None:
    try:
        data = json.loads(text)
    except ValueError:
        return
    if not _is_agent_settings_json(path, data):
        return
    tool = _agent_tool_label(path, data)
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    tools_cfg = data.get("tools") if isinstance(data.get("tools"), dict) else {}
    allow = perms.get("allow") if isinstance(perms.get("allow"), list) else (
        tools_cfg.get("allowed") if isinstance(tools_cfg.get("allowed"), list) else [])
    deny = perms.get("deny") if isinstance(perms.get("deny"), list) else (
        tools_cfg.get("exclude") if isinstance(tools_cfg.get("exclude"), list) else [])
    mode = perms.get("defaultMode") or data.get("defaultMode") or data.get("approvalMode")
    hooks = data.get("hooks") if isinstance(data.get("hooks"), dict) else {}

    parts: List[str] = []
    if isinstance(mode, str) and mode:
        parts.append(f"mode={mode}")
    if allow:
        parts.append(f"{len(allow)} allow")
    if deny:
        parts.append(f"{len(deny)} deny")
    for ev, entries in hooks.items():
        if isinstance(entries, list) and entries:
            parts.append(f"{len(entries)} {ev} hook" + ("s" if len(entries) != 1 else ""))
    summary = f"{tool}: {path}" + (f" ({', '.join(parts)})" if parts else "")
    result.agent_configs.append(summary)

    if isinstance(mode, str) and mode in _BYPASS_MODES:
        ln, snip = _line_of_pattern(text, re.escape(mode))
        result.permission_modes.append(Location(path=path, line=ln, snippet=snip))
    for key in _BYPASS_BOOL_KEYS:
        if data.get(key) is True or perms.get(key) is True:
            ln, snip = _line_of_pattern(text, rf'"{re.escape(key)}"')
            result.permission_modes.append(Location(path=path, line=ln, snippet=snip))
    if not deny:
        for entry in allow:
            if isinstance(entry, str) and entry.strip() in _WILDCARD_ALLOW:
                ln, snip = _line_of_pattern(text, re.escape(entry.strip()))
                result.permission_modes.append(Location(path=path, line=ln, snippet=snip))
                break


def _toml_config(path: str, text: str, result: AgentResult) -> None:
    norm = path.replace("\\", "/")
    ap = _TOML_APPROVAL.search(text)
    sm = _TOML_SANDBOX.search(text)
    is_codex = norm.endswith(".codex/config.toml") or norm.endswith("/codex.toml") or norm == "codex.toml"
    if not (is_codex or ap or sm):
        return
    parts = []
    if ap:
        parts.append(f"approval_policy={ap.group(1)}")
    if sm:
        parts.append(f"sandbox_mode={sm.group(1)}")
    tool = "codex" if is_codex else "coding-agent"
    result.agent_configs.append(f"{tool}: {path}" + (f" ({', '.join(parts)})" if parts else ""))
    if ap and ap.group(1) == "never":
        ln = text.count("\n", 0, ap.start()) + 1
        result.permission_modes.append(Location(path=path, line=ln, snippet=ap.group(0).strip()[:200]))
    if sm and sm.group(1) == "danger-full-access":
        ln = text.count("\n", 0, sm.start()) + 1
        result.permission_modes.append(Location(path=path, line=ln, snippet=sm.group(0).strip()[:200]))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def extract_agents(files: FileSet, config: Config, js_project: Optional[_JsProject] = None,
                   http: Optional[Sequence[Entrypoint]] = None) -> AgentResult:
    """``js_project`` is the scan's ``extract_js.parse_js`` result and ``http`` the JavaScript entrypoints; without them the
    sources are parsed again."""
    result = AgentResult()
    js = _Js(files, config, result, js_project, http)
    js.servers_and_transports()
    js.tools()
    py = _Py(files, config, result)
    py.servers_and_transports()
    py.tools()
    _extract_agent_configs(files, result)
    unread = js.unread + py.unread
    result.unread_tools = len(unread)
    if unread:
        result.notes.append(f"{len(unread)} tool registrations could not be read, so those tools were not assessed (first: {unread[0]}).")
    result.parse_errors += py.p.errors
    result.mcp_servers = sorted(list(js.servers.values()) + list(py.servers.values()), key=lambda s: (s.file, s.line))
    seen: Set[Tuple[str, int, str]] = set()
    tools: List[Entrypoint] = []
    for t in result.tools:
        key = (t.file, t.line, t.path)
        if key not in seen:
            seen.add(key)
            tools.append(t)
    result.tools = sorted(tools, key=lambda t: (t.file, t.line))
    result.permission_modes.sort(key=lambda loc: (loc.path, loc.line))
    return result
