"""Handler-body analysis shared by every extractor.

``analyze_body`` reads one function body (comments stripped, strings kept) and
reports what it can observe: authentication calls, role and permission checks,
ownership comparisons, data access operations and how they are filtered,
capabilities (for agent tools), approvals, and credentials. Everything here is
a heuristic over source text; callers attach confidence accordingly.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import accumulate
from typing import Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

from . import lexer
from .config import Config
from .model import DataOp

# ---------------------------------------------------------------------------
# Vocabulary (module constants so rules and docs can reference them)
# ---------------------------------------------------------------------------

AUTHN_NAME = re.compile(
    r"(?i)(?:auth(?!or|z)|authenticat|login_?required|logged_?in|require_?(?:user|session|login)|"
    r"session_?required|jwt|bearer|verify_?(?:token|jwt|session|api_?key)|validate_?(?:token|session)|"
    r"current_?user|getServerSession|get_?session|isAuthenticated|is_authenticated|passport|clerk|"
    r"protect|ensure_?(?:auth|logged)|token_?required|api_?key|signed_?in|has_?valid_?token)"
)
OPTIONAL_AUTH_NAME = re.compile(r"(?i)(?:optional|maybe|try|soft|attach|populate|parse|decode|lenient)_?(?:auth|user|session|jwt|token)")
AUTHZ_ROLE_NAME = re.compile(
    r"(?i)(?:role|admin|superuser|super_?admin|staff|IsAdminUser|roles_(?:required|accepted)|user_passes_test|"
    r"has_?role|check_?role|require_?role|RolesGuard)"
)
AUTHZ_PERMISSION_NAME = re.compile(
    r"(?i)(?:^|[^a-z])(?:can(?:[A-Z_]\w*)?|authori[sz]e\w*|permission\w*|permissions?_?required|perm(?:s)?_?required|"
    r"has_?perms?|check_?access|access_?control|is_?allowed|is_?permitted|enforce|policy|policies|ability|acl|"
    r"require_?scopes?|has_?scope|scopes?_?required|PermissionsGuard|PoliciesGuard|AccessGuard|CaslGuard|"
    r"member(?:ship)?|tenant|org_?access|workspace_?access|owner(?:ship)?)"
)
MEMBERSHIP_NAME = re.compile(r"(?i)(?:member(?:ship)?|tenant|org(?:anization)?_?(?:access|role|member)|workspace|owner(?:ship)?)")
PUBLIC_MARKER = re.compile(
    r"(?i)(?:^|[^a-z])(?:public|allow_?any|AllowAny|skip_?auth|no_?auth|unauthenticated|anonymous|is_?public|permit_?all)(?:[^a-z]|$)"
)
PUBLIC_PATH = re.compile(
    r"(?i)(?:^|/)(?:health|healthz|livez|readyz|ready|ping|status|metrics|version|favicon\.ico|robots\.txt|sitemap\S*|"
    r"\.well-known|public|static|assets|docs|openapi(?:\.json)?|swagger\S*|redoc)(?:/|$)|^/?$"
)
AUTH_FLOW_PATH = re.compile(
    r"(?i)(?:^|/)(?:login|log-in|signin|sign-in|signup|sign-up|register|logout|log-out|signout|sign-out|token|refresh|"
    r"oauth\d?|callback|password|forgot(?:-password)?|reset(?:-password)?|verify(?:-email)?|otp|mfa|2fa|magic-link|sso|"
    r"saml|session)(?:/|$|\b)"
)
WEBHOOK_VERIFY = re.compile(
    r"(?i)constructEvent|stripe-signature|x-hub-signature|svix|verifyWebhook|webhook\w*\s*\.\s*verify|x-slack-signature|"
    r"x-twilio-signature|validateRequest\s*\(|createHmac\s*\(|hmac\s*\.\s*(?:new|compare_digest)|compare_digest\s*\(|"
    r"timingSafeEqual\s*\(|construct_event\s*\(|verify_signature\s*\(|['\"]x-[\w-]*-signature(?:-256)?['\"]|"
    r"x-telegram-bot-api-secret-token|['\"]webhook-signature['\"]"
)
# Each alternative starts and ends differently, so there is one way to read any banner.
CLIENT_DIRECTIVE = re.compile(r"""^(?:\s|//[^\n]*\n|/\*(?:[^*]|\*(?!/))*\*/)*['"]use client['"]""")
SENSITIVE_MODEL = re.compile(
    r"(?i)user|account|member|payment|invoice|billing|order|patient|medical|health|record|ssn|card|secret|token|credential|"
    r"salary|payroll|document|file|message|note|customer|profile|admin|role|permission|tenant|org|contact|deal|lead"
)
CAPABILITY_URL = re.compile(r"(?i)/[:{](?:token|code|invite_?token|share_?token|magic_?token|secret|signature|nonce)\}?(?:/|$)")
WEBHOOK_PATH = re.compile(r"(?i)(?:^|/)(?:webhooks?|hooks|stripe-webhook|events/(?:stripe|github|slack))(?:/|$|\b)")
ADMIN_PATH = re.compile(r"(?i)(?:^|/)(?:admin|internal|manage|management|staff|superuser|backoffice|ops|sudo)(?:/|$|\b)")
ID_NAME = re.compile(r"(?i)^(?:id|_id|pk|uuid|slug|key|\w+(?:Id|_id|ID|Uuid|_uuid|_pk|Pk|_slug|Slug))$")
TENANT_FIELD = re.compile(
    r"(?i)^(?:org|organization|organisation|tenant|workspace|team|company|account|realm|group)_?(?:id|slug|uuid)?$"
)
OWNER_FIELD = re.compile(
    r"(?i)^(?:owner|user|author|creator|created_?by|customer|member|patient|assignee|seller|buyer|profile|uploader|requester|"
    r"submitted_?by|uploaded_?by)_?(?:id|uuid)?$"
)

_REQ_JS = (
    r"\b(?:req|request)\s*\.\s*(?:params|query|body|headers|cookies|files?)\b"
    r"|\bctx\s*\.\s*(?:params|query|request\s*\.\s*(?:body|query|params))\b"
    r"|\bc\s*\.\s*req\s*\.\s*(?:param|query|json|valid|header|parseBody)\b"
    r"|\b(?:req|request)\s*\.\s*(?:json|formData|text)\s*\(\s*\)"
    r"|\b(?:searchParams|nextUrl\s*\.\s*searchParams)\s*\.\s*get\s*\("
    r"|\b(?:context|props|ctx)\s*\.\s*params\b|\bawait\s+params\b|\bparams\s*[?!]?\.\s*\w+|\bparams\s*\["
    r"|\binput\s*[?!]?\.\s*\w+|\bformData\s*\.\s*get\s*\("
)
_REQ_PY = (
    r"\brequest\s*\.\s*(?:json|args|form|values|data|files|GET|POST|query_params|path_params|headers|cookies|body|get_json|"
    r"query|match_info|POST\.get|GET\.get)\b"
    r"|\bself\s*\.\s*kwargs\b|\bkwargs\s*\[|\bkwargs\s*\.\s*get\s*\("
)
REQUEST_SOURCE_JS = re.compile(_REQ_JS)
REQUEST_SOURCE_PY = re.compile(_REQ_PY)
REQUEST_BODY = re.compile(
    r"\b(?:req|request)\s*\.\s*body\b|\bctx\s*\.\s*request\s*\.\s*body\b|\b(?:req|request)\s*\.\s*(?:json|formData)\s*\(\s*\)"
    r"|\bc\s*\.\s*req\s*\.\s*(?:json|parseBody)\s*\(\s*\)|\brequest\s*\.\s*(?:json|data|form|POST)\b|\brequest\s*\.\s*get_json\s*\("
    r"|\bawait\s+request\s*\.\s*json\s*\(\s*\)|\bObject\.fromEntries\(\s*(?:await\s+)?\w*[Ff]ormData"
)
# The body as a whole expression, or one of its properties: an object whose every field the caller chooses.
_BODY_EXPR = re.compile(
    r"(?:await\s+)?(?:(?:req|request)\s*\.\s*body|ctx\s*\.\s*request\s*\.\s*body|(?:req|request)\s*\.\s*(?:json|formData)\s*\(\s*\)"
    r"|c\s*\.\s*req\s*\.\s*(?:json|parseBody)\s*\(\s*\)|request\s*\.\s*(?:json|data|form|POST)|request\s*\.\s*get_json\s*\([^()]*\)"
    r"|Object\s*\.\s*fromEntries\s*\([^()]*(?:\([^()]*\)[^()]*)?\))"
    r"(?:\s*\.\s*(?:copy|dict|to_dict|items)\s*\(\s*\)|\s*[?!]?\s*\.\s*[A-Za-z_$][\w$]*(?!\s*\()|\s*\[\s*['\"][^'\"]*['\"]\s*\])*")
_COPY_CALL = re.compile(r"(?:Object\s*\.\s*assign|(?:_|lodash)\s*\.\s*(?:assign|merge|extend|omit|clone\w*)|omit|merge|structuredClone|dict)\s*\(")
_DOCUMENT_KEYS = {"data", "values", "set", "defaults", "create", "update", "document", "$set", "$setOnInsert"}
_CAST = re.compile(r"\s+(?:as|satisfies)\s+[\w$<>\[\].| ,]+$|!$")
IDENTITY_TOKEN = re.compile(
    r"\b(?:req|request|ctx|c|context|event)\s*\.\s*(?:user|auth|identity|principal|claims|session\s*[?!]?\.\s*(?:user|userId|user_id)|"
    r"state\s*\.\s*(?:user|auth)|locals\s*\.\s*(?:user|auth))\b"
    r"|\bres\s*\.\s*locals\s*\.\s*(?:user|auth|session|principal|membership|member|tenant|org|organization|workspace|"
    r"account|team|actor|viewer)\b"
    r"|\bsession\s*[?!]?\.\s*(?:user|session\s*[?!]?\.\s*(?:userId|activeOrganizationId))\b"
    r"|\bsession\s*(?:\[\s*|\.\s*get\s*\(\s*)['\"](?:id|user_?id|account_?id|org_?id|tenant_?id|member_?id)['\"]\s*[\])]"
    r"|\bcurrent_?user\b|\bcurrentUser\b|\bg\s*\.\s*user\b|\bself\s*\.\s*request\s*\.\s*user\b"
    r"|\bctx\s*\.\s*(?:user|session|auth|userId)\b|\bc\s*\.\s*get\(\s*['\"](?:user|jwtPayload|session|auth)['\"]\s*\)"
    r"|\bc\s*\.\s*var\s*\.\s*(?:user|session|auth)\b|\bauthInfo\b|\bget_access_token\s*\(\s*\)|\bauth\s*\(\s*\)"
    r"|\bgetAuth\s*\(\s*(?:req|request)\s*\)|\bwithAuth\s*\("
    r"|\bget_(?:jwt_identity|current_user)\s*\(\s*\)"  # Flask-JWT-Extended; get_jwt() holds every claim, so only these count
    r"|\b(?:get_jwt\s*\(\s*\)|claims)\s*(?:\[|\.\s*get\s*\()\s*['\"](?:sub|(?:user|account|org|organization|tenant|workspace|team|"
    r"company|customer|member)_?(?:id|uuid)?)['\"]\s*[\])]"
)
_REQUEST_ARG = r"\s*(?:req|request|ctx|c|event|event\s*\.\s*request|cookies\s*\(\s*\)|headers\s*\(\s*\))\s*"
# Calls that look the caller up. On their own they reject nobody: see ``_authn_hits``.
AUTHN_CALL = re.compile(
    r"\b(?:getServerSession|getSession|auth|currentUser|getCurrentUser|get_current_user|get_current_active_user|requireAuth|"
    r"requireUser|requireSession|verifySession|validateSession|verifyToken|verify_token|verifyJwt|verify_jwt|jwtVerify|"
    r"getAuth|getKindeServerSession|withApiAuthRequired|withAuth|authenticate|"
    r"ensureLoggedIn|ensureAuthenticated|isAuthenticated|getServerAuthSession|getUserOrThrow|requireUserId|"
    r"getLoggedInUser|getAuthenticatedUser|assertAuthenticated|get_user_from_token)\s*\("
    r"|\bauth\s*(?:\(\s*\)\s*)?\.\s*(?:protect|api\s*\.\s*getSession)\s*\("
    r"|\b(?:check|require|ensure|verify|validate|assert)_?(?i:auth(?!or|z)\w*|session\w*|login\w*|logged_?in\w*|"
    r"signed_?in\w*|api_?key\w*|bearer\w*)\s*\(|\b(?:require|ensure|assert)_?(?i:user)\s*\("
    rf"|(?<![\w$.])getUser\s*\((?:{_REQUEST_ARG})?\)|\b(?:auth|kinde|clerk|session)\w*\s*\.\s*getUser\s*\("
    rf"|(?<![\w$.])getToken\s*\((?:{_REQUEST_ARG}|\s*\{{[^}}]{{0,200}}\breq\b)|\bvalidateRequest\s*\((?:\s*req\s*,\s*res\s*)?\)"
    r"|\bjwt\s*\.\s*verify\s*\(|\bsupabase\s*\.\s*auth\s*\.\s*getUser\s*\(|\bis_authenticated\b|\bIsAuthenticated\b"
    r"|\bif\s*\(\s*!\s*(?:session|req\s*\.\s*user|ctx\s*\.\s*(?:user|session)|req\s*\.\s*session\s*[?!]?\.\s*user\w*)\b"
    r"|\bif\s+not\s+(?:request\s*\.\s*user\s*\.\s*is_authenticated|current_user)\b"
)
# A chat message's role (`last_msg.role != "assistant"`) says nothing about the caller. Applications also name user roles
# "system" and "developer", so `_is_chat_role` takes those for chat roles only on an object that looks like a message.
_CHAIN_OF = r"(?:[\w$]{1,60}\s*[?!]?\.\s*){1,8}"
_CHAT_ROLE_TEST = re.compile(
    rf"""(?P<recv>{_CHAIN_OF})role\s*(?:===|!==|==|!=)\s*['"](?P<name>assistant|system|tool|function|developer)['"]"""
    rf"""|['"](?P<name2>assistant|system|tool|function|developer)['"]\s*(?:===|!==|==|!=)\s*(?P<recv2>{_CHAIN_OF})role\b""")
_MESSAGE_OBJECT = re.compile(r"(?i)^(?:m|msg|message|messages?\[[^\]]*\]|last\w*|prev\w*|first\w*|turn|entry|part|chunk|delta|"
                             r"choice|item|\w*message\w*|\w*msg\w*)$")
ROLE_CHECK = re.compile(
    r"(?i)(?:\b(?:is_?admin|is_?super_?(?:user|admin)|is_?staff|isOwner|is_owner)\b"
    r"|\.roles?\b\s*(?:===?|!==?|\.includes\s*\(|\.indexOf\s*\(|\.some\s*\(|\.has\s*\(|\s+(?:not\s+)?in\b)"
    r"|['\"][\w-]+['\"]\s*(?:===?|!==?)\s*[\w.!?\[\]'\"]*\.roles?\b"
    r"|\[\s*['\"]roles?['\"]\s*\]\s*(?:===?|!==?|\.includes\s*\(|\s+(?:not\s+)?in\b)"
    r"|['\"][\w:-]+['\"]\s+(?:not\s+)?in\s+[\w.]+(?:\[\s*['\"]roles?['\"]\s*\]|\.get\(\s*['\"]roles?['\"][^)\n]*\)|\.roles?\b)"
    r"|\.get\(\s*['\"]roles?['\"][^)\n]*\)\s*(?:==|!=|\s+(?:not\s+)?in\b)"
    r"|\b(?:has|check|require|ensure|assert)_?(?:any_?)?roles?\s*\("
    r"|\b(?:in_?group|groups\s*\.\s*filter)\s*\()"
)
# What may follow `Access` in the name of a check: a word that leads to the resource, not to what proves who the caller is
# (`verifyAccessJwt`, `checkAccessWithPassword`), where they are (`checkAccessByIp`), or to CORS (`checkAccessControlHeaders`).
_PROVES_IDENTITY = (r"\w{0,60}(?:Token|J[Ww][Tt]|Session|Key|Cookie|Code|Bearer|Credential|Header|Origin|Request|Password|Passcode|"
                    r"(?:Pin|O[Tt][Pp]|Auth|Login|I[Pp])(?![a-z]))")
_ACCESS_TO = rf"(?:To|For|On)(?![a-z])(?!{_PROVES_IDENTITY})\w{{0,60}}"
_ACCESS_BY = rf"(?:{_ACCESS_TO}|(?:In|Of|By|With|Level|Rights?|Control|Policy)(?![a-z])(?!{_PROVES_IDENTITY})\w{{0,60}})"
_PERM_FN = (
    r"can|cannot|can[A-Z]\w*|can_\w+|authori[sz]e\w*|isAuthorized|is_authorized|checkPermissions?|check_permissions?|"
    r"hasPermissions?|has_permissions?|has_perms?|has_object_permission|check_object_permissions|requirePermissions?|"
    r"require_permissions?|assertCan\w*|assert_can\w*|ensureCan\w*|ensure_can\w*|isAllowed|is_allowed|isPermitted|"
    r"is_permitted|checkAccess|check_access|assertAccess|assert_access|enforce|checkResources?|check_resources?|"
    r"bulkCheck|bulk_check|batchCheck|batch_check|requireScopes?|require_scopes?|hasScope|has_scope|"
    rf"(?:assert|require|ensure|verify|check)\w{{0,60}}Access{_ACCESS_BY}?|has\w{{0,60}}Access{_ACCESS_TO}|"
    rf"(?:assert|require|check)\w{{0,60}}Permissions?{_ACCESS_BY}?|(?:assert|require|check)\w{{0,60}}Member\w{{0,60}}"
)
_PERM_RECEIVER = r"(?:permit|fga|openfga|authz|authorizer|pdp|policy|spicedb|oso|cerbos|casbin|enforcer|ability|abilities|acl|rbac|gate|access)"
PERMISSION_CALL = re.compile(
    rf"(?<![\w$.])(?:[\w$]+\s*\.\s*){{0,8}}(?:{_PERM_FN})\s*\(|\b{_PERM_RECEIVER}\w*\s*\.\s*(?:check|evaluate|decide|allowed|is_allowed)\s*\("
    r"|\bauth\s*(?:\(\s*\)\s*)?\.\s*protect\s*\((?=\s*\{[^}\n]{0,200}\b(?:role|permission)\s*:)"
)
# `hasInvoiceAccess(user.id, invoiceId)` checks a record, `hasPremiumAccess(user.id)` what the caller paid for: see ``_takes_a_record``.
_HAS_ACCESS = re.compile(r"(?<![\w$.])(?:[\w$]+\s*\.\s*){0,8}has\w{0,60}Access\s*\(")
# Better Auth's check of a user that the arguments name: see ``_asks_about_caller``.
_USER_HAS_PERMISSION = re.compile(r"\bauth\s*\.\s*api\s*\.\s*userHasPermission\s*\(")
_NOT_PERMISSION = re.compile(r"^(?:URL|MediaSource|document|navigator|window|crypto)\.|(?:^|\.)can(?:Parse|PlayType|Goback|GoForward)$")
FORBID = re.compile(
    r"\b(?:401|403)\b|(?i:forbidden|unauthori[sz]ed|unauthenticated|permission_?denied|access_?denied|not_?authori[sz]ed)|"
    r"notFound\s*\(\s*\)|redirect\s*\(\s*(?:new\s+URL\s*\(\s*)?(?:url_for\s*\(\s*)?['\"`][\w./]*(?:login|signin|sign-in)"
)
# Anything that ends the request or the call instead of carrying on.
_REJECT = re.compile(
    FORBID.pattern + r"|\bthrow\b|\braise\b|\babort\s*\(|\bredirect\s*\(|\bHttp404\b|\b404\b|\bnext\s*\(\s*[^)\s]|\bdone\s*\(\s*[^)\s]|"
    r"\b(?:ctx|c)\s*\.\s*throw\b|\breturn\s+(?:false|False)\b|\breturn\s+!|\b(?:res|response|reply)\s*\.\s*(?:status|code|sendStatus)\s*\(\s*4")
# Ends the request from inside a function, whatever its caller does with the result.
_ENDS_REQUEST = re.compile(
    r"\bthrow\b|(?<![\w$.])(?:redirect|permanentRedirect|notFound|unauthorized|forbidden|abort|done)\s*\(|\bnext\s*\(\s*[^)\s]|"
    r"\b(?:res|response|reply|ctx)\s*\.\s*(?:status|code|sendStatus|writeHead|redirect|throw)\s*\(|\bc\s*\.\s*throw\s*\(|"
    r"\b(?:res|response|reply|ctx)\s*\.\s*(?:statusCode|status)\s*=(?!=)")
# A returned value that says no.
_REFUSAL_VALUE = re.compile(
    r"\breturn\s*(?:;|\}|$|null\b|undefined\b|false\b|!)|"
    r"\breturn\b[^;]{0,300}?(?:\bfalse\b|\bnull\b|\b(?i:err(?:or)?)\b|\b[Rr]esponse\b|\b40[13]\b|(?i:unauthori|unauthenticated|forbid|denied|redirect))")
_LEAVES = re.compile(r"\breturn\b|\b(?:res|response|reply|ctx)\s*\.\s*\w+")
_ROLE_REF = r"\b(?:role|roles|userRole|user_role|roleName|role_name)"
ROLE_COMPARISONS = (
    re.compile(_ROLE_REF + r"\s*(?:===|!==|==|!=)\s*['\"]([\w-]+)['\"]"),
    re.compile(r"['\"]([\w-]+)['\"]\s*(?:===|!==|==|!=)\s*(?:[\w$]+\s*[?!]?\.\s*)*" + _ROLE_REF[2:] + r"\b"),
    re.compile(_ROLE_REF + r"\s+(?:not\s+)?in\s*[\(\[\{]\s*['\"]([\w-]+)['\"]"),
    re.compile(r"\[\s*['\"]([\w-]+)['\"](?:\s*,\s*['\"][\w-]+['\"])*\s*\]\s*\.\s*includes\s*\(\s*(?:[\w$]+\s*[?!]?\.\s*)*role\b"),
)
# Declarative role gates (`requireRole('admin')`, `@Roles('admin')`): roles in use, but not scattered comparisons.
ROLE_GATES = re.compile(
    r"(?<![\w$.])(?:requireRoles?|hasRoles?|hasAnyRole|checkRoles?|assertRole|ensureRole|isInRole|withRole|Roles|"
    r"require_roles?|has_roles?|has_any_role|check_roles?|roles_required|roles_accepted|role_required)"
    r"\s*\(\s*\[?\s*['\"]([\w:.-]+)['\"]")
APPROVAL = re.compile(
    r"(?i)(?:needs_?approval|requires?_?(?:user_?)?approval|request_?approval|await_?approval|get_?approval|approval_?(?:required|gate|request)|"
    r"human_?in_?the_?loop|HumanInTheLoop|interrupt\s*\(|elicit(?:Input|ation)?\b|confirm(?:ation)?_?(?:required|token)|"
    r"\b(?:click|typer|inquirer|questionary|prompts?|clack)\s*\.\s*confirm\s*\(|\bConfirm\s*\.\s*ask\s*\(|"
    r"(?:\bif\s*\(?|\bnot|!\s*\(?|\bawait)\s*(?:await\s+)?confirm\s*\(|"  # a prompt whose answer is used
    r"tool_?approval|toolApproval|ask_?user|askUser|user_?confirm)"
)
CAPABILITY_PATTERNS: Dict[str, re.Pattern] = {
    "destructive": re.compile(
        r"(?i)\b(?:delete|remove|destroy|drop|truncate|revoke|ban|purge|wipe|erase|deactivate|terminate)\w*\s*\("
    ),
    "payments": re.compile(
        r"(?i)\b(?:refund|charge|payout|capture)s?\b\w*\s*[.(]"
        r"|\btransfer(?!_?(?:encoding|file|data|state|list|able|control))\w*\s*\("
        r"|\btransfers?\s*\.\s*(?!(?:get|list|find|fetch|retrieve|search|count|map|filter|reduce|sort|slice|join|push|append|includes)(?![a-z])"
        r"|for_?each|extend|items|keys|values)\w+\s*\("
        r"|\btransfers?\s*\.\s*(?:\w{1,40}\s*\.\s*){1,3}(?:create|initiate|execute|submit|send|make|schedule|confirm|fund|reverse)\w*\s*\("
        r"|\b(?:create|make|send|fund|money|wire|bank)_?transfer\w*\s*\(|\bstripe\s*\.|\bpaypal\b|\bbraintree\b|\badyen\b"
    ),
    "code-execution": re.compile(
        r"\bchild_process\b|\bexec(?:Sync|File|FileSync)\s*\(|\b(?:child_process|childProcess|cp|shell\w*|ssh\w*|docker\w*|container)\s*\.\s*exec\s*\("
        r"|\bspawn(?:Sync)?\s*\(|\bsubprocess\b|\bos\s*\.\s*(?:system|popen|exec\w*)\s*\("
        r"|(?<![.\w])eval\s*\(|\bnew\s+Function\s*\(|\bvm\s*\.\s*run\w*\s*\(|(?<![.\w$])exec\s*\(|\bshell\s*=\s*True|\bpython_repl\b|\bPythonREPL\b"
    ),
    "external-communication": re.compile(
        r"(?i)\b(?:sendMail|send_mail|sendEmail|send_email|nodemailer|smtplib|resend\s*\.|sendgrid|postmark|twilio|chat\s*\.\s*postMessage|"
        r"slack\w*\s*\.\s*\w*(?:post|send)|webhook\w*\s*\(|requests\s*\.\s*(?:post|put)|httpx\s*\.\s*(?:post|put)|axios\s*\.\s*(?:post|put)|"
        r"fetch\s*\([^)]*method\s*:\s*['\"](?:POST|PUT|PATCH))"
    ),
    "untrusted-input": re.compile(
        r"(?i)\bfetch\s*\(|\baxios\s*\.\s*get\s*\(|\brequests\s*\.\s*get\s*\(|\bhttpx\s*\.\s*(?:get|AsyncClient)|\burlopen\s*\(|"
        r"\b(?:browse|scrape|crawl|read_?emails?|readInbox|inbox|search_?web|web_?search|tavily|serpapi|retriev\w*|similarity_?search|"
        r"similaritySearch|load_?url|page\s*\.\s*goto|playwright|puppeteer)\b"
    ),
}
# Calls that share a word with a deletion. The first ones never delete a record: listeners, strings, and data frames in memory.
_NEVER_DELETES = re.compile(
    r"(?i:remove_?(?:all_?)?(?:event_?)?listeners?|remove_?(?:all_?|extra_?|leading_?|trailing_?)*(?:white_?spaces?|ansi\w*|new_?lines|punctuation|"
    r"formatting)|drop_?(?:na|duplicates))|remove(?:prefix|suffix)|droplevel|[dD]rop(?:box|down|zone)\w*")
# The others clean or shorten a text, or delete: `truncate(text, 80)`, `truncateTable("orders")`, `removeTags(html)`, `removeTags(postId)`.
_MAY_EDIT_A_TEXT = re.compile(
    r"(?i)truncate\w*|remove_?(?:color|comments|duplicates|empty|html|markdown|tags|trailing|leading)\w*|"
    r"remove_?(?:all_?|extra_?)?(?:prefix|suffix|spaces|quotes)")
_EMPTIES_A_TABLE = re.compile(r"(?i)truncate_?(?:all|\w*(?:table|database|collection|schema))s?\w*")
_HOLDS_RECORDS = re.compile(r"(?i)(?:db|table|conn|cursor|session|store|collection|repo|fs|file)\w*|fh?|handle|fd")
_NAMES_RECORDS = re.compile(r"(?i)(?:db|conn|cursor)\w*|\w*(?:table|collection|model|entity)(?:_?name)?|['\"`][^'\"`]*['\"`]")
_A_CLASS = re.compile(r"[A-Z]\w*[a-z]\w*")
_TAKES_A_MARK = re.compile(r"(?i)remove_?(?:all_?|extra_?)?(?:prefix|suffix)")
_TEXT_TOOLS = re.compile(r"(?i)_|lodash|\w*(?:utils?|helpers?|formatter|tokenizer)")
# A class (`Message`) and a plural (`messages`) hold records, not a text.
_HOLDS_A_TEXT = re.compile(
    r"(?![A-Z])(?i:s|v|str|\w*(?:text|string|description|summary|title|content|message|body|output|result|snippet|line|word|name|label|"
    r"html|markdown|source|code|amount|price|decimal))")
_A_LENGTH = re.compile(r"(?i)[1-9][\d_]*|[\w$.]*(?:len(?:gth)?|limit|size|max|min|chars|words|tokens|width)|max\w*|n")
_DESTRUCTIVE_SQL = re.compile(r"(?i)[\"\x27`;(]\s*(?:DELETE\s+FROM|DROP\s+TABLE|TRUNCATE\s+TABLE)\s+\S")
CREDENTIAL_ENV = re.compile(
    r"\bprocess\s*\.\s*env\s*(?:\.\s*([A-Z][A-Z0-9_]*)|\[\s*['\"]([A-Z][A-Z0-9_]*)['\"]\s*\])"
    r"|\bos\s*\.\s*(?:environ\s*(?:\[\s*|\.get\s*\(\s*)|getenv\s*\(\s*)['\"]([A-Z][A-Z0-9_]*)['\"]"
    r"|\b(?:settings|config|env|Deno\.env\.get\(|import\.meta\.env)\s*\.?\s*([A-Z][A-Z0-9_]{3,})\b"
)
CREDENTIAL_NAME = re.compile(r"KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|DATABASE_URL|DB_URL|SERVICE_ROLE|ADMIN|ROOT|MASTER|PRIVATE")
_HOLDS_CREDENTIAL = (r"(?:PASS|PWD|PW(?![A-Z])|KEY(?!CLOAK|BOARD|WORD|SPACE)|SECRET|TOKEN|JWT|CRED|AUTH(?!OR(?!I[SZ]))|MNEMONIC|SEED(?![A-Z])|(?<![A-Z])PIN(?![A-Z])|"
                     r"DSN|CONN(?:ECTION)?_?STR|(?:DB|DATABASE|SQL|MONGO|MONGODB|POSTGRES|PG)_UR[IL])")
# For the name of an environment variable. `ROOT` and `MASTER` are also folders, branches, and nodes, so a name with one of
# them needs a word for a credential too, wherever it stands.
PRIVILEGED_CREDENTIAL = re.compile(
    r"ADMIN|SERVICE_ROLE|SERVICE_KEY|SERVICE_ACCOUNT|"
    rf"\A(?=\w*{_HOLDS_CREDENTIAL})\w*(?:ROOT|MASTER)|\A\w*ROOT\w*USER|USER_ROOT\Z|MASTER_USER(?:NAME)?\Z|"
    r"(?:MYSQL|DB|MONGO|MINIO|POSTGRES|REDIS)_\w{0,60}ROOT|SUPERUSER|SUPER_ADMIN|STRIPE_SECRET|STRIPE_API_KEY|DATABASE_URL|DB_URL|"
    r"SECRET_KEY|PRIVATE_KEY|API_SECRET"
)
VALIDATION_CALL = re.compile(
    r"\.\s*(?:parse|safeParse|parseAsync|safeParseAsync|validate|validateSync|validateAsync|cast|load|model_validate|parse_obj)\s*\("
    r"|\bplainToInstance\s*\(|\bvalidate\s*\(|\bis_valid\s*\(|\bvalidated_data\b|\bcleaned_data\b|\bv\s*\.\s*parse\s*\("
)

_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_ID_TOKEN = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)")
_NOT_MODELS = {
    "Object", "Array", "Promise", "JSON", "Math", "Date", "Number", "String", "Reflect", "Buffer", "Intl", "React",
    "Map", "Set", "WeakMap", "Symbol", "Error", "URL", "URLSearchParams", "Response", "Request", "Headers", "NextResponse",
    "console", "BigInt", "Boolean", "RegExp", "Proxy", "Atomics", "Crypto", "TextEncoder", "TextDecoder", "Blob", "File",
    "FormData", "AbortController", "Event", "Element", "Document", "Window", "Node", "Path", "Field", "Depends", "Query",
    "Body", "Header", "Cookie", "Form", "Security", "HTTPException", "Decimal", "Enum", "Optional", "List", "Dict",
}


@dataclass
class Hit:
    line: int
    text: str
    resource_level: bool = False
    # False when the result is only shown, logged, or stored, so that nothing is rejected because of it.
    enforced: bool = True
    # Counted only because a helper whose answer is dropped leaves early, which guards what the helper does next and nothing else.
    early: bool = False


@dataclass
class BodyAnalysis:
    authn: List[Hit] = field(default_factory=list)
    roles: List[Hit] = field(default_factory=list)
    permissions: List[Hit] = field(default_factory=list)
    ownership: List[Hit] = field(default_factory=list)
    data_ops: List[DataOp] = field(default_factory=list)
    forbids: bool = False
    rejects: bool = False
    optional: bool = False  # lets a request without credentials through: `if (!token) return next()`
    reads_credentials: bool = False
    checks_credentials: bool = False  # compares a credential of the caller, or looks something up with it
    identity_refs: bool = False
    capabilities: Set[str] = field(default_factory=set)
    approval: bool = False
    credentials: List[Hit] = field(default_factory=list)
    request_sources: List[Hit] = field(default_factory=list)
    exec_from_input: List[Hit] = field(default_factory=list)
    calls: List[Tuple[str, int, str]] = field(default_factory=list)
    unread_checks: List[Hit] = field(default_factory=list)  # may turn the request away, in code that is not in the scan
    changes_nothing: bool = False  # only returns a constant
    identity_names: Set[str] = field(default_factory=set)  # locals that hold the caller's identity
    fetched_names: Set[str] = field(default_factory=set)  # locals that hold a record this body loaded

    def merge(self, other: "BodyAnalysis") -> None:
        self.authn += other.authn
        self.roles += other.roles
        self.permissions += other.permissions
        self.ownership += other.ownership
        self.data_ops += other.data_ops
        self.forbids = self.forbids or other.forbids
        self.rejects = self.rejects or other.rejects
        self.optional = self.optional or other.optional
        self.reads_credentials = self.reads_credentials or other.reads_credentials
        self.identity_refs = self.identity_refs or other.identity_refs
        self.capabilities |= other.capabilities
        self.approval = self.approval or other.approval
        self.credentials += other.credentials
        self.request_sources += other.request_sources
        self.exec_from_input += other.exec_from_input
        self.unread_checks += other.unread_checks


# ---------------------------------------------------------------------------
# Taint tracking (very small: assignments within one body)
# ---------------------------------------------------------------------------

_ASSIGN_JS = re.compile(
    r"(?:\b(?:const|let|var)\s+|^[ \t]*|[;{]\s{0,200})(?:(\{[^=;]{0,2000}?\}|\[[^=;]{0,2000}?\])|([A-Za-z_$][\w$]*))\s{0,20}"
    r"(?::\s{0,20}[\w$<>\[\]|. ]{1,200})?=(?![=>])\s{0,200}([^;\n]+(?:\n[ \t]+[^;\n]+)*)",
    re.M,
)
_ASSIGN_PY = re.compile(
    r"^[ \t]*((?:[A-Za-z_]\w*[ \t]*,[ \t]*)*[A-Za-z_]\w*)[ \t]*(?::[ \t]*[^=\n]+)?=(?!=)[ \t]*(.+)$", re.M)
_WALRUS_FOR_PY = re.compile(r"^[ \t]*for[ \t]+([\w \t,()]+?)[ \t]+in[ \t]+(.+):", re.M)
_MAX_PATTERN_DEPTH = 20


def _split_top(text: str) -> List[str]:
    parts, depth, start = [], 0, 0
    for i, ch in enumerate(text):
        if ch in "{[(":
            depth += 1
        elif ch in "}])":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return parts


def _names_in_pattern(pattern: str, depth: int = 0) -> List[str]:
    """Names bound by a destructuring pattern like ``{ a, b: c, ...rest }`` or ``[x, y]``."""
    if depth > _MAX_PATTERN_DEPTH:
        return []
    inner = pattern.strip()[1:-1]
    names = []
    for piece in _split_top(inner):
        piece = piece.strip()
        if not piece:
            continue
        piece = piece.lstrip(".")
        piece = piece.split("=", 1)[0].strip()
        if ":" in piece:
            target = piece.split(":", 1)[1].strip()
            if target.startswith(("{", "[")):
                names.extend(_names_in_pattern(target, depth + 1))
                continue
            piece = target
        m = _IDENT.match(piece)
        if m:
            names.append(m.group(0))
    return names


@dataclass
class _Taint:
    request: Set[str]
    raw_body: Set[str]
    validated: Set[str]
    identity: Set[str]
    fetched: Set[str]
    credentials: Set[str] = field(default_factory=set)  # hold a token or key that the caller sent
    cookies: Set[str] = field(default_factory=set)  # hold a cookie, which may be a credential
    vouched: Set[str] = field(default_factory=set)  # hold what a credential was looked up or checked to be


def _tokens(text: str) -> Set[str]:
    return set(_ID_TOKEN.findall(text))


def _has_request(text: str, lang: str, taint: _Taint) -> bool:
    src = REQUEST_SOURCE_PY if lang == "python" else REQUEST_SOURCE_JS
    return bool(src.search(text)) or bool(_tokens(text) & taint.request)


def _has_identity(text: str, taint: _Taint) -> bool:
    if IDENTITY_TOKEN.search(text):
        return True
    return names_one_of(text, taint.identity)


def names_one_of(text: str, names: Set[str]) -> bool:
    """Whether an expression reads one of ``names``: a variable (`orgId`), or a property of one (`ctx.orgId`)."""
    if _tokens(text) & names:
        return True
    for dotted in names:
        if "." in dotted:
            obj, prop = dotted.split(".", 1)
            if re.search(rf"(?<![\w$.]){re.escape(obj)}\s*[?!]?\.\s*{re.escape(prop)}\b", text):
                return True
    return False


def _whole_body(expr: str, taint: _Taint, depth: int = 0) -> bool:
    """Whether a document is the request body, or holds all of it, rather than fields read from it."""
    text = _CAST.sub("", expr.strip().rstrip(";")).strip()
    if not text or depth > 4:
        return False
    if _BODY_EXPR.fullmatch(text) or text in taint.raw_body:
        return True
    fallback = re.match(r"([\w$.()\s]+?)\s*(?:\|\||\?\?|\bor\b)", text)
    if fallback:
        return _whole_body(fallback.group(1), taint, depth + 1)
    copy = _COPY_CALL.match(text)
    if text[0] not in "{([" and not copy:
        return False
    open_idx = copy.end() - 1 if copy else 0
    skel = lexer.skeleton_js(text)
    close = lexer.find_matching(skel, open_idx)
    if close != len(text) - 1:
        return False
    for a, b in lexer.split_args(skel, open_idx, close):
        part = text[a:b]
        spread = re.match(r"\.\.\.|\*\*", part)
        keyed = re.match(r"['\"]?([\w$]+)['\"]?\s*:", part) if text[0] == "{" else None
        if spread:
            found = _whole_body(part[spread.end():], taint, depth + 1)
        elif text[0] == "{":
            key = keyed.group(1) if keyed else part
            found = key in _DOCUMENT_KEYS and _whole_body(part[keyed.end():] if keyed else part, taint, depth + 1)
        else:
            found = _whole_body(part, taint, depth + 1)
        if found:
            return True
    return False


def _written_body(args: Sequence[str], taint: _Taint) -> bool:
    """Whether one of a write's arguments is the whole request body."""
    for arg in args:
        arg = arg.strip()
        keyword = re.match(r"(?:(?:" + "|".join(sorted(k for k in _DOCUMENT_KEYS if k[0] != "$")) + r")\s*=(?!=)|\*\*)\s*", arg)
        if _whole_body(arg[keyword.end():] if keyword else arg, taint):
            return True
    return False


_MEMBER_SOURCE = re.compile(r"\s*(?:await\s+)?([A-Za-z_$][\w$]*(?:\s*[?!]?\.\s*[A-Za-z_$][\w$]*){0,4})\s*[;,]?\s*$")


def _innermost_pattern(text: str) -> str:
    """The destructuring pattern that ends ``text``. The match can start at the brace that opens the enclosing block
    (`{ const { a } = x`), so walk back from the closing bracket to the one that opens it."""
    text = text.rstrip()
    close = text[-1:]
    opener = {"}": "{", "]": "["}.get(close)
    if not opener:
        return text
    depth = 0
    for i in range(len(text) - 1, -1, -1):
        ch = text[i]
        if ch in "}])":
            depth += 1
        elif ch in "{[(":
            depth -= 1
            if depth == 0:
                return text[i:] if ch == opener else text
    return text


def _pattern_keys(pattern: str) -> List[Tuple[str, str]]:
    """(property, local name) for the top-level, non-nested entries of an object pattern."""
    out = []
    for piece in _split_top(pattern.strip()[1:-1]):
        piece = piece.strip()
        if not piece or piece.startswith("..."):
            continue
        piece = piece.split("=", 1)[0].strip()
        key, _, target = piece.partition(":")
        key, target = key.strip(), (target.strip() or key.strip())
        if _IDENT.fullmatch(key) and _IDENT.fullmatch(target):
            out.append((key, target))
    return out


def _track(code: str, lang: str, taint: _Taint) -> None:
    assigns: List[Tuple[List[str], str]] = []
    if lang == "python":
        for m in _ASSIGN_PY.finditer(code):
            assigns.append(([n.strip() for n in m.group(1).split(",")], m.group(2)))
        for m in _WALRUS_FOR_PY.finditer(code):
            assigns.append((_IDENT.findall(m.group(1)), m.group(2)))
    else:
        for m in _ASSIGN_JS.finditer(code):
            if m.group(1):
                pattern = _innermost_pattern(m.group(1))
                names = _names_in_pattern(pattern)
                source = _MEMBER_SOURCE.match(m.group(3))
                if source and pattern.startswith("{"):
                    # `const { user, teamId } = ctx`: each bound name is `ctx.<key>`, so judge it as that member.
                    for key, local in _pattern_keys(pattern):
                        member = f"{source.group(1)}.{key}"
                        if (IDENTITY_TOKEN.search(member) or member in taint.identity or _READS_CREDENTIALS.search(member)) and not re.search(r"\b(?:const|let|var)\b", local):
                            assigns.append(([local], member))
                            names = [n for n in names if n != local]
            else:
                names = [m.group(2)]
            if names and names[0] in ("if", "return", "while", "for", "else"):
                continue
            assigns.append((names, m.group(3)))
    for _ in range(3):
        changed = False
        for names, rhs in assigns:
            buckets = []
            fetched = bool(_FETCH.search(rhs))
            verified = lang == "python" and _VERIFIED.search(rhs) and not _UNVERIFIED.search(rhs)
            if (_has_identity(rhs, taint) or AUTHN_CALL.search(rhs) or verified) and not fetched:
                buckets.append(taint.identity)
            if fetched:
                buckets.append(taint.fetched)
            elif _has_request(rhs, lang, taint):
                buckets.append(taint.request)
                if VALIDATION_CALL.search(rhs) or _tokens(rhs) & taint.validated:
                    buckets.append(taint.validated)
                elif _whole_body(rhs, taint):
                    buckets.append(taint.raw_body)
            elif VALIDATION_CALL.search(rhs) and _tokens(rhs) & (taint.request | taint.raw_body):
                buckets.append(taint.validated)
            if _DATA_HINT.search(rhs) and taint.fetched not in buckets:
                buckets.append(taint.fetched)
            if _sends_credential(rhs, taint) or _sends_cookie(rhs, taint):
                buckets.append(taint.vouched if _credential_tests(rhs, taint) else taint.credentials if _sends_credential(rhs, taint) else taint.cookies)
            for name in names:
                if name in ("_",):
                    continue
                for bucket in buckets:
                    if name not in bucket:
                        bucket.add(name)
                        changed = True
        if not changed:
            break
    taint.raw_body -= taint.validated


# What a function returns that was given a credential to check is about the caller.
_VERIFIED = re.compile(
    r"(?i)\b\w{0,60}(?:verif(?!ied_)|validat|decod|authenticat|introspect)\w{0,60}\s*\([^()]{0,200}(?:token|jwt|bearer|api_?key|credential|authorization)")
_UNVERIFIED = re.compile(r"(?i)unverified|verify_signature['\"]?\s*[:=]\s*False|verify\s*=\s*False")
_FETCH = re.compile(
    r"\b(?:prisma|db|tx|database|session|repo\w*|\w*[Rr]epository)\s*\.\s*(?:\w+\s*\.\s*)?(?:findUnique|findFirst|findMany|findOne|findById|"
    r"findByPk|findAll|find|get|select|selectDistinct|scalar|scalars|execute|query|scalar_one)\w*\s*\(|\bselect\s*\(\s*[A-Z]\w*\s*\)|\.\s*objects\s*\.|"
    r"\bget_object_or_404\s*\(|\b[A-Z]\w*\s*\.\s*(?:findById|findOne|findByPk|findAll|query\s*\.)"
)
_DATA_HINT = re.compile(
    r"\.\s*(?:findUnique|findFirst|findById|findOne|findByPk|get_object_or_404|first|one|scalar_one|get)\s*\(|get_object_or_404\s*\(|\bdb\s*\.\s*get\s*\("
)


# ---------------------------------------------------------------------------
# Data operations
# ---------------------------------------------------------------------------

_OP_MAP = {
    "findUnique": "read", "findUniqueOrThrow": "read", "findFirst": "read", "findFirstOrThrow": "read",
    "findMany": "list", "create": "create", "createMany": "create", "createManyAndReturn": "create",
    "update": "update", "updateMany": "update", "upsert": "update", "delete": "delete", "deleteMany": "delete",
    "findById": "read", "findOne": "read", "find": "list", "findByIdAndUpdate": "update",
    "findByIdAndDelete": "delete", "findByIdAndRemove": "delete", "findOneAndUpdate": "update",
    "findOneAndDelete": "delete", "findOneAndReplace": "update", "updateOne": "update", "deleteOne": "delete",
    "replaceOne": "update", "insertMany": "create", "countDocuments": "count", "findByPk": "read",
    "findAll": "list", "destroy": "delete", "bulkCreate": "create", "findAndCountAll": "list",
    "findOneBy": "read", "findOneOrFail": "read", "findOneByOrFail": "read", "findBy": "list",
    "findAndCount": "list", "save": "update", "insert": "create", "remove": "delete", "softDelete": "delete",
    "count": "count", "aggregate": "count", "groupBy": "count",
}
_LIST_SUFFIX = re.compile(r"\.\s*(?:all|fetchall|scalars)\s*\(\s*\)|\.\s*(?:to_list|toArray)\s*\(")
_READ_SUFFIX = re.compile(r"\.\s*(?:first|one|one_or_none|scalar_one|scalar_one_or_none|scalar|get|single|maybeSingle|executeTakeFirst\w*|first_or_404|get_or_404)\s*\(")
_BOUND = re.compile(
    r"\b(?:take|limit|first|top|per_page|perPage|page_size|pageSize|paginate\w*|pagination|cursor|skip|offset|range|slice|max_results|"
    r"maxResults|LIMIT)\b|\[\s*\d*\s*:\s*\w+\s*\]|\.\s*(?:limit|range|slice|paginate)\s*\("
)

_JS_PATTERNS = [
    ("prisma", re.compile(
        r"\b(?:prisma|db|tx|trx|client|database|orm|\w*Prisma|\w*Db|\w*DB)\s*\.\s*([a-z][\w$]*)\s*\.\s*"
        r"(findUnique(?:OrThrow)?|findFirst(?:OrThrow)?|findMany|createMany(?:AndReturn)?|create|updateMany|update|upsert|deleteMany|delete|count|aggregate|groupBy)\s*\("
    )),
    ("model", re.compile(
        r"(?<![\w$.])([A-Z][\w$]*)\s*\.\s*(findById|findOne|find|findByIdAndUpdate|findByIdAndDelete|findByIdAndRemove|"
        r"findOneAndUpdate|findOneAndDelete|findOneAndReplace|updateOne|updateMany|deleteOne|deleteMany|replaceOne|create|"
        r"insertMany|countDocuments|findByPk|findAll|destroy|update|bulkCreate|findAndCountAll)\s*\("
    )),
    ("repo", re.compile(
        r"\b([\w$]*(?:[Rr]epo(?:sitory)?|[Mm]anager))\s*\.\s*(findOne|findOneBy|findOneOrFail|findOneByOrFail|find|findBy|"
        r"findAndCount|save|insert|update|delete|remove|softDelete|count)\s*\("
    )),
    ("drizzle-query", re.compile(r"\b(?:db|tx|database)\s*\.\s*query\s*\.\s*([\w$]+)\s*\.\s*(findFirst|findMany)\s*\(")),
    ("drizzle", re.compile(r"\b(?:db|tx|database)\s*\.\s*(select|selectDistinct|update|delete|insert)\s*\(")),
    ("supabase", re.compile(r"\b([\w$]*(?:supabase|Supabase|client|Client|admin|Admin)[\w$]*)\s*\.\s*from\s*\(")),
    ("knex", re.compile(r"(?<![\w$.])(?:knex|db|trx)\s*\((?=\s*['\"`])")),
    ("mongodb", re.compile(
        r"(?<![\w$])[\w$]+\s*\.\s*collection\s*(?:<[^<>()]{0,80}>)?\s*\(\s*['\"]([^'\"]{0,200})['\"]\s*\)\s*\.\s*"
        r"(findOne|find|findOneAndUpdate|findOneAndDelete|findOneAndReplace|updateOne|updateMany|deleteOne|deleteMany|replaceOne|"
        r"insertOne|insertMany|countDocuments|aggregate)\s*\("
    )),
    ("kysely", re.compile(r"(?<![\w$])[\w$]+\s*\.\s*(selectFrom|updateTable|deleteFrom|insertInto)\s*\(")),
    ("record", re.compile(r"(?<![\w$.])new\s+([A-Z][\w$]*)\s*\(")),
    ("assign", re.compile(r"(?<![\w$])Object\s*\.\s*assign\s*\(")),
    ("sql", re.compile(
        r"\b[\w$]+\s*\.\s*(?:query|execute|raw|\$queryRaw(?:Unsafe)?|\$executeRaw(?:Unsafe)?|unsafe|oneOrNone|manyOrNone|any|one|many|none)\s*[(`]"
        r"|(?<![\w$.])sql\s*`"
    )),
]
_MODEL = r"(?:\w+\s*\.\s*){0,3}([A-Z]\w*)"  # Order, models.Order
_PY_PATTERNS = [
    ("sa-get", re.compile(rf"\b(?:db|session|self\s*\.\s*(?:db|session)|sess|s|conn|async_session|uow\s*\.\s*session)\s*\.\s*(?:get|get_or_404)\s*\(\s*{_MODEL}\s*,")),
    ("sa-query", re.compile(rf"\b(?:db|session|self\s*\.\s*(?:db|session)|sess|s|conn)\s*\.\s*query\s*\(\s*{_MODEL}")),
    ("sa-select", re.compile(rf"(?<![\w.])(?:db\s*\.\s*)?(select|update|delete|insert)\s*\(\s*{_MODEL}\s*\)")),
    ("fsa-query", re.compile(rf"(?<![\w.]){_MODEL}\s*\.\s*query\s*\.\s*(\w+)\s*\(")),
    ("django", re.compile(r"\b([A-Z]\w*)\s*\.\s*objects\s*\.\s*(\w+)\s*\(")),
    ("django-rel", re.compile(r"\b(request\s*\.\s*user|self\s*\.\s*request\s*\.\s*user|current_user|user)\s*\.\s*(\w+?)(?:_set)?\s*\.\s*(get|filter|all|create)\s*\(")),
    ("get404", re.compile(rf"\b(get_object_or_404|get_list_or_404)\s*\(\s*{_MODEL}")),
    ("mongo", re.compile(
        r"\b(?:db|self\s*\.\s*db|database|mongo\w*)\s*(?:\.\s*(\w+)|\[\s*['\"]([^'\"\]]{0,200})['\"]\s*\])\s*\.\s*"
        r"(find_one|find|update_one|update_many|delete_one|delete_many|insert_one|insert_many|find_one_and_update|find_one_and_delete|count_documents|replace_one)\s*\("
    )),
    ("ctor", re.compile(rf"(?<![\w.]){_MODEL}\s*\(\s*\*\*")),
    ("orm-model", re.compile(rf"(?<![\w.]){_MODEL}\s*\.\s*(get_or_none|get|filter|find_one|create|update_from_dict)\s*\(")),
    ("sql", re.compile(r"(?:(?<!\w)\w+|\))\s*\.\s*(?:execute|executemany|exec_driver_sql|fetch|fetchrow|fetchval|fetch_one|fetch_all|fetch_val|"
                       r"scalar|scalars|raw)\s*\(")),
    ("setattr", re.compile(r"\bsetattr\s*\(\s*(\w+)\s*,\s*(\w+)\s*,")),
    ("dict-update", re.compile(r"\b(\w+)\s*\.\s*__dict__\s*\.\s*update\s*\(")),
]
_PY_DJANGO_OPS = {
    "get": "read", "filter": "list", "all": "list", "exclude": "list", "create": "create", "update_or_create": "update",
    "get_or_create": "create", "update": "update", "delete": "delete", "bulk_create": "create", "select_related": "list",
    "prefetch_related": "list", "order_by": "list", "values": "list", "only": "list", "annotate": "list",
    "first": "read", "last": "read", "count": "count", "in_bulk": "list", "raw": "raw", "aggregate": "count",
    "exists": "count", "values_list": "list", "distinct": "list", "defer": "list", "none": "list",
}
_PY_MONGO_OPS = {
    "find_one": "read", "find": "list", "update_one": "update", "update_many": "update", "delete_one": "delete",
    "delete_many": "delete", "insert_one": "create", "insert_many": "create", "find_one_and_update": "update",
    "find_one_and_delete": "delete", "count_documents": "count", "replace_one": "update",
}
_SQL_VERB = re.compile(r"(?is)^\W*(SELECT|UPDATE|DELETE|INSERT|WITH)\b")
_SQL_TABLE = re.compile(r"(?is)\b(?:FROM|UPDATE|INTO|JOIN)\s+[\"`]?([A-Za-z_][\w.]*)")
_SQL_BY_ID = re.compile(r"(?is)\bWHERE\b.*\b(?:id|_id|uuid|pk)\b[\"`]?\s*=")
_SQL_PLACEHOLDER = re.compile(r"\x00(\d+)\x00|\$(\d+)|(\?|%s)|%\((\w+)\)s|(?<![:\w]):([A-Za-z_]\w*)|(?<![@\w])@([A-Za-z_]\w*)")
_SQL_COLUMN = re.compile(r"(?i)([A-Za-z_]\w*)[\"`\]]?\s*(?:=|\bIS|\bIN|\bLIKE|\bILIKE)\s*(?:ANY\s*)?\(?\s*['\"]?$")
_SQL_WINDOW = 4000
_LITERAL_START = re.compile(r"(?:(?<![A-Za-z0-9_$])([A-Za-z]{1,2}))?(\"\"\"|\x27\x27\x27|[\"\x27`])")
_SPLICED_JS = re.compile(r"\$\{((?:[^{}]|\{[^{}]*\})*)\}")
_SPLICED_PY = re.compile(r"(?<!\{)\{([^{}]+)\}")
_SQL_PARAMS_KEY = re.compile(r"(?:\b(?:replacements|bind|values|parameters|params)\s*:|^\s*(?:params|parameters)\s*=)\s*")


_MAX_CHAIN = 200


_CHAINED = re.compile(r"\.\s*([\w$]+)\s*")


def _chain(skel: str, close: int) -> Iterator[Tuple[str, int, int]]:
    """Each ``.method(...)``, ``.property``, or ``[...]`` that follows a call ending at ``close``: (name, start, end)."""
    n = len(skel)
    pos = close
    for _ in range(_MAX_CHAIN):
        k = pos + 1
        while k < n and skel[k] in " \t\r\n":
            k += 1
        if k < n and skel[k] in "!?" and k + 1 < n and skel[k + 1] == ".":
            k += 1
        if k < n and skel[k] == "[":
            end = lexer.find_matching(skel, k)
            if end < 0:
                return
            yield "", k, end
            pos = end
            continue
        m = _CHAINED.match(skel, k) if k < n else None
        if not m:
            return
        j = m.end()
        end = j - 1
        if j < n and skel[j] == "(":
            end = lexer.find_matching(skel, j)
        elif j < n and skel[j] == "`":
            end = skel.find("`", j + 1)
        if end < 0:
            return
        yield m.group(1), j, end
        pos = end


def _extend_chain(skel: str, close: int) -> int:
    """Extend a call ending at ``close`` through ``.method(...)`` chains; return the final close index."""
    end = close
    for _, _, end in _chain(skel, close):
        pass
    return end


# Chained calls that write, choose columns, or call back, so their arguments do not decide which rows are reached.
_NOT_FILTERS = {
    "set", "values", "update", "upsert", "insert", "merge", "update_from_dict", "onConflictDoUpdate", "doUpdateSet", "returning", "increment",
    "select", "project", "projection", "populate", "annotate", "with_entities", "add_columns", "exclude", "order_by", "orderBy", "sort",
    "then", "catch", "finally", "map", "forEach"}


def _filter_text(code: str, skel: str, start: int, close: int, final: int, payload: Sequence[Tuple[int, int]]) -> str:
    """The statement with its ``payload`` arguments, written values, and callbacks blanked."""
    blanks = list(payload) + [(a, b) for name, a, b in _chain(skel, close) if name in _NOT_FILTERS]
    out, done = [], start
    for a, b in sorted(blanks):
        if a >= done:
            out += [code[done:a], " " * (b - a)]
            done = b
    return "".join(out) + code[done: final + 1]


_WRITING_CALLS = {"values", "set", "insert", "update", "upsert", "create"}


def _written_args(code: str, skel: str, spans: Sequence[Tuple[int, int]], payload: Sequence[Tuple[int, int]], close: int, verb: str) -> List[str]:
    """The arguments of a statement that may hold a document: the payload, when the call also takes a filter, and those of chained writes."""
    own = payload if payload and verb == "update" else spans
    chained = [span for name, a, b in _chain(skel, close) if name in _WRITING_CALLS and skel[a] == "(" for span in lexer.split_args(skel, a, b)]
    return [code[a:b] for a, b in [*own, *chained]]


def _literal_end(source: str, start: int, quote: str) -> int:
    if len(quote) == 3:
        end = source.find(quote, start)
        return end if end >= 0 else len(source)
    pos, depth = start, 0
    while pos < len(source):
        ch = source[pos]
        if ch == "\\":
            pos += 1
        elif quote == "`" and source.startswith("${", pos):
            depth += 1
            pos += 1
        elif depth and ch in "{}":
            depth += 1 if ch == "{" else -1
        elif not depth and ch == quote:
            return pos
        pos += 1
    return len(source)


@dataclass
class _Sql:
    """A SQL statement in source code. Expressions spliced into ``text`` are marked ``\\0index\\0``."""

    text: str
    spliced: List[str]
    positional: List[str] = field(default_factory=list)
    named: Dict[str, str] = field(default_factory=dict)
    loose: str = ""  # parameters that cannot be matched to placeholders

    def add_params(self, source: str) -> None:
        source = source.strip().rstrip(";")
        if source[:1] in ("[", "(") and source[-1:] in ("]", ")"):
            skel = lexer.skeleton_js(source)
            self.positional += [source[a:b] for a, b in lexer.split_args(skel, 0, len(source) - 1)]
        elif source.startswith("{"):
            for key, value in _slots(source):
                self.named.setdefault(key, value)
        elif source:
            self.loose += f" {source}"

    def filters(self) -> List[Tuple[str, str]]:
        """(column, value) of every value that decides which rows are reached."""
        verb = _SQL_VERB.match(self.text)
        starts = {"SELECT": r"(?i)\bFROM\b", "UPDATE": r"(?i)\bWHERE\b", "INSERT": r"\Z"}
        begin = re.search(starts.get(verb.group(1).upper() if verb else "", r""), self.text)
        out: List[Tuple[str, str]] = []
        ordinal = 0
        for m in _SQL_PLACEHOLDER.finditer(self.text):
            spliced, number, mark, *names = m.groups()
            if spliced:
                value = self.spliced[int(spliced)]
            elif number or mark:
                at = int(number) - 1 if number else ordinal
                ordinal += bool(mark)
                value = self.positional[at] if 0 <= at < len(self.positional) else self.loose
            else:
                value = self.named.get(next(n for n in names if n), self.loose)
            if begin and m.start() >= begin.start():
                column = _SQL_COLUMN.search(self.text, max(0, m.start() - 80), m.start())
                out.append((column.group(1) if column else "", value))
        return out


def _read_sql(source: str, lang: str) -> Tuple[Optional[_Sql], str]:
    """The SQL text at the start of ``source``, with its string literals joined, and what comes after it."""
    text: List[str] = []
    spliced: List[str] = []

    def splice(expr: str) -> str:
        spliced.append(expr)
        return f"\x00{len(spliced) - 1}\x00"

    pos = 0
    while len(text) < 200:
        m = _LITERAL_START.search(source, pos)
        if not m:
            break
        gap = source[pos: m.start()]
        if text:
            joined = re.fullmatch(r"[\s\\+]*|\s*\+([^;]*)\+\s*", gap)
            if not joined:
                break
            if joined.group(1):
                text.append(splice(joined.group(1)))
        end = _literal_end(source, m.end(), m.group(2))
        literal = source[m.end(): end]
        if m.group(2) == "`":
            literal = _SPLICED_JS.sub(lambda e: splice(e.group(1)), literal)
        elif lang == "python" and "f" in (m.group(1) or "").lower():
            literal = _SPLICED_PY.sub(lambda e: splice(e.group(1)), literal)
        if not text and not _SQL_VERB.match(literal):
            return None, ""
        text.append(literal)
        pos = end + len(m.group(2))
    if not text:
        return None, ""
    rest = source[pos:].lstrip()
    if rest.startswith("+"):
        text.append(splice(rest[1:].split("\n")[0]))
    return _Sql("".join(text), spliced), rest


def _assigned(code: str, skel: str, name: str, before: int) -> str:
    """Source from the value last assigned to ``name`` before ``before``."""
    floor = max(0, before - _SQL_WINDOW)
    found = None
    for found in re.finditer(rf"(?<![\w$.]){re.escape(name)}\s*(?::\s*[\w.\[\]<>]+\s*)?=(?![=>])\s*", skel[floor:before]):
        pass
    return code[floor + found.end(): before] if found else ""


def _sql_call(code: str, skel: str, start: int, args: Sequence[str], lang: str) -> Optional[_Sql]:
    """The SQL that a ``.query(...)`` or ``.execute(...)`` call starting at ``start`` runs, with its parameters."""
    if not args:
        return None
    query = args[0].strip()
    if _IDENT.fullmatch(query):
        query = _assigned(code, skel, query, start)
    sql, rest = _read_sql(query, lang)
    if sql is None:
        return None
    if rest.startswith("%"):
        value = rest[1:].strip().split("\n")[0]
        sql.add_params(value if value.startswith(("(", "{")) else f"({value})")
    elif rest.startswith((".format(", ".bindparams(")):
        sql.add_params(rest[rest.index("("):])
    rows = [a for a in args[1:] if a.strip()]
    if query.startswith("{"):  # pg: query({ text, values })
        rows = [rest]
    for row in rows:
        keyed = _SQL_PARAMS_KEY.search(row)
        if keyed:
            row = row[keyed.end():]
            opened = lexer.find_matching(lexer.skeleton_js(row), 0) if row[:1] in ("[", "{", "(") else -1
            row = row[: opened + 1] if opened > 0 else row.strip(" }")
        row = row.strip()
        if _IDENT.fullmatch(row):
            value = _assigned(code, skel, row, start).lstrip()
            opened = lexer.find_matching(lexer.skeleton_js(value), 0) if value[:1] in ("[", "{", "(") else -1
            row = value[: opened + 1] if opened > 0 else row
        if len(rows) > 1 and not row.startswith(("[", "{", "(")):
            sql.positional.append(row)  # asyncpg: fetchrow(sql, a, b)
        elif len(rows) == 1 and lang == "python" and not row.startswith(("[", "{", "(")):
            sql.positional.append(row)
            sql.loose += f" {row}"
        else:
            sql.add_params(row)
    return sql


def _strip_sections(text: str, names: Sequence[str], lang: str) -> str:
    """Blank ``data: {...}``-style sections so filters are judged on the remaining text."""
    skel = lexer.skeleton_py(text) if lang == "python" else lexer.skeleton_js(text)
    blanks: List[Tuple[int, int]] = []
    for m in re.finditer(rf"\b(?:{'|'.join(names)})\s*:\s*", skel):
        blanks.append((m.start(), _value_stop(skel, m.end(), ",}\n")))
    for m in re.finditer(r"\.(?:set|values|update_from_dict)\(|\b(?:data|defaults)=", skel):
        stop = _value_stop(skel, m.end() - 1, "") if m.group().endswith("(") else _value_stop(skel, m.end(), ",)\n")
        blanks.append((m.start(), stop))
    out = []
    done = 0
    for start, stop in sorted(blanks):
        if stop > done:
            out += [text[done:start], " " * (stop - max(start, done))]
            done = stop
    return "".join(out) + text[done:]


def _value_stop(skel: str, start: int, stops: str) -> int:
    """End of the value at ``start``: past its bracket, or at the first of ``stops``."""
    if start < len(skel) and skel[start] in "{[(":
        close = lexer.find_matching(skel, start)
        return close + 1 if close > 0 else len(skel)
    at = start
    while at < len(skel) and skel[at] not in stops:
        at += 1
    return at


_SLOT_PATTERNS = [
    re.compile(r"(?<![\w$.])['\"]?([A-Za-z_$][\w$]*)['\"]?\s*:\s*([^,{}\n)\s][^,{}\n)]*)"),  # key: value
    re.compile(r"(?<![\w$.=!<>])([A-Za-z_][\w]*)\s*=(?!=)\s*([^,)\n]+)"),  # Python kwarg
    re.compile(r"\.\s*([A-Za-z_][\w]*)\s*(?:===?|!=|is)\s*([^,)\n&|]+)"),  # SQLAlchemy / generic compare
    re.compile(r"\.\s*(?:eq|match|(?:and|or)?[wW]here|filter)\s*\(\s*['\"](?:\w+\.)?(\w+)['\"]\s*,\s*(?:['\"]=+['\"]\s*,\s*)?([^)]+)\)"),  # .eq('id', v)
]
_DRIZZLE_FILTER = re.compile(r"\b(?:eq|ne|inArray)\s*(\()\s*[\w$.]+\.\s*([A-Za-z_$][\w$]*)\s*,")  # eq(table.column, value)
_MAX_FILTER_VALUE = 2_000
_SHORTHAND = re.compile(r"[{,]\s*([A-Za-z_$][\w$]*)\s*(?=[,}])")


def _slots(text: str) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    for pat in _SLOT_PATTERNS:
        for m in pat.finditer(text):
            out.append((m.group(1), m.group(2)))
    drizzle = list(_DRIZZLE_FILTER.finditer(text))
    skel = lexer.skeleton_js(text) if drizzle else ""
    for m in drizzle:
        close = lexer.find_matching(skel, m.start(1))
        if close > m.end():
            out.append((m.group(2), text[m.end():min(close, m.end() + _MAX_FILTER_VALUE)].strip()))
    for m in _SHORTHAND.finditer(text):
        out.append((m.group(1), m.group(1)))
    return out


def _classify_op(kind: str, verb: str, stmt: str, model: Optional[str], first_arg: str, lang: str, taint: _Taint,
                 line: int, id_params: Set[str], filt: Optional[str] = None, sql: Optional[_Sql] = None,
                 written_args: Sequence[str] = ()) -> Optional[DataOp]:
    """Build the operation. ``filt`` is the part of ``stmt`` that decides which rows are reached, when that is not all of it;
    ``written_args`` are the arguments that may hold what is written."""
    op = verb
    sections = ("data", "update", "create", "set", "values", "select", "include", "orderBy", "order_by", "defaults")
    if sql is not None:
        slots = written = sql.filters()
        filt = "\n".join(value for _, value in slots)
    else:
        whole = _strip_sections(stmt, sections, lang)
        written = _slots(whole)
        filt = whole if filt is None or op == "create" else _strip_sections(filt, sections, lang)
        slots = _slots(filt)

    def val_request(value: str) -> bool:
        return (_has_request(value, lang, taint) or bool(_tokens(value) & id_params)) and not _has_identity(value, taint)

    by_id = False
    tenant_req = False
    scoped = False
    if op in ("read", "update", "delete", "raw"):
        for key, value in slots:
            k = key.strip("'\"$")
            if TENANT_FIELD.match(k) or OWNER_FIELD.match(k):
                continue
            if ID_NAME.match(k) and val_request(value):
                by_id = True
        if not by_id and first_arg and kind in ("model-pos", "sa-get", "get404-pos") and val_request(first_arg):
            by_id = True
    for key, value in written:
        k = key.strip("'\"$")
        if TENANT_FIELD.match(k) and val_request(value):
            tenant_req = True
    if _has_identity(filt, taint):
        scoped = True
    if kind == "django-rel":
        scoped = True
    for key, value in slots:
        k = key.strip("'\"$")
        if (TENANT_FIELD.match(k) or OWNER_FIELD.match(k)) and _tokens(value) & taint.fetched and not val_request(value):
            scoped = True
    if scoped:
        tenant_req = tenant_req and not any(
            (TENANT_FIELD.match(k.strip("'\"$")) and _has_identity(v, taint)) for k, v in written
        )

    raw = op in ("create", "update") and _written_body(written_args, taint)
    unbounded = op == "list" and not _BOUND.search(stmt)
    return DataOp(
        line=line,
        model=model,
        op=op,
        text=re.sub(r"\s+", " ", stmt.strip())[:160],
        by_id=by_id,
        scoped=scoped,
        tenant_from_request=tenant_req and not scoped,
        unbounded=unbounded,
        raw_body=raw,
    )


def _sql_verb(sql: _Sql) -> Tuple[str, Optional[str]]:
    """(operation, table) of a SQL statement."""
    table = _SQL_TABLE.search(sql.text)
    found = _SQL_VERB.match(sql.text)
    verb = {"UPDATE": "update", "DELETE": "delete", "INSERT": "create", "SELECT": "list"}.get(found.group(1).upper() if found else "", "raw")
    if verb == "list" and _SQL_BY_ID.search(sql.text):
        verb = "read"
    return verb, table.group(1) if table else None


def _saves(skel: str, name: str, start: int) -> bool:
    return re.compile(rf"(?<![\w$.]){re.escape(name)}\s*\.\s*save\s*\(").search(skel, start) is not None


def _data_ops_js(code: str, skel: str, lines: lexer.LineIndex, taint: _Taint, id_params: Set[str], line_offset: int) -> List[DataOp]:
    ops: List[DataOp] = []
    seen: Set[int] = set()
    for kind, pat in _JS_PATTERNS:
        for m in pat.finditer(skel):
            if m.start() in seen:
                continue
            end_char = m.end() - 1
            open_idx = end_char
            if skel[open_idx] == "`":
                close = _literal_end(code, open_idx + 1, "`")
                args = [code[open_idx: close + 1]]
                args_spans = []
            else:
                close = lexer.find_matching(skel, open_idx)
                args_spans = lexer.split_args(skel, open_idx, close) if close > 0 else []
                args = [code[a:b] for a, b in args_spans]
            if not 0 <= close < len(skel):
                continue
            final = _extend_chain(skel, close)
            stmt = code[m.start(): final + 1]
            first_arg = args[0] if args_spans else ""
            line = line_offset + lines.line_of(m.start())
            model: Optional[str] = None
            verb = "read"
            sub_kind = kind
            payload = args_spans[1:] if kind in ("model", "repo", "mongodb") else []
            sql = None
            if kind == "prisma":
                model, verb = m.group(1), _OP_MAP.get(m.group(2), "read")
            elif kind == "model":
                if m.group(1) in _NOT_MODELS:
                    continue
                model, verb = m.group(1), _OP_MAP.get(m.group(2), "read")
                if m.group(2) in ("findById", "findByPk", "findByIdAndUpdate", "findByIdAndDelete", "findByIdAndRemove"):
                    sub_kind = "model-pos"
                elif m.group(2) == "update" and len(args) > 1 and re.search(r"\bwhere\b", args[1]):  # Sequelize: update(values, { where })
                    payload = args_spans[:1]
            elif kind == "repo":
                model = re.sub(r"(?i)(repo(sitory)?|manager)$", "", m.group(1)).lstrip("_") or None
                verb = _OP_MAP.get(m.group(2), "read")
                if m.group(2) in ("findOne", "findOneOrFail", "update", "delete", "softDelete") and not first_arg.lstrip().startswith("{"):
                    sub_kind = "model-pos"
            elif kind == "drizzle-query":
                model, verb = m.group(1), "read" if m.group(2) == "findFirst" else "list"
            elif kind == "drizzle":
                v = m.group(1)
                if v.startswith("select"):
                    tm = re.search(r"\.\s*from\s*\(\s*([\w$.]+)\s*\)", stmt)
                    model = tm.group(1) if tm else None
                    verb = "read" if re.search(r"\.where\s*\(", stmt) and re.search(r"\b(?:eq|inArray)\s*\(\s*[\w$.]+\.\s*id\b", stmt) else "list"
                else:
                    model = first_arg.strip() or None
                    verb = {"update": "update", "delete": "delete", "insert": "create"}[v]
            elif kind == "supabase":
                tm = re.match(r"\s*['\"]([\w.]+)['\"]", first_arg)
                if not tm:
                    continue
                model = tm.group(1)
                chain = stmt[close - m.start():]
                if re.search(r"\.\s*delete\s*\(", chain):
                    verb = "delete"
                elif re.search(r"\.\s*(?:update|upsert)\s*\(", chain):
                    verb = "update"
                elif re.search(r"\.\s*insert\s*\(", chain):
                    verb = "create"
                elif _READ_SUFFIX.search(chain) or re.search(r"\.\s*(?:single|maybeSingle)\s*\(", chain):
                    verb = "read"
                else:
                    verb = "list"
            elif kind == "knex":
                name = re.fullmatch(r"\s*['\"`]([\w.]+)(?:\s+as\s+\w+)?['\"`]\s*", first_arg)
                if not name:
                    continue
                model = name.group(1)
                chain = stmt
                if re.search(r"\.\s*(?:del|delete)\s*\(", chain):
                    verb = "delete"
                elif re.search(r"\.\s*update\s*\(", chain):
                    verb = "update"
                elif re.search(r"\.\s*insert\s*\(", chain):
                    verb = "create"
                elif re.search(r"\.\s*first\s*\(", chain):
                    verb = "read"
                else:
                    verb = "list"
            elif kind == "mongodb":
                model, verb = code[m.start(1): m.end(1)], _OP_MAP.get(m.group(2), "create")
            elif kind == "kysely":
                model = first_arg.strip(" '\"`") or None
                verb = {"updateTable": "update", "deleteFrom": "delete", "insertInto": "create"}.get(m.group(1), "list")
                if verb == "list" and re.search(r"\.\s*executeTakeFirst\w*\s*\(", stmt):
                    verb = "read"
            elif kind == "record":
                bound = re.search(r"([A-Za-z_$][\w$]*)\s*(?::[^=;\n]{1,80})?=\s*$", skel[max(0, m.start() - 120): m.start()])
                saved = re.match(r"\s*\.\s*save\s*\(", skel[close + 1: close + 40]) or (
                    bound and _saves(skel, bound.group(1), close))
                if m.group(1) in _NOT_MODELS or not saved:
                    continue
                model, verb = m.group(1), "create"
            elif kind == "assign":
                target = first_arg.strip()
                if target not in taint.fetched or not _saves(skel, target, close):
                    continue
                read = re.search(rf"(?<![\w$.]){re.escape(target)}\s*=\s*(?:await\s+)?(?:\w+\s*\.\s*)?([A-Z][\w$]*)\s*\.", skel[:m.start()])
                model, verb, payload = read.group(1) if read else None, "update", args_spans[1:]
            elif kind == "sql":
                sql = _sql_call(code, skel, m.start(), args, "javascript")
                if sql is None:
                    continue
                verb, model = _sql_verb(sql)
            filt = _filter_text(code, skel, m.start(), close, final, payload)
            op = _classify_op(sub_kind, verb, stmt, model, first_arg, "javascript", taint, line, id_params, filt, sql,
                              _written_args(code, skel, args_spans, payload, close, verb))
            if op and op.op != "count":
                ops.append(op)
                seen.add(m.start())
    ops.sort(key=lambda o: o.line)
    return _dedupe_ops(ops)


def _dedupe_ops(ops: List[DataOp]) -> List[DataOp]:
    out: List[DataOp] = []
    seen = set()
    for op in ops:
        key = (op.line, op.model, op.op)
        if key in seen:
            continue
        seen.add(key)
        out.append(op)
    return out


_ONE_ROW = r"(?:scalars\s*\(\s*\)\s*\.\s*)?(?:scalar_one_or_none|scalar_one|scalar|one_or_none|one|first|fetchone)\s*\("
_MANY_ROWS = r"(?:scalars\s*\(\s*\)\s*\.\s*)?(?:all|fetchall|fetchmany|partitions|unique|mappings)\s*\("
_PY_FILTER = re.compile(r"\.\s*(filter_by|filter|where)\s*\(")
_ASSIGNS_PY = re.compile(r"(?:^|\n)[ \t]*(\w+)[ \t]*(?::[^=\n]+)?=(?!=)\s*(?:await\s+)?(?:[\w.]*\s*\(\s*){0,6}$")


def _by_primary_key(code: str, skel: str, start: int, final: int) -> bool:
    """Whether a query's filter fixes the primary key."""
    for m in _PY_FILTER.finditer(skel, start, final + 1):
        close = lexer.find_matching(skel, m.end() - 1)
        key = r"(?:id|pk)\s*=(?!=)" if m.group(1) == "filter_by" else r"[\w.]+\.\s*(?:id|pk)\s*==\s*(?![A-Z]\w*\s*\.)"
        if any(re.match(key, code[a:b]) for a, b in (lexer.split_args(skel, m.end() - 1, close) if close > 0 else [])):
            return True
    return False


def _takes_one_row(code: str, start: int, final: int, depth: int = 0) -> bool:
    """Whether the variable that holds a query, or its result, is only used to take a single row."""
    assigned = _ASSIGNS_PY.search(code[max(0, start - 200): start])
    if not assigned or depth > 2:
        return False
    var = assigned.group(1)
    reassigned = re.compile(rf"(?m)^[ \t]*{var}[ \t]*=(?!=)(?!\s*{var}\b)").search(code, final)
    used = code[final: reassigned.start() if reassigned else len(code)]
    if re.search(rf"\b{var}\s*\.\s*{_MANY_ROWS}|\bin\s+{var}\b|\bexecute\s*\(\s*{var}\s*\)[\s)]*\.\s*{_MANY_ROWS}|\bscalars\s*\(\s*{var}\b", used):
        return False
    if re.search(rf"\b{var}\s*\.\s*{_ONE_ROW}|\b(?:scalar|scalar_one|scalar_one_or_none|get_one)\s*\(\s*{var}\s*\)"
                 rf"|\bexecute\s*\(\s*{var}\s*\)[\s)]*\.\s*{_ONE_ROW}", used):
        return True
    run = re.search(rf"(?m)^[ \t]*\w+[ \t]*=\s*(?:await\s+)?[\w.]*\bexecute\s*\(\s*({var})\s*\)", used)
    return bool(run) and _takes_one_row(code, final + run.start(1), final + run.end(), depth + 1)


def _data_ops_py(code: str, skel: str, lines: lexer.LineIndex, taint: _Taint, id_params: Set[str], line_offset: int) -> List[DataOp]:
    ops: List[DataOp] = []
    claimed: List[Tuple[int, int]] = []
    for kind, pat in _PY_PATTERNS:
        for m in pat.finditer(skel):
            if any(a <= m.start() < b for a, b in claimed):
                continue
            open_idx = skel.find("(", m.start())
            if open_idx < 0:
                continue
            close = lexer.find_matching(skel, open_idx)
            if close < 0:
                continue
            final = _extend_chain(skel, close)
            stmt = code[m.start(): final + 1]
            spans = lexer.split_args(skel, open_idx, close)
            args = [code[a:b] for a, b in spans]
            payload = spans[1:] if kind == "mongo" else []
            sql = None
            line = line_offset + lines.line_of(m.start())
            model: Optional[str] = None
            verb = "read"
            sub = kind
            first_arg = ""
            caller = ""
            if kind == "sa-get":
                model, verb, sub = m.group(1), "read", "sa-get"
                first_arg = args[1] if len(args) > 1 else ""
            elif kind == "sa-query":
                model = m.group(1)
                chain = stmt
                if re.search(r"\.\s*delete\s*\(", chain):
                    verb = "delete"
                elif re.search(r"\.\s*update\s*\(", chain):
                    verb = "update"
                elif re.search(r"\.\s*get\s*\(", chain):
                    verb, sub = "read", "sa-get"
                    gm = re.search(r"\.\s*get\s*\(\s*([^)]+)\)", chain)
                    first_arg = gm.group(1) if gm else ""
                elif _LIST_SUFFIX.search(chain):
                    verb = "list"
                elif _READ_SUFFIX.search(chain) or _by_primary_key(code, skel, m.start(), final) or _takes_one_row(code, m.start(), final):
                    verb = "read"
                else:
                    verb = "list"
            elif kind == "sa-select":
                v, model = m.group(1), m.group(2)
                ctx_end = code.find("\n", final)
                tail = code[final: ctx_end if ctx_end > 0 else len(code)]
                if v == "select":
                    # The wrapping call may sit on the line above: `db.paginate(\n    db.select(...)`.
                    caller = code[max(0, m.start() - 200): m.start()]
                    single = re.search(r"\b(?:scalar|scalar_one|scalar_one_or_none|get_one|first|first_or_404|one_or_404)\s*\(\s*$", caller)
                    verb = "read" if (single or _READ_SUFFIX.search(stmt + tail) or re.search(r"scalar_one|\.first\(", stmt + tail)) else "list"
                    if verb == "list" and (re.search(r"\.\s*id\s*==", stmt) or _by_primary_key(code, skel, m.start(), final)
                                           or _takes_one_row(code, m.start(), final)):
                        verb = "read"
                else:
                    verb = {"update": "update", "delete": "delete", "insert": "create"}[v]
            elif kind == "fsa-query":
                model, method = m.group(1), m.group(2)
                chain = stmt[m.end() - m.start() - 1:]
                if method in ("get", "get_or_404"):
                    verb, sub = "read", "model-pos"
                    first_arg = args[0] if args else ""
                elif re.search(r"\.\s*delete\s*\(", chain):
                    verb = "delete"
                elif re.search(r"\.\s*update\s*\(", chain):
                    verb = "update"
                elif re.search(r"\.\s*count\s*\(", chain):
                    verb = "count"
                elif method in ("first", "first_or_404", "one", "one_or_none", "one_or_404") or _READ_SUFFIX.search(chain):
                    verb = "read"
                else:
                    verb = "list"
            elif kind == "django":
                model = m.group(1)
                method = m.group(2)
                chain = stmt
                verb = _PY_DJANGO_OPS.get(method, "list")
                payload = spans if method == "update" else []
                if re.search(r"\.\s*delete\s*\(", chain[len(m.group(0)):]):
                    verb = "delete"
                elif re.search(r"\.\s*update\s*\(", chain[len(m.group(0)):]):
                    verb = "update"
                elif verb == "list" and re.search(r"\.\s*(?:get|first|last|latest|earliest)\s*\(", chain[len(m.group(0)):]):
                    verb = "read"
            elif kind == "django-rel":
                model = m.group(2)
                verb = {"get": "read", "filter": "list", "all": "list", "create": "create"}[m.group(3)]
            elif kind == "get404":
                model = m.group(2)
                verb = "read" if m.group(1) == "get_object_or_404" else "list"
            elif kind == "mongo":
                model = m.group(1) or code[m.start(2): m.end(2)]
                verb = _PY_MONGO_OPS[m.group(3)]
            elif kind == "sql":
                sql = _sql_call(code, skel, m.start(), args, "python")
                if sql is None:
                    continue
                verb, model = _sql_verb(sql)
            elif kind == "ctor":
                if m.group(1) in _NOT_MODELS or not re.search(r"\*\*", stmt):
                    continue
                model, verb = m.group(1), "create"
            elif kind == "orm-model":
                if m.group(1) in _NOT_MODELS:
                    continue
                method = m.group(2)
                if method in ("get", "get_or_none") and not re.search(r"\b(?:id|pk)\s*=", stmt):
                    continue
                model = m.group(1)
                verb = {"get_or_none": "read", "get": "read", "filter": "list", "find_one": "read", "create": "create",
                        "update_from_dict": "update"}[method]
            elif kind == "setattr":
                target, key = m.group(1), m.group(2)
                loop = re.search(rf"for\s+{key}\s*(?:,\s*\w+)?\s+in\s+([^:]+):", code)
                if not loop:
                    continue
                source = loop.group(1)
                allowlisted = re.search(r"^\s*[\(\[{]\s*['\"]", source) or re.search(r"(?i)allow|fields|permitted|editable|ALLOWED", source)
                raw_src = _whole_body(re.sub(r"\.\s*items\s*\(\s*\)\s*$", "", source), taint) and not allowlisted
                if not raw_src:
                    continue
                ops.append(DataOp(line=line, model=target, op="update", text=stmt.strip()[:160], raw_body=True))
                continue
            elif kind == "dict-update":
                if _written_body(args, taint):
                    ops.append(DataOp(line=line, model=m.group(1), op="update", text=stmt.strip()[:160], raw_body=True))
                continue
            if kind == "get404" and not first_arg:
                pos = [a for a in args[1:] if "=" not in a]
                first_arg = pos[0] if pos else ""
                sub = "get404-pos"
            filt = _filter_text(code, skel, m.start(), close, final, payload)
            op = _classify_op(sub, verb, stmt, model, first_arg, "python", taint, line, id_params, filt, sql,
                              _written_args(code, skel, spans, payload, close, verb))
            if op and op.op != "count":
                if op.unbounded and re.search(r"\bpaginate\s*\(\s*$", caller):
                    op.unbounded = False
                if op.unbounded:
                    line_start = code.rfind("\n", 0, m.start()) + 1
                    am = re.match(r"\s*(\w+)\s*=", code[line_start: m.start() + 1])
                    var = am.group(1) if am else ""
                    if am and re.search(rf"\b{var}\b[^\n]*\.\s*(?:limit|offset|paginate|slice)\s*\(|\b{var}\s*\[\s*\w*\s*:"
                                        rf"|\bpaginate\s*\(\s*{var}\b", code[final:]):
                        op.unbounded = False
                ops.append(op)
                claimed.append((m.start(), final + 1))
    ops.sort(key=lambda o: o.line)
    return _dedupe_ops(ops)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def _hit(code: str, lines: lexer.LineIndex, offset: int, line_offset: int) -> Hit:
    ln = lines.line_of(offset)
    start = lines.line_start(ln)
    end = code.find("\n", start)
    text = code[start: end if end >= 0 else len(code)].strip()
    return Hit(line=line_offset + ln, text=text[:200])


_READS_CREDENTIALS = re.compile(
    r"(?i)(?:headers?\s*(?:\.\s*get\s*\(|\[|\.)|\.\s*(?:get|header)\s*\()\s*['\"]?(?:authorization|x-api-key|api-key|x-auth|x-(?![\w-]*(?:csrf|xsrf|idempot|captcha))[\w-]*(?:token|secret|key))")
_READS_COOKIES = re.compile(r"\bcookies\b\s*(?:\(\s*\)\s*\)?\s*)?[?!]?\s*(?:\.|\[)|\.\s*cookie\s*\(|\bgetCookie\s*\(")
_SECRET_VALUE = re.compile(r"\b(?:process\s*\.\s*env|env|config|settings)\s*\.\s*\w*(?i:key|secret|token|password)\w*")
# What is done to a credential on the way to a check.
_HANDLING = {
    "get", "header", "headers", "cookie", "cookies", "split", "slice", "replace", "trim", "substring", "substr", "tostring", "string", "match", "at", "pop", "from",
    "startswith", "endswith", "tolowercase", "lower", "strip", "removeprefix", "partition", "boolean", "bool", "str", "test", "parse", "decode", "atob", "getcookie", "log", "isarray"}
_TRIVIAL = re.compile(r"(?i)\s*(?:['\"`]\s*(?:bearer|basic|string|undefined)?\s*['\"`]|null|none|undefined|true|false|\d+)\s*[);]*\s*$")
_REFUSES = re.compile(r"\b(?:401|403)\b|(?i:unauthori[sz]ed|unauthenticated|forbidden|invalid (?:api )?(?:key|token|session|credential))|redirect\s*\(.*(?i:login|sign-?in)")
_PASS_THROUGH = re.compile(
    r"\bif\s*\(\s*!\s*[\w$.?!\[\]'\"]*(?i:token|session|jwt|auth|cookie|user)[\w$.?!\[\]'\"]*\s*\)\s*\{?\s*(?:return\s+)?next\s*\(\s*\)")
_RAISING_CALL = re.compile(
    r"(?:^|\.)(?:jwtVerify|verifyIdToken|verify_id_token|verify_jwt_in_request|getUserOrThrow|withApiAuthRequired)$|"
    r"^(?:jwt|jsonwebtoken|JWT|jose)\.verify$|^auth(?:\(\))?\.protect$"
    # Better Auth's server API runs these endpoints behind its session middleware: without a session they throw 401.
    r"|(?:^|\.)api\.(?:setPassword|changePassword|changeEmail|updateUser|deleteUser|listSessions|revokeSessions?|"
    r"revokeOtherSessions|linkSocial|unlinkAccount|listUserAccounts)$")
# These need a session only when they are given the request's headers. Without them they act for the server, on the user in the body.
_RAISES_WITH_HEADERS = re.compile(
    r"(?:^|\.)auth\.api\.(?:createOrganization|updateOrganization|deleteOrganization|inviteMember|removeMember|"
    r"updateMemberRole|setActiveOrganization|hasPermission|userHasPermission)$")
_CALLEE = re.compile(r"(?<![\w$.])((?:[A-Za-z_$][\w$]*(?:\s*\(\s*\))?\s*[?!]?\s*\.\s*){0,5}[A-Za-z_$][\w$]*)\s*\(")


_CLAUSE = re.compile(r"&&|\|\||[;{}]|=>|(?<!\?)\?(?![.?])|(?<![=!<>])=(?![=>])|\b(?:if|elif|and|or|return|assert)\b")


def _clauses(text: str, start: int, end: int) -> Tuple[str, str]:
    """What is compared on each side of the operator at ``start:end``."""
    return _CLAUSE.split(text[:start])[-1], _CLAUSE.split(text[end:])[0]


def _sends_credential(text: str, taint: "_Taint") -> bool:
    return bool(_READS_CREDENTIALS.search(text) or _tokens(text) & taint.credentials)


def _sends_cookie(text: str, taint: "_Taint") -> bool:
    return bool(_READS_COOKIES.search(text) or _tokens(text) & taint.cookies)


def _credential_tests(expr: str, taint: "_Taint") -> Set[str]:
    """How ``expr`` tests what the caller sent: ``refuses`` when it holds without a valid credential, ``accepts`` when it
    holds with one, and ``refuses cookie`` or ``accepts cookie`` when a cookie, which may hold anything, is looked up.

    Reading a credential, or testing its form (`startsWith('Bearer ')`), says nothing about whether it is valid.
    """
    found: Set[str] = set()
    for m in re.finditer(r"([=!])==?", expr):
        left, right = _clauses(expr, m.start(), m.end())
        for own, other in ((left, right), (right, left)):
            secret = _SECRET_VALUE.search(other) and (REQUEST_SOURCE_JS.search(own) or _sends_cookie(own, taint))
            # The caller chooses both sides of `req.headers['x-api-key'] !== req.query.key`, so it tests nothing.
            sent = _sends_credential(other, taint) or _sends_cookie(other, taint) or _has_request(other, "javascript", taint)
            if (secret or _sends_credential(own, taint)) and not (sent or _TRIVIAL.match(other) or re.search(r"\btypeof\b|\.\s*length\b", own)):
                found.add("refuses" if m.group(1) == "!" else "accepts")
    skel = lexer.skeleton_js(expr)
    for m in _CALLEE.finditer(skel):
        close = lexer.find_matching(skel, m.end() - 1)
        args = expr[m.end(): close if close > 0 else len(expr)]
        if m.group(1).rsplit(".", 1)[-1].strip().lower() in _HANDLING or not (_sends_credential(args, taint) or _sends_cookie(args, taint)):
            continue
        test = "refuses" if re.search(r"(?:!|\bnot\b)\s*\(?\s*(?:await\s+)?$", skel[:m.start()]) else "accepts"
        found.add(test if _sends_credential(args, taint) else f"{test} cookie")
    return found


_CARRIES_ON = re.compile(r"(?<![\w$.])(?:next|done)\s*\(\s*\)")


def _passes_on(skel: str) -> bool:
    """Whether a branch, given as a skeleton, hands the request on and nothing in it ends the request."""
    if not _CARRIES_ON.search(skel):
        return False
    rest = re.sub(r"\breturn\s+(?:await\s+)?" + _CARRIES_ON.pattern, " ", skel)
    return not (_REJECT.search(rest) or _ENDS_REQUEST.search(rest) or re.search(r"\breturn\s+[^;}\s]", rest))


def _ternaries(skel: str) -> Iterator[Tuple[int, int, int, int, bool]]:
    """``caller ? next() : refuse``: (start, end) of the condition and of the refusal, and whether the condition holds for those who pass."""
    for m in re.finditer(r"\?\s*(?:await\s+)?" + _CARRIES_ON.pattern + r"\s*:\s*", skel):
        yield _clause_start(skel, m.start()), m.start(), m.end(), _clause_end(skel, m.end()), True
    for m in re.finditer(r":\s*(?:await\s+)?" + _CARRIES_ON.pattern, skel):
        asks = skel.rfind("?", max(0, m.start() - 400), m.start())
        while asks > 0 and (skel[asks + 1: asks + 2] in (".", "?") or skel[asks - 1] == "?"):
            asks = skel.rfind("?", max(0, m.start() - 400), asks)
        if asks > 0:
            yield _clause_start(skel, asks), asks, asks + 1, m.start(), False


def _clause_start(skel: str, at: int) -> int:
    """Start of the expression that ends at ``at``."""
    depth = 0
    for k in range(at - 1, -1, -1):
        depth += (skel[k] in ")]") - (skel[k] in "([")
        if depth < 0 or (depth == 0 and (skel[k] in "{};" or skel[k - 1: k + 1] == "=>" or re.compile(r"\breturn$").search(skel, max(0, k - 6), k + 1))):
            return k + 1
    return 0


def _clause_end(skel: str, at: int) -> int:
    while at < len(skel) and skel[at] not in ")};\n":
        close = lexer.find_matching(skel, at)
        at = max(close, at) + 1
    return at


_VALUE_WINDOW = 8000


def _value_of(code: str, skel: str, name: str, before: int, window: int = _VALUE_WINDOW) -> str:
    """The expression last assigned to ``name``, on its own or in a destructuring pattern, before ``before``; "" when there is none."""
    return next(iter(_values_of(code, skel, name, before, window)[-1:]), "")


def _values_of(code: str, skel: str, name: str, before: int, window: int = _VALUE_WINDOW) -> List[str]:
    """The expressions assigned to ``name`` before ``before``, in order."""
    token = rf"(?<![\w$.]){re.escape(name)}(?![\w$])"
    floor = max(0, before - window)
    code, skel, before = code[floor:before], skel[floor:before], before - floor
    values = []
    for found in re.finditer(rf"(?:{token}|\{{[^{{}}=;]{{0,500}}{token}[^{{}}=;]{{0,500}}\}})\s*(?::[^=;\n]{{1,200}})?=(?![=>])\s*", skel):
        at = found.end()
        while at < before and skel[at] != ";" and not (skel[at] == "\n" and not re.compile(r"\s*[.?:&|+)]").match(skel, at)):
            close = lexer.find_matching(skel, at)
            at = max(close, at) + 1
        values.append(code[found.end(): at])
    return values


_CLIENT_SENT = re.compile(r"\b(?:input|rawInput|getRawInput|headers|cookies?|searchParams|nextUrl|url|query|body|params|connectionParams)\b")
_LOOKS_UP = re.compile(r"(?<!\])\.\s*(?:find\w*|select\w*|query\w*)\s*[.(]")
# What a row of a query can do without: what is loaded with it, its order, and conditions of which another one may hold instead.
_NOT_REQUIRED = ("include", "select", "columns", "with", "orderBy", "OR", "or", "NOT", "not", "nor", "none", "every", "isNot")
_CONDITIONS = re.compile(r"\bwhere\s*:\s*")
_ALTERNATIVES = re.compile(r"\b(?:or|orWhere|not|whereNot)\s*\(")
_ONE_CALL = re.compile(r"[\w$.\s]+\(")
_OR_ELSE = re.compile(r"\?\?|\|\||\?(?!\.)|:")
_MAX_FOLLOWED_NAMES = 50


def _choices(text: str, skel: str) -> List[str]:
    """The operands of ``a ?? b``, ``a || b``, and ``test ? a : b``, outside brackets; the text itself when there is no choice."""
    out, start, at = [], 0, 0
    while at < len(skel):
        if skel[at] in "([{":
            at = max(at, lexer.find_matching(skel, at)) + 1
            continue
        operator = _OR_ELSE.match(skel, at)
        if operator:
            out.append(text[start:at])
            start = operator.end()
        at = operator.end() if operator else at + 1
    return [*out, text[start:]]


def who_chose(code: str, skel: str, expr: str, before: int, taint: Optional["_Taint"] = None) -> str:
    """Who a value in JavaScript comes from: ``caller`` for the session or a record found by it, ``client`` for what the
    request holds, "" when neither is known. ``taint`` tells what the parameters of the function are."""
    known: Dict[str, Set[str]] = {}
    following: List[str] = []

    def of_name(name: str) -> Set[str]:
        if name not in known:
            if len(following) >= _MAX_FOLLOWED_NAMES:
                return {""}
            following.append(name)
            known[name] = set()
            values = _values_of(code, skel, name, before)
            for value in values:
                known[name] |= origins(value)
            if taint and not values:
                known[name] |= {who for who, names in (("client", taint.request), ("caller", taint.identity)) if name in names}
            following.pop()
        return known[name]

    def origins(text: str) -> Set[str]:
        whole, shape = text, lexer.skeleton_js(text)
        choices = _choices(text, shape)
        if len(choices) > 1:
            return set().union(*map(origins, choices))
        out: Set[str] = set()
        for pattern in (AUTHN_CALL, IDENTITY_TOKEN):
            for m in pattern.finditer(text):
                close = lexer.find_matching(shape, m.end() - 1) if shape[m.end() - 1] == "(" else m.end() - 1
                out.add("caller")
                text = text[: m.start()] + " " * (close + 1 - m.start()) + text[close + 1:] if close > 0 else text
        if _CLIENT_SENT.search(text) or REQUEST_SOURCE_JS.search(text):
            out.add("client")
        for name in _tokens(text):
            out |= of_name(name)
        if out == {"caller", "client"}:
            # A record that has to match the caller is theirs. What another function makes of both isn't known.
            called = _ONE_CALL.match(shape)
            if _LOOKS_UP.search(shape):
                return {"caller"} if has_to_match_caller(whole) else {"client"}
            return {""} if called and lexer.find_matching(shape, called.end() - 1) == len(shape.rstrip()) - 1 else {"client"}
        return out

    def has_to_match_caller(query: str) -> bool:
        required = _strip_sections(query, _NOT_REQUIRED, "javascript")
        shape = lexer.skeleton_js(required)
        conditions = []
        for m in _CONDITIONS.finditer(shape):
            around = lexer.openers(shape, m.start(), 1)
            parts = lexer.split_args(shape, around[0], lexer.find_matching(shape, around[0])) if around else []
            conditions += [required[m.end():b] for a, b in parts if a <= m.start() < b]
        if conditions:  # what stands beside them, such as `log: user.id`, matches nothing
            required = "\n".join(conditions)
            shape = lexer.skeleton_js(required)
        for m in _ALTERNATIVES.finditer(shape):
            stop = max(m.end(), lexer.find_matching(shape, m.end() - 1))
            required = required[:m.start()] + " " * (stop - m.start()) + required[stop:]
        return bool(AUTHN_CALL.search(required) or IDENTITY_TOKEN.search(required)
                    or any("caller" in of_name(name) for name in _tokens(required)))

    found = origins(expr)
    return next((who for who in ("client", "", "caller") if who in found), "")


def _is_a_record(code: str, skel: str, name: str, taint: "_Taint", is_py: bool) -> bool:
    """Whether a local named like a login is a record found by a value from the request, such as a chat session."""
    value = _value_of(code, skel, name, len(code), len(code))
    if not value or name in taint.vouched | taint.credentials | taint.cookies:
        return False
    return bool(_FETCH.search(value) or re.search(r"\b(?:params|query|body|input)\b" if not is_py else r"\bpath_params\b", value)
                or _tokens(value) & taint.request)


def _conditions(code: str, skel: str, is_py: bool) -> Iterator[Tuple[int, int, int, int]]:
    """``(start, end, then, then_end)`` offsets of each ``if`` condition and of what runs when it holds."""
    if not is_py:
        for m in re.finditer(r"\bif\s*\(", skel):
            close = lexer.find_matching(skel, m.end() - 1)
            if close < 0:
                continue
            then = close + 1
            while then < len(skel) and skel[then].isspace():
                then += 1
            if skel[then: then + 1] == "{":
                then_end = lexer.find_matching(skel, then)
            else:
                stop = re.compile(r"[;\n]").search(skel, then)
                then_end = stop.start() if stop else len(skel)
            yield m.end(), close, then, then_end if then_end > 0 else len(skel)
        return
    for m in re.finditer(r"^([ \t]*)(?:el)?if\b", skel, re.M):
        at = m.end()
        while at < len(skel) and skel[at] not in ":\n":
            close = lexer.find_matching(skel, at) if skel[at] in "([{" else at
            at = max(close, at) + 1
        if skel[at: at + 1] != ":":
            continue
        line_end = skel.find("\n", at)
        line_end = len(skel) if line_end < 0 else line_end
        then_end = line_end
        if not skel[at + 1: line_end].strip():
            for block in re.compile(r"\n([ \t]*)(?=\S)").finditer(skel, line_end):
                if len(block.group(1)) <= len(m.group(1)):
                    break
                then_end = skel.find("\n", block.end())
                then_end = len(skel) if then_end < 0 else then_end
        yield m.end(), at, at + 1, then_end


def _authn_hits(code: str, skel: str, conditions: Sequence[Tuple[int, int, int, int]], taint: "_Taint", is_py: bool,
                helper: bool, by_value: bool) -> Iterator[int]:
    """Offsets where a request without a caller is turned away."""
    for m in _CALLEE.finditer(skel):
        callee = re.sub(r"\s+|[?!]", "", m.group(1))
        words = name_words(callee.rsplit(".", 1)[-1])
        raising = _RAISING_CALL.search(callee) or (is_py and callee in ("jwt.decode", "jose.jwt.decode")) or (
            classify_name(callee.rsplit(".", 1)[-1]) == "authn" and set(words) & (_REQUIRE_WORDS | _VERIFY_WORDS)
            and not set(words) & {"is", "has"})
        if not raising and not is_py and _RAISES_WITH_HEADERS.search(callee):
            close = lexer.find_matching(skel, m.end() - 1)
            given = dict(_parts_of(code[m.end(): close]))
            raising = "headers" in given and given.get("asResponse") != "true" and (
                _WAITED_FOR.search(skel[max(0, m.start() - 400):m.start()]) is not None and not _catches(skel, close))
        if not raising and not is_py and callee.rsplit(".", 1)[-1] == "withAuth":
            close = lexer.find_matching(skel, m.end() - 1)
            if close > m.end() - 1 and re.search(r"\bensureSignedIn\s*:\s*true\b", code[m.end() - 1: close + 1]):
                raising = True
        if raising and not _swallowed(code, skel, m.start(), is_py):
            yield m.start()
    forbids = bool(FORBID.search(code))
    known = taint.identity | {"session"}
    if _is_a_record(code, skel, "session", taint, is_py):
        known -= {"session"}
    for start, end, then, then_end in conditions:
        cond = code[start:end]
        if skel[start:end].strip() == "":
            continue
        tests = set() if is_py else _credential_tests(cond, taint)  # extract_py runs Python checks without a credential
        test = "negative" if "refuses" in tests else _identity_test(cond, skel[start:end], known, is_py) or ("positive" if "accepts" in tests else None)
        outcome = code[then:then_end]
        if test != "negative" and _REFUSES.search(outcome) and not re.search(r"\.\s*(?:ok|status|statusCode)\b(?!\s*\()", cond) and (
                "refuses cookie" in tests or _identity_test(cond, skel[start:end], known | taint.vouched, is_py) == "negative"):
            test = "negative"
        if test == "negative":
            if by_value:
                rejects = _ENDS_REQUEST.search(outcome) or _REFUSAL_VALUE.search(outcome)
            elif helper and not is_py:
                rejects = _ENDS_REQUEST.search(outcome)  # what a helper returns, its caller may ignore
            else:
                rejects = _REJECT.search(outcome) or (not helper and _LEAVES.search(outcome))
            if rejects and not (not is_py and _passes_on(skel[then:then_end])):
                yield start
        elif test == "positive" and forbids and (not helper or is_py or _ENDS_REQUEST.search(code)):
            yield start
    for start, end, then, then_end, admits in () if is_py else _ternaries(skel):
        test = _identity_test(code[start:end], skel[start:end], known, is_py)
        if test == ("positive" if admits else "negative") and (_REFUSES.search(code[then:then_end]) or re.search(r"\bredirect\s*\(", skel[then:then_end])):
            yield start


_NEGATIONS_JS = re.compile(r"!(?!=)\s*\(?\s*(?:await\s+)?([\w$.?!]+)|([\w$.?!]+)\s*={2,3}\s*(?:null|undefined|false)\b")
_NEGATIONS_PY = re.compile(r"\bnot\s+(?:in\s+)?([\w.]+)|(?<![\w.])([\w.]+)(?:\s+is\s+None\b|\s*==\s*None\b)")


def _identity_test(cond: str, skel: str, known: Set[str], is_py: bool) -> Optional[str]:
    """``negative`` when the condition holds without a caller, ``positive`` when it holds with one."""
    def about_caller(text: str) -> bool:
        return bool(IDENTITY_TOKEN.search(text) or _tokens(text) & known or re.search(r"isAuthenticated|is_authenticated", text))

    looks_up = AUTHN_CALL.search(skel)
    for m in (_NEGATIONS_PY if is_py else _NEGATIONS_JS).finditer(skel):
        expr = next(g for g in m.groups() if g is not None)
        if about_caller(expr) or (looks_up and m.start() <= looks_up.start() <= m.end()):
            return "negative"
    if about_caller(cond) or looks_up:
        return "positive"
    return None


# A promise that nobody waits for rejects nothing, and `Promise.allSettled` keeps the failure to itself.
_WAITED_FOR = re.compile(r"(?:\bawait|\breturn|=>)\s*(?:Promise\s*\.\s*all\s*\(\s*\[[^\]]*)?\Z")
_SETTLED_BY = re.compile(r"\s*\.\s*(then|catch|finally)\s*\(")


def _catches(skel: str, close: int) -> bool:
    """Whether ``.catch(...)`` or ``.then(..., ...)`` follows the call that ends at ``close``, and throws nothing itself."""
    link = _SETTLED_BY.match(skel, close + 1)
    while link:
        close = lexer.find_matching(skel, link.end() - 1)
        handlers = lexer.split_args(skel, link.end() - 1, close) if close > 0 else []
        failed = handlers[1:] if link.group(1) == "then" else handlers if link.group(1) == "catch" else []
        if failed and not any(re.search(r"\bthrow\b", skel[a:b]) for a, b in failed):
            return True
        link = _SETTLED_BY.match(skel, close + 1) if close > 0 else None
    return False


@lru_cache(maxsize=16)
def _try_blocks(skel: str) -> List[Tuple[int, int]]:
    """Where each ``try`` block opens and closes, an inner one after the one around it."""
    opens = (m.end() - 1 for m in re.finditer(r"\btry\s*\{", skel))
    return [(at, lexer.find_matching(skel, at)) for at in opens]


def _swallowed(code: str, skel: str, offset: int, is_py: bool) -> bool:
    """Whether the call at ``offset`` sits in a ``try`` whose handler carries on, so that its failure rejects nothing."""
    if is_py:
        handler = _py_handler(code, offset)
        return handler is not None and not (_REJECT.search(handler) or re.search(r"\b(?:return|raise|continue|break)\b", handler))
    enclosing = next((span for span in reversed(_try_blocks(skel)) if span[0] < offset < span[1]), None)
    if enclosing is None:
        return False
    try_open, close = enclosing
    catch = re.compile(r"\s*catch\s*(?:\([^)]*\)\s*)?\{").match(skel, close + 1)
    if catch:
        handler_end = max(catch.end(), lexer.find_matching(skel, catch.end() - 1))
        handler = code[catch.end(): handler_end]
        if not _passes_on(skel[catch.end(): handler_end]) and (_REJECT.search(handler) or _LEAVES.search(handler)):
            return False
        return not _fails_closed(skel, try_open, offset, close, catch.end(), handler_end)
    return False


_GRANTS = re.compile(r"\breturn\s+(?!false\b|null\b|undefined\b|;|\})|\bnext\s*\(|=\s*true\b")
_REFUSES_LAST = re.compile(r"\s*(?:return\s+false\b|throw\b)")


def _last_stmt_start(tail: str) -> int:
    """Start index of the final statement in ``tail``, handling multi-line calls like ``throw new Error(\\n...\\n);``."""
    i = len(tail) - 1
    while i >= 0 and tail[i] in " \t\r\n;":
        i -= 1
    depth = 0
    while i >= 0:
        ch = tail[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth == 0:
                return i + 1
            depth -= 1
        elif depth == 0 and ch == ";":
            return i + 1
        elif depth == 0 and ch == "\n":
            rest = tail[i + 1:].lstrip()
            if re.match(r"(?:return|throw)\b", rest):
                return i + 1
        i -= 1
    return 0


def _fails_closed(skel: str, try_open: int, offset: int, try_close: int, handler_start: int, handler_end: int) -> bool:
    """A handler that grants nothing, in a function whose last statement refuses, leaves the caller refused when the
    check throws: `try { req.user = verify(t); return true } catch {} return false`. The success path has to be
    visible in the ``try`` (on or after the check), and a flag it sets must not start out true."""
    if _GRANTS.search(skel, handler_start, handler_end):
        return False
    line_start = max(try_open + 1, skel.rfind("\n", 0, offset) + 1)
    own_prefix = skel[line_start:offset]
    nl = skel.find("\n", offset, try_close)
    after_check = skel[nl + 1:try_close] if nl >= 0 else ""
    flags = set(re.findall(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=(?!=)", after_check))
    if not re.search(r"\b(?:const|let|var)\b", own_prefix):
        own_lhs = re.search(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=(?!=)\s*(?:await\s+)?$", own_prefix)
        if own_lhs:
            flags.add(own_lhs.group(1))
    returns_in_try = bool(re.search(r"\breturn\b", own_prefix) or re.search(r"\breturn\b", after_check))
    if not (flags or returns_in_try):
        return False
    before = skel[:try_open]
    prior_tries = [(tm.end() - 1, lexer.find_matching(skel, tm.end() - 1)) for tm in re.finditer(r"\btry\s*\{", before)]
    for n in flags:
        for am in re.finditer(rf"(?<![\w$.]){re.escape(n)}\s*(?::[^=\n]+)?=(?![=>])\s*([^\n;]+)", before):
            rhs = am.group(1).strip()
            if re.match(r"(?:false|null|undefined|0)\b|^''|^\"\"", rhs):
                continue
            if any(ta <= am.start() < tb for ta, tb in prior_tries) and "(" in rhs:
                continue
            return False
    tail = skel[handler_end + 1:].rstrip()
    if tail.endswith("}"):
        tail = tail[:-1].rstrip()
    last_start = _last_stmt_start(tail)
    if tail.count("{", 0, last_start) > tail.count("}", 0, last_start):
        return False  # the last statement is inside a block that opened after the handler
    last = tail[last_start:]
    return bool(_REFUSES_LAST.match(last) or (re.match(r"\s*(?:return|throw)\b", last) and _REJECT.search(last)))


def _py_handler(code: str, offset: int) -> Optional[str]:
    """The body of the first ``except`` of the ``try`` that encloses ``offset``, by indentation."""
    lines = code.split("\n")
    row = code.count("\n", 0, offset)

    def indent(text: str) -> int:
        return len(text) - len(text.lstrip(" \t"))

    at = indent(lines[row])
    for i in range(row - 1, -1, -1):
        text = lines[i]
        if not text.strip():
            continue
        if indent(text) < at:
            at = indent(text)
            if re.match(r"\s*try\s*:", text):
                for j in range(row + 1, len(lines)):
                    if lines[j].strip() and indent(lines[j]) <= at:
                        if indent(lines[j]) == at and re.match(r"\s*except\b", lines[j]):
                            body = [lines[j].split(":", 1)[1] if ":" in lines[j] else ""]
                            for k in range(j + 1, len(lines)):
                                if lines[k].strip() and indent(lines[k]) <= at:
                                    break
                                body.append(lines[k])
                            return "\n".join(body)
                        return None
                return None
    return None


_THROWS_ON_DENY = re.compile(
    r"(?i)(?:^|\.)(?:assert\w*|require\w*|ensure\w*|enforce\w*|authori[sz]e\w*|must\w*|verify\w*|validate\w*|"
    r"guard\w*|check_?object_?permissions?|check_?permissions?|check_?acl\w*|deny_?unless\w*|forbid_?unless\w*)\s*\("
    r"|\bauth\s*(?:\(\s*\)\s*)?\.\s*protect\s*\("
)
_APPROVAL_DECLARATIVE = re.compile(
    r"(?i)(?:needs_?approval|requires?_?(?:user_?)?approval|approval_?(?:required|gate)|"
    r"human_?in_?the_?loop|HumanInTheLoop|confirm(?:ation)?_?(?:required|token)|tool_?approval|toolApproval)\b(?!\s*\()"
)
_APPROVAL_SUSPENDS = re.compile(r"(?i)(?:^|\.)(?:interrupt)\s*\(|elicitation/create")


def _else_span(skel: str, pos: int) -> Optional[Tuple[int, int]]:
    """If ``pos`` is immediately followed by an ``else`` clause, return its body span."""
    m = re.compile(r"[ \t]*(?:\r?\n[ \t]*)?else\b").match(skel, pos)
    if not m:
        return None
    start = m.end()
    while start < len(skel) and skel[start] in " \t:":
        start += 1
    if start < len(skel) and skel[start] == "{":
        close = lexer.find_matching(skel, start)
        return (start, close + 1 if close > 0 else len(skel))
    line_end = skel.find("\n", start)
    return (start, line_end if line_end >= 0 else len(skel))


def _holds(skel: str, open_idx: int, at: int) -> bool:
    """Whether ``at`` is inside the brackets that open at ``open_idx``."""
    close = lexer.find_matching(skel, open_idx)
    return close < 0 or open_idx < at < close


# Ends the request whatever the caller does with a helper's answer: a throw, a rejected promise, or a call made as a statement
# that throws by its name (`throwForbidden()`, `http.forbidden()`).
_ENDS_UNREAD = (_ENDS_REQUEST.pattern + r"|\braise\b|\bPromise\s*\.\s*reject\s*\(|"
                r"(?P<lead>(?:^|[;{})]|\belse\b|[\w$\]'\"`][ \t]*\n)\s*(?:await\s+)?)(?:[\w$]+\s*\.\s*){0,4}(?i:throw|raise|deny|reject|fail|(?:handle_?)?(?:forbid|unauthori[sz]))\w*\s*\(")
_REFUSES_UNREAD = re.compile(_ENDS_UNREAD)
# Work that a helper does: a write or a query by its name, or a call that it awaits as a statement or returns
# (`` await sql`UPDATE ...` ``, `return calls.markRinging(id)`), other than a response.
_WORKS = re.compile(
    r"\.\s*\$?(?:create|update|upsert|insert|delete|del|destroy|remove|replace|save|add|set|put|patch|send|emit|publish|"
    r"query|exec|run|findOneAnd|findByIdAnd)\w*\s*[(`]|(?:^|[;{}\n])[ \t]*(?:await\s+|return\s+(?:await\s+)?(?!(?:Next)?Response\b))[\w$.]+\s*[(`]")
_CONDITIONAL = re.compile(r"\b(?:if|elif|else|while|for|catch|except)\b|\?|&&|\|\||^[^(]*\)")


@lru_cache(maxsize=16)
def _braces(skel: str) -> Tuple[List[int], List[int]]:
    """Where the curly brackets are, and how many are open after each."""
    found = [m.start() for m in re.finditer(r"[{}]", skel)]
    return found, list(accumulate(1 if skel[at] == "{" else -1 for at in found))


def _depth(skel: str, at: int) -> int:
    offsets, depths = _braces(skel)
    i = bisect_left(offsets, at)
    return depths[i - 1] if i else 0


@lru_cache(maxsize=32)
def _last_work(skel: str) -> int:
    """Where the last work of a function starts, or -1."""
    return max((m.start() for m in _WORKS.finditer(skel)), default=-1)


@lru_cache(maxsize=32)
def _unconditional(skel: str, is_py: bool) -> Tuple[List[int], List[int]]:
    """Where a function refuses outside a test of its own, and the lowest nesting of that and of all that follows."""
    starts = [0, *(m.end() for m in re.finditer(r"\n" if is_py else r"[;{}\n]", skel))]
    offsets: List[int] = []
    levels: List[int] = []
    for m in _REFUSES_UNREAD.finditer(skel):
        at = m.end("lead") if m.group("lead") is not None else m.start()
        head = skel[max(starts[bisect_right(starts, at) - 1], at - 400): at]
        if not _CONDITIONAL.search(head):
            offsets.append(at)
            levels.append(len(head) - len(head.lstrip()) if is_py else _depth(skel, at))
    for i in range(len(levels) - 2, -1, -1):
        levels[i] = min(levels[i], levels[i + 1])
    return offsets, levels


def _carries_on(skel: str, at: int, is_py: bool, work: bool) -> bool:
    """Whether leaving a function before ``at`` skips something that matters: a refusal that comes later (``if (ok) return;
    throw forbidden()``) or, with ``work``, what the function does (``if (!mine) return; await db.call.update(...)``), also
    in a branch, a loop, or a callback. Checks, logging, and building the answer that follow don't count, and neither does
    a refusal under a test of its own (``if (!user.mfa) throw ...``), which is about something else."""
    if work and _last_work(skel) >= at:
        return True
    offsets, levels = _unconditional(skel, is_py)
    i = bisect_left(offsets, at)
    if i == len(offsets):
        return False
    following = re.compile(r"^[ \t]*(?=\S)", re.M).search(skel, at) if is_py else None
    return levels[i] <= (len(following.group()) if following else 0 if is_py else _depth(skel, at))


# A bare `assertRole(user, "admin")` or `requireRole(...)` throws, by its name, when the role is missing.
_ASSERTS = re.compile(r"(?:assert|require|ensure)_?\w*\s*\(")


def _is_enforced(code: str, skel: str, conditions: Sequence[Tuple[int, int, int, int]], start: int, end: int, is_py: bool,
                 helper: bool, *, allow_bare: bool = False, result_unread: bool = False, early_exit: bool = True) -> bool:
    """Whether the request can be rejected because of the check at ``start:end``. With ``early_exit`` False, a helper whose
    answer is dropped is not credited for leaving early before its own work, only before a refusal."""
    if _swallowed(code, skel, start, is_py):
        return False

    def decides(then: int, then_end: int) -> bool:
        outcome = code[then:then_end]
        if helper and result_unread:
            # The caller drops the helper's answer, so a refusal has to end the request itself, or leaving early has to
            # skip what the helper does next: `if (await canAdmin(u)) return; throw forbidden()`, or
            # `if (!allowed) return; await db.call.update(...)`. Leaving early before only `return { ok: true }` is no refusal.
            else_span = _else_span(skel, then_end)
            if any(_REFUSES_UNREAD.search(text) for text in (outcome, code[else_span[0]:else_span[1]] if else_span else "")):
                return True
            return (not else_span and bool(re.search(r"\breturn\b", outcome))
                    and _carries_on(skel, then_end, is_py, work=early_exit))
        if _REJECT.search(outcome):
            return True
        if re.search(r"\breturn\b", outcome):
            return True
        else_span = _else_span(skel, then_end)
        if else_span and (_REJECT.search(code[else_span[0]:else_span[1]]) or re.search(r"\breturn\b", code[else_span[0]:else_span[1]])):
            return True
        return False

    if any(a <= start and end <= b and decides(then, then_end) for a, b, then, then_end in conditions):
        return True
    line_start = skel.rfind("\n", 0, start) + 1
    line_end = skel.find("\n", end)
    line = code[line_start: line_end if line_end >= 0 else len(code)]
    before = skel[line_start:start]
    if re.match(r"\s*(?:await\s+)?$", before) and end > start:
        return allow_bare or bool(_THROWS_ON_DENY.search(skel[start:end]))
    if not is_py and re.fullmatch(r"\s*(?:await\s+)?", re.split(r"[;{}]", before)[-1]) and _ASSERTS.match(skel, start, end) and (
            _depth(skel, start) == skel.lstrip().startswith("{")):  # a statement of the function itself, not of a branch or a callback
        return True
    if re.search(r"\b(?:assert|invariant|ensure\w*|require\w*|expect)\b", before) and not re.search(r"[:,]\s*$", before):
        return True
    if "?" in skel[end: line_end if line_end >= 0 else len(skel)] and _REJECT.search(line):
        return True
    # `{ return a === b }` returns it too, and so does an arrow function whose body is the expression.
    returned = re.match(r"\s*return\b", re.split(r"[;{}]", before)[-1]) or (not is_py and not code.lstrip().startswith("{"))
    if returned and ((helper and not result_unread) or re.search(r"\.\s*(?:filter|find|some|every)\s*\(", before)):
        return True
    head = line_start
    while head and re.search(r"(?:(?<![=!<>])=|&&|\|\|)[ \t]*\n$", skel[:head][-200:]):  # `const ok =\n  a.userId === b`
        head = skel.rfind("\n", 0, head - 1) + 1
    assigned = re.match(r"\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=(?!=)", skel[head:start])
    if assigned:
        name = re.compile(rf"(?<![\w$.]){re.escape(assigned.group(1))}(?![\w$])")
        return any(a > start and name.search(skel, a, b) and decides(then, then_end) for a, b, then, then_end in conditions)
    return allow_bare


_APPROVAL_DISABLED = re.compile(r"^\s*[:=]\s*(?:false|False|None|null|0)\b")
_APPROVAL_BOOL_PROMPT = re.compile(
    r"(?i)\b(?:(?:click|typer|inquirer|questionary|prompts?|clack)\s*\.\s*confirm|Confirm\s*\.\s*ask|confirm)\s*\("
)


def _has_enforced_approval(code: str, skel: str, conditions: Sequence[Tuple[int, int, int, int]],
                           is_py: bool, helper: bool) -> bool:
    """Whether an approval signal is active and not swallowed, disabled, or a discarded boolean confirm prompt."""
    for m in _APPROVAL_SUSPENDS.finditer(code):
        if not _swallowed(code, skel, m.start(), is_py):
            return True
    for m in _APPROVAL_DECLARATIVE.finditer(skel):
        if not _APPROVAL_DISABLED.match(skel[m.end():]):
            return True
    for m in APPROVAL.finditer(skel):
        if _APPROVAL_DECLARATIVE.match(skel, m.start()):
            continue
        if _swallowed(code, skel, m.start(), is_py):
            continue
        start, end = m.start(), m.end()
        inner = re.match(r"(?:if\s*\(?|not\b|!\s*\(?|await\b)\s*", skel[start:end])
        if inner:
            start += inner.end()
        if skel[end - 1:end] == "(":
            close = lexer.find_matching(skel, end - 1)
            if close > 0:
                end = close + 1
        elif end < len(skel) and skel[end] == "(":
            close = lexer.find_matching(skel, end)
            if close > 0:
                end = close + 1
        if _APPROVAL_BOOL_PROMPT.match(skel, start):
            if _is_enforced(code, skel, conditions, start, end, is_py, helper):
                return True
        else:
            return True
    return False


_BRANCH_GUARD_COND = re.compile(
    r"(?i)\b(?:is_?admin|is_?superuser|is_?staff|is_?owner|is_?member|"
    r"has_?role|has_?perm\w*|can_?access|is_?allowed|allowed_?to)\b"
)


# A role passed to a membership test: `roles.includes(req.user.role)`.
_ROLE_MEMBER = re.compile(r"\.\s*(?:includes|has|indexOf)\s*\(\s*((?:[\w$]+\s*[?!]?\.\s*)*)((?:\w*R|r)oles?)\b(?!\s*[?!]?[.(\[])")
_ROLE_ON_REQUEST = re.compile(r"(?:req|request|ctx|context|c|session|req\.session|res\.locals)\.\w+")
_CALLER_NAMES = {"user", "currentuser", "me", "viewer", "actor", "caller", "principal", "claims", "member", "membership", "account"}
_CALLER_OBJECTS = _CALLER_NAMES | {"current_user", "session", "auth", "identity", "profile", "token", "payload"}


def _is_chat_role(code: str, at: int, eol: int, taint: "_Taint") -> bool:
    """Whether the role comparison matched at `at` compares a chat message's role with a chat role name.

    Only the comparison around the match is read. A role on the caller (`user`, `session.user`, an identity variable) is
    never a chat role, and "system" and "developer" are chat roles only on a message (`m`, `msg`, `lastMessage`)."""
    line_start = code.rfind("\n", 0, at) + 1
    for c in _CHAT_ROLE_TEST.finditer(code, max(line_start, at - 200), min(eol, at + 80)):
        if not c.start() <= at < c.end():
            continue
        recv = re.sub(r"[\s?!]", "", c.group("recv") or c.group("recv2") or "").rstrip(".")
        last = recv.rsplit(".", 1)[-1]
        if last.lower() in _CALLER_OBJECTS or last in taint.identity or recv in taint.identity:
            return False
        if (c.group("name") or c.group("name2")) in ("system", "developer"):
            return bool(_MESSAGE_OBJECT.match(last))
        return True
    return False


def _is_callers_role(code: str, skel: str, m: "re.Match[str]", taint: "_Taint") -> bool:
    """Whether the role in a membership test belongs to the caller, rather than to a message, the request body, or another user."""
    path = re.sub(r"[\s?!]", "", m.group(1) + m.group(2))
    root = path.split(".")[0]
    if _has_identity(path, taint) or _ROLE_ON_REQUEST.fullmatch(path):
        return True
    value = _value_of(code, skel, root, m.start())
    if value:
        return _has_identity(value, taint) and root not in taint.request
    return root != path and root.lower() in _CALLER_NAMES and not re.search(rf"\bof\s+\w+|\b(?:const|let|var)\s+{re.escape(root)}\b", skel[max(0, m.start() - 400): m.start()])


_A_USER = re.compile(r"(?i)user(?:_?(?:id|uuid))?(?:\s*[?!]?\.\s*_?id)?\s*(?:[!;]\s*)?$")
_WHOLE_REQUEST = re.compile(r"\s*(?:req|request|ctx|context|c|event)(?:\s*\.\s*(?:req|request))?\s*|.*\b(?:headers|cookies)\b.*", re.S)


def _parts_of(args: str) -> List[Tuple[str, str]]:
    """(key, value) of each argument of a call, and of each property of an object among them; the key is "" for an argument."""
    out: List[Tuple[str, str]] = []
    for arg in map(str.strip, _split_top(args)):
        if not (arg.startswith("{") and arg.endswith("}")):
            out.append(("", arg))
            continue
        for piece in map(str.strip, _split_top(arg[1:-1])):
            keyed = re.match(r"['\"]?([\w$]+)['\"]?\s*:\s*", piece)
            out.append((keyed.group(1), piece[keyed.end():]) if keyed else (piece, piece))
    return out


_FROM_REQUEST = r"(?:params|body|input|query)\.\w+"
_ID_FROM_REQUEST = re.compile(rf"(?:\b(?:id|\w+Id|slug|key)\s*:\s*|\beq\([\w$.]+,\s*)(?:req\.)?({_FROM_REQUEST})(?![\w$.(\[])")


def _is_about_another_record(args: str, ops: Sequence[DataOp]) -> bool:
    """Whether the request names the record that is checked in one field, and the one that is read or written in another:
    `hasPostAccess(user.id, body.postId)` before a deletion of `params.id`."""
    asked = [re.fullmatch(rf"(?:req\.)?({_FROM_REQUEST})", value.replace("?", "").replace("!", "")) for _, value in _parts_of(args)]
    checked = {m.group(1) for m in asked if m}
    used = [set(_ID_FROM_REQUEST.findall(_strip_sections(op.text, ("data", "update", "create"), "javascript"))) for op in ops if op.by_id]
    return bool(checked) and any(ids and not ids & checked for ids in used)


def _asks_about_caller(code: str, skel: str, m: "re.Match[str]", args: str, taint: "_Taint") -> bool:
    """Whether `userHasPermission({ headers, body: { userId, role, permissions } })` is about the caller, not a user the client names."""
    given = dict(_parts_of(args))
    about = [value for key, value in _parts_of(given.get("body", "")) if key in ("userId", "role")]
    if not about:
        return "headers" in given
    return all(who_chose(code, skel, value, m.start(), taint) == "caller" for value in about)


_NOT_A_RECORD = re.compile(r"(?i)(?:plan|feature|flag|module|tier|product|price|add_?on)_?(?:id|key|slug|name)$")


def _takes_a_record(code: str, skel: str, m: "re.Match[str]", args: str, lang: str, taint: "_Taint") -> bool:
    """Whether a check is given the record that the request names, or its ID, for a caller that the request does not choose.

    A feature or a plan that the request names (`hasFeatureAccess(user.id, body.feature)`) is not a record."""
    def asked_for(key: str, value: str) -> bool:
        if _WHOLE_REQUEST.fullmatch(value) or _sends_credential(value, taint) or _sends_cookie(value, taint):
            return False
        read = [value, *(_value_of(code, skel, name, m.start()) for name in _tokens(value) & taint.fetched)]
        return any(_has_request(text, lang, taint) and any(
            name == "params" or ID_NAME.match(name) or TENANT_FIELD.match(name) for name in [key, *_IDENT.findall(text)]
            if not _NOT_A_RECORD.match(name)) for text in read)

    records = [(key, value) for key, value in _parts_of(args) if value and not _has_identity(value, taint) and asked_for(key, value)]
    about_caller = _has_identity(args, taint) or _has_identity(m.group(), taint)
    return bool(records) and (about_caller or not any(_A_USER.search(key) or _A_USER.search(value) for key, value in records))


def _is_positive_guard_cond(cond: str, skel_cond: str, role: bool = False) -> bool:
    c = cond.strip()
    if not c or re.match(r"^(?:!|not\b)", c):
        return False
    if re.search(r"!=|!==|\bnot\s+in\b|\bis\s+not\b", c):
        return False
    return bool(role or _BRANCH_GUARD_COND.search(c) or ROLE_CHECK.search(c) or PERMISSION_CALL.search(skel_cond))


_ASSIGNED_VAR = re.compile(r"^[ \t]*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=(?!=)")


def _propagate_authorized_parents(code: str, line_offset: int, ops: Sequence[DataOp]) -> None:
    """When a caller-scoped read is assigned to a variable (e.g. ``session``), treat later ops
    filtering by ``session.id`` / ``session.pk`` as caller-scoped too."""
    if len(ops) < 2:
        return
    src_lines = code.splitlines()
    authorized: Set[str] = set()
    for op in sorted(ops, key=lambda o: o.line):
        if op.op == "read" and op.scoped:
            rel = op.line - line_offset
            if 1 <= rel <= len(src_lines):
                m = _ASSIGNED_VAR.match(src_lines[rel - 1])
                if m:
                    authorized.add(m.group(1))
        elif authorized and not op.scoped:
            for var in authorized:
                if re.search(rf"(?<![\w$.]){re.escape(var)}\s*(?:[?!]?\.\s*(?:id|pk)\b|\[\s*['\"](?:id|pk)['\"]\s*\])", op.text):
                    op.scoped = True
                    break


def _mark_op_guards(code: str, skel: str, lines: lexer.LineIndex, line_offset: int,
                    conditions: Sequence[Tuple[int, int, int, int]], checks: Sequence[int], out: BodyAnalysis) -> None:
    """Mark per-operation branch guards and detect mutations that run before any in-body resource check."""
    if not out.data_ops:
        return
    # Map 1-based line number within `code` to its character start offset.
    line_starts = [0]
    idx = 0
    while True:
        nl = code.find("\n", idx)
        if nl < 0:
            break
        line_starts.append(nl + 1)
        idx = nl + 1
    positive_branches = [(then, then_end) for a, b, then, then_end in conditions
                         if _is_positive_guard_cond(code[a:b], skel[a:b], any(a <= at < b for at in checks))]
    resource_lines = (
        [h.line for h in out.ownership if h.enforced]
        + [h.line for h in out.permissions if h.enforced and h.resource_level]
    )
    earliest_resource = min(resource_lines) if resource_lines else None
    for op in out.data_ops:
        rel = op.line - line_offset
        if 1 <= rel <= len(line_starts):
            pos = line_starts[rel - 1]
            if any(then <= pos < then_end for then, then_end in positive_branches):
                op.guarded = True
        if (earliest_resource is not None and op.op in ("create", "update", "delete")
                and not op.scoped and not op.guarded and earliest_resource > op.line):
            op.unguarded_mutation = True


def analyze_body(
    code: str,
    lang: str,
    *,
    id_params: Sequence[str],
    identity_vars: Sequence[str],
    line_offset: int,
    config: Config,
    request_vars: Sequence[str] = (),
    validated_vars: Sequence[str] = (),
    credential_vars: Optional[Mapping[str, str]] = None,
    helper: bool = False,
    by_value: bool = False,
    result_unread: bool = False,
) -> BodyAnalysis:
    """Analyze one function body. ``line_offset`` is the file line of ``code``'s first line minus one. In a ``helper``
    that a handler calls, returning early is not yet a rejection; ``by_value``, when the handler acts on what is
    returned, returning a refusal is one."""
    is_py = lang == "python"
    skel = lexer.skeleton_py(code) if is_py else lexer.skeleton_js(code)
    lines = lexer.LineIndex(code)
    ids = set(id_params)
    taint = _Taint(
        request=set(id_params) | set(request_vars) | set(validated_vars),
        raw_body=set(),
        validated=set(validated_vars),
        identity=set(identity_vars),
        fetched=set(),
    )
    _track(code, lang, taint)
    out = BodyAnalysis()
    out.identity_names, out.fetched_names = set(taint.identity), set(taint.fetched)

    out.data_ops = (_data_ops_py if is_py else _data_ops_js)(code, skel, lines, taint, ids, line_offset)
    _propagate_authorized_parents(code, line_offset, out.data_ops)

    conditions = list(_conditions(code, skel, is_py))
    out.rejects = bool(_REJECT.search(code))

    def judge(hit: Hit, start: int, end: int, *, allow_bare: bool = False) -> None:
        def enforced(early_exit: bool) -> bool:
            return _is_enforced(code, skel, conditions, start, end, is_py, helper, allow_bare=allow_bare,
                                result_unread=result_unread, early_exit=early_exit)

        hit.enforced = enforced(True)
        hit.early = hit.enforced and helper and result_unread and not enforced(False)

    # Authentication
    for offset in _authn_hits(code, skel, conditions, taint, is_py, helper, by_value):
        out.authn.append(_hit(code, lines, offset, line_offset))
    for name in config.auth_middleware:
        for m in re.finditer(rf"\b{re.escape(name)}\s*\(", skel):
            out.authn.append(_hit(code, lines, m.start(), line_offset))
    out.optional = bool(_PASS_THROUGH.search(code)) or not is_py and any(
        _passes_on(skel[then:then_end]) and _identity_test(code[a:b], skel[a:b], taint.identity | {"session"}, is_py) == "negative"
        for a, b, then, then_end in conditions)
    out.reads_credentials = bool(_READS_CREDENTIALS.search(code))
    out.checks_credentials = not is_py and bool(_credential_tests(code, taint))

    # Role checks
    role_tests = [] if is_py else [m for m in _ROLE_MEMBER.finditer(skel) if _is_callers_role(code, skel, m, taint)]
    for m in [*ROLE_CHECK.finditer(code), *role_tests]:
        eol = code.find("\n", m.start())
        if skel[m.start()] == code[m.start()] and not _is_chat_role(code, m.start(), eol if eol >= 0 else len(code), taint):
            hit = _hit(code, lines, m.start(), line_offset)
            judge(hit, m.start(), m.end())
            out.roles.append(hit)

    # Permission calls
    configured = [re.compile(rf"(?<![\w$]){re.escape(n)}\s*\(") for n in config.authz_functions]
    seen_perm: Set[int] = set()
    proven: List[int] = []
    resource_tokens = ids | taint.request | taint.fetched
    for pat in [PERMISSION_CALL, _HAS_ACCESS, _USER_HAS_PERMISSION, *configured]:
        for m in pat.finditer(skel):
            if m.start() in seen_perm:
                continue
            seen_perm.add(m.start())
            callee = re.sub(r"\s+", "", skel[m.start(): m.end()]).rstrip("(")
            if ROLE_CHECK.match(skel, m.start()) and re.search(r"(?i)role", callee) or _NOT_PERMISSION.search(callee):
                continue
            open_idx = m.end() - 1
            close = lexer.find_matching(skel, open_idx)
            args = code[open_idx + 1: close] if close > 0 else ""
            if pat in (_HAS_ACCESS, _USER_HAS_PERMISSION):
                if not (_takes_a_record(code, skel, m, args, lang, taint) and (is_py or not _is_about_another_record(args, out.data_ops))
                        if pat is _HAS_ACCESS else _asks_about_caller(code, skel, m, args, taint)):
                    seen_perm.discard(m.start())
                    continue
                proven.append(m.start())
            hit = _hit(code, lines, m.start(), line_offset)
            arg_tokens = _tokens(args)
            hit.resource_level = bool(
                "${" in args
                or (is_py and re.search(r"f['\"][^'\"]*\{", args))
                or arg_tokens & resource_tokens
                or (_has_request(args, lang, taint) and not re.fullmatch(r"\s*(?:req|request)\s*", args))
                or re.search(r"\b(?:id|key|resource_?id|object_?id|instance)\s*[:=]", args)
                or re.search(r"\.\s*id\b", re.sub(r"\b(?:req|request|ctx)\s*\.\s*user\s*[!?]?\s*\.\s*id\b|\buser\s*[!?]?\s*\.\s*id\b", "", args))
            )
            judge(hit, m.start(), close if close > 0 else m.end(), allow_bare=pat in configured)
            out.permissions.append(hit)

    # Ownership comparisons (resource-level authorization in the handler)
    owner = (r"(?:owner|user|author|creator|created_?[bB]y|customer|account|org|organization|organisation|tenant|workspace|team|"
             r"company|patient|member|uploader)(?:_?[iI][dD])?")
    owner_attr = re.compile(rf"\.\s*{owner}\b|(?:\[|\.\s*get\s*\()\s*['\"]{owner}['\"]")
    caller = _caller_pattern(taint)
    offset = 0
    for line_text in code.split("\n"):
        line_start, offset = offset, offset + len(line_text) + 1
        if not _has_identity(line_text, taint):
            continue
        compares = [m for m in _COMPARES.finditer(line_text) if skel[line_start + m.start()] == code[line_start + m.start()]]
        at = None
        if compares and not (re.match(r"\s*(?:const|let|var)\s", line_text) and _FETCH.search(line_text)):
            without_identity = caller.sub(" ", line_text)
            # `if current_user.id != user_id: abort(403)`: the caller may only act on their own record.
            self_only = bool(_tokens(without_identity) & ids) and bool(re.search(r"\.\s*(?:id|pk)\b", line_text))
            if owner_attr.search(without_identity) or self_only:
                at = compares[0].start()
        if at is None:
            at = _own_tenant(line_text, compares, caller, lambda text, before=line_start: _names_a_record(code, skel, text, before, lang, taint))
        queries = re.finditer(r"\b(?:where|filter|filter_by)\s*(?::\s*\{|\()", skel[line_start:line_start + (at or 0)])
        if at is not None and not any(_holds(skel, line_start + m.end() - 1, line_start + at) for m in queries):  # not a condition of the query
            hit = _hit(code, lines, line_start, line_offset)
            judge(hit, line_start + at, line_start + at)
            out.ownership.append(hit)

    out.forbids = bool(FORBID.search(code))
    out.identity_refs = _has_identity(code, taint)
    out.approval = _has_enforced_approval(code, skel, conditions, is_py, helper)
    _mark_op_guards(code, skel, lines, line_offset, conditions, [m.start() for m in role_tests] + proven, out)

    # Capabilities
    for cap, pat in CAPABILITY_PATTERNS.items():
        calls = pat.finditer(skel if cap != "external-communication" else code)
        if any(cap != "destructive" or not _only_edits_a_value(skel, m, is_py) for m in calls):
            out.capabilities.add(cap)
    if _DESTRUCTIVE_SQL.search(code):
        out.capabilities.add("destructive")
    for op in out.data_ops:
        if op.op in ("read", "list", "raw"):
            out.capabilities.add("reads-data")
        if op.op in ("create", "update", "delete", "raw"):
            out.capabilities.add("writes-data")
        if op.op == "delete":
            out.capabilities.add("destructive")

    # Credentials
    seen_cred: Set[str] = set()
    for m in CREDENTIAL_ENV.finditer(code):
        name = next((g for g in m.groups() if g), None)
        if name and CREDENTIAL_NAME.search(name) and name not in seen_cred:
            seen_cred.add(name)
            h = _hit(code, lines, m.start(), line_offset)
            out.credentials.append(Hit(h.line, name))
    for var, env in (credential_vars or {}).items():
        mm = re.search(rf"(?<![\w$.]){re.escape(var)}\b", code)
        if mm and env not in seen_cred:
            seen_cred.add(env)
            h = _hit(code, lines, mm.start(), line_offset)
            out.credentials.append(Hit(h.line, env))

    for m in EXEC_SINK.finditer(skel):
        open_idx = m.end() - 1
        close = lexer.find_matching(skel, open_idx)
        if close < 0:
            continue
        spans = lexer.split_args(skel, open_idx, close)
        if spans and _built_from_input(code[spans[0][0]: spans[0][1]], lang, taint):
            out.exec_from_input.append(_hit(code, lines, m.start(), line_offset))

    # Request sources
    src = REQUEST_SOURCE_PY if is_py else REQUEST_SOURCE_JS
    for m in src.finditer(code):
        out.request_sources.append(_hit(code, lines, m.start(), line_offset))

    # Calls (for one-level interprocedural resolution by extractors)
    for m in re.finditer(r"(?<![\w$.])(?:this\s*\.\s*)?([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)\s*\(", skel):
        name = re.sub(r"\s+", "", m.group(1))
        if name in _KEYWORDS:
            continue
        open_idx = m.end() - 1
        close = lexer.find_matching(skel, open_idx)
        args = code[open_idx + 1: close] if close > 0 else ""
        out.calls.append((name, line_offset + lines.line_of(m.start()), args))
    return out


_COMPARES = re.compile(r"===?|!==?|\bis\b(?:\s+not\b)?|\.\s*equals\s*\(")
# What is read from the caller: `.orgId`, `["org_id"]`, `.get("org_id")`.
_MEMBERS = r"(?:\s*[?!]?\s*\.\s*(?:get\s*\(\s*['\"][\w-]+['\"][^()]*\)|[\w$]+)|\s*\[\s*['\"][\w-]+['\"]\s*\])*"
_ORG = r"(?:org|organi[sz]ation|tenant|workspace|team|account|project|group|realm|membership)"
_TENANT_REF = re.compile(rf"(?i)(?:{_ORG}|company)_?(?:id|slug|uuid)?$|^(?:user|customer|member|owner|profile)_?id$")
_TENANT_LIST = re.compile(rf"(?i)(?:{_ORG}s?|compan(?:y|ies))_?(?:id|slug|uuid)s$|(?:{_ORG}s|companies)$")


def _caller_pattern(taint: "_Taint") -> "re.Pattern[str]":
    """Matches an expression that reads the caller, with the members that follow."""
    names = "".join(rf"|(?<![\w$.]){re.escape(name)}\b" for name in sorted(taint.identity))
    return re.compile(rf"(?:{IDENTITY_TOKEN.pattern}{names}){_MEMBERS}")


def _names_a_record(code: str, skel: str, text: str, before: int, lang: str, taint: "_Taint") -> bool:
    """Whether an operand names a record or tenant: a value from the request, one that was loaded, or an ID that was passed in."""
    if _has_request(text, lang, taint) or _tokens(text) & taint.fetched:
        return True
    name = re.sub(r"[\s():]", "", text)
    if not _IDENT.fullmatch(name) or name.isupper():
        return False
    value = _value_of(code, skel, name, before)
    return bool(_tokens(value) & (taint.request | taint.fetched)) if value else bool(_TENANT_REF.search(name))


def _own_tenant(line: str, compares: Sequence["re.Match[str]"], caller: "re.Pattern[str]", names_a_record: Callable[[str], bool]) -> Optional[int]:
    """Where a line compares the caller's own tenant, or the list of those the caller belongs to, with the one that is asked for."""
    def callers(text: str, kind: "re.Pattern[str]") -> bool:
        for m in caller.finditer(text):
            last = re.search(r"([\w$]+)['\")\]\s]*$", re.sub(r"\s*[?!]?\.\s*(?:toString|valueOf|toLowerCase|lower|strip|trim)$", "", m.group()))
            if last and kind.search(last.group(1)):
                return True
        return False

    for m in compares:
        left, right = _clauses(line, m.start(), m.end())
        for own, other in ((left, right), (right, left)):
            if callers(own, _TENANT_REF) and not caller.search(other) and names_a_record(other):
                return m.start()
    for m in re.finditer(r"\s(?:not\s+)?in\s", line):
        wanted, held = _clauses(line, m.start(), m.end())
        if callers(held, _TENANT_LIST) and not re.search(r"\bfor\b", line) and not caller.search(wanted) and names_a_record(re.sub(r"\bnot\b", " ", wanted)):
            return m.start() + 1
    for m in caller.finditer(line):
        held = re.fullmatch(r"(.+?)\s*[?!]?\s*\.\s*(?:includes|has|indexOf)", m.group(), re.S)
        wanted = re.compile(r"\s*\(((?:[^()]|\([^()]*\))*)\)").match(line, m.end()) if held else None
        if held and wanted and callers(held.group(1), _TENANT_LIST) and not caller.search(wanted.group(1)) and names_a_record(wanted.group(1)):
            return m.end()
    return None


EXEC_SINK = re.compile(
    r"(?<![\w$.])(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|eval|system|popen)\s*\("
    r"|\b(?:child_process|cp|os|subprocess|shell)\s*\.\s*(?:exec\w*|spawn\w*|system|popen|run|call|Popen|check_output|check_call)\s*\("
    r"|\bnew\s+Function\s*\(|\bvm\s*\.\s*run\w*\s*\("
    r"|(?<![\w$])text\s*\(|\.\s*(?:execute|executemany|executescript|exec_driver_sql|raw|extra|query|\$queryRawUnsafe|"
    r"\$executeRawUnsafe|unsafe)\s*\("
)


def _built_from_input(arg: str, lang: str, taint: _Taint) -> bool:
    """True when ``arg`` is input-controlled text: the variable itself, or a string interpolating/concatenating it."""
    a = arg.strip()
    sources = taint.request | taint.validated | taint.raw_body
    if re.fullmatch(r"[A-Za-z_$][\w$]*", a):
        return a in sources
    if lang == "python":
        interp = " ".join(re.findall(r"\{([^{}]*)\}", a)) if re.match(r"[rbuRBU]*[fF][rbRB]*['\"]", a) else ""
    else:
        interp = " ".join(re.findall(r"\$\{([^}]*)\}", a)) if a.startswith("`") else ""
    if not interp and re.search(r"\+|%\s*[\w(]|\.format\s*\(", a):
        interp = re.sub(r"(['\"])(?:\\.|(?!\1)[^\\])*\1", " ", a)
    return bool(interp) and (bool(_tokens(interp) & sources) or _has_request(interp, lang, taint))


_KEYWORDS = {
    "if", "for", "while", "switch", "catch", "function", "return", "typeof", "await", "async", "new", "super", "import",
    "require", "print", "len", "str", "int", "isinstance", "dict", "list", "set", "tuple", "range", "elif", "and", "or",
    "not", "with", "except", "lambda", "assert", "del",
}


# ---------------------------------------------------------------------------
# Names of middleware, guards, decorators, and dependencies
# ---------------------------------------------------------------------------

_WORD = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")
_AUTH_WORDS = {"auth", "authn", "jwt", "bearer", "oauth", "oidc", "sso"}
_AUTHENTICATED_WORDS = {"authenticate", "authenticated", "authenticates", "authentication", "authenticator", "authed"}
_REQUIRE_WORDS = {"require", "requires", "required", "ensure", "ensures", "assert", "enforce", "enforces", "must", "only", "needs"}
_VERIFY_WORDS = {"verify", "verifies", "validate", "validates", "check", "checks", "valid"}
_GATE_WORDS = {"guard", "protect", "protected", "middleware", "mw", "gate", "is", "has", "with"}
_GETTER_WORDS = {"get", "use", "load", "create", "make", "build", "init", "set", "setup", "parse", "decode", "register", "configure"}
_OPTIONAL_WORDS = {"optional", "maybe", "try", "soft", "lenient", "attach", "populate"}
_OPT_OUT_WORDS = {"no", "not", "non", "without", "skip", "bypass", "public", "anonymous", "unauthenticated", "unauthed", "unprotected"}
_SUBJECT_WORDS = {"token", "session", "identity", "credential", "credentials"}
_ROLE_WORDS = {"role", "roles"}
_ADMIN_WORDS = {"admin", "admins", "superuser", "superadmin", "staff"}
_PERMISSION_WORDS = {"permission", "permissions", "perm", "perms", "policy", "policies", "ability", "abilities", "casl", "acl", "rbac", "abac",
                     "scope", "scopes", "access", "owner", "ownership", "member", "membership"}
_TENANT_WORDS = {"tenant", "org", "organization", "workspace", "team", "project", "account"}
# What the name says it is, when that is something else: a limiter, a CSRF check, a service object, a router.
OTHER_PURPOSE = {"rate", "limit", "limiter", "throttle", "throttler", "csrf", "xss", "https", "ssl", "hsts", "cors", "brute", "redirect", "cache",
                 "captcha", "recaptcha", "hcaptcha", "turnstile"}
_OTHER_THINGS = {"service", "services", "repo", "repository", "router", "routers", "routes", "controller", "settings", "config", "factory", "client",
                 "logger", "log", "db", "database", "engine", "schema", "body", "header", "headers", "host", "url", "parser", "store", "provider",
                 "manager", "error", "errors", "context", "loader", "classes", "strategy", "state", "count", "page", "view"}
_FUSED_AUTH = {"expressjwt", "jwtcheck", "checkjwt", "isauth", "isloggedin", "isauthenticated", "loginrequired", "verifytoken", "authenticatetoken",
               "requireauth", "requireslogin"}
_OPTION_OFF = re.compile(
    r"\boptional\s*=\s*True\b|\bauto_error\s*=\s*False\b|\b(?:credentialsRequired|authRequired|required)\s*:\s*false\b|['\"]anonymous['\"]")


_OWNERS = re.compile(r"(?:[\w$]{1,60}\s*[?!]?\s*\.\s*){1,8}\Z|\.\s*\Z")
_HANDS_ON = re.compile(r"\breturn\s*(?:(?:self|this)\s*\.\s*)?\Z|\bPromise\s*\.\s*\w+\s*\(\s*\[[^\]]*\Z")


def _only_edits_a_value(skel: str, call: "re.Match[str]", is_py: bool) -> bool:
    """Whether a call that is named like a deletion only shortens or cleans a value: ``truncate(text, 80)``, ``df.dropna()``."""
    name = call.group()[:-1].rstrip()
    if _NEVER_DELETES.fullmatch(name):
        return True
    if not _MAY_EDIT_A_TEXT.fullmatch(name) or _EMPTIES_A_TABLE.fullmatch(name):
        return False
    before, open_idx = skel[max(0, call.start() - 400):call.start()], call.end() - 1
    close = lexer.find_matching(skel, open_idx)
    args = [skel[a:b].strip() for a, b in lexer.split_args(skel, open_idx, close)] if close > 0 else []
    shortens = any(_A_LENGTH.fullmatch(arg) or re.match(r"\{\s*(?:length|max\w*|omission|separator)\b", arg) for arg in args)
    chain = _OWNERS.search(before)
    owners = _IDENT.findall(chain.group()) if chain else []
    if chain and owners not in (["self"], ["this"]):
        receiver = owners[-1] if owners else ""
        if _HOLDS_RECORDS.fullmatch(receiver):
            return False
        if shortens:
            return True
        if any(map(_HOLDS_RECORDS.fullmatch, owners)) or not (_HOLDS_A_TEXT.fullmatch(receiver) or (args and _TEXT_TOOLS.fullmatch(receiver))):
            return False
    elif not shortens:
        given, removes = [arg.rstrip("!").rsplit(".", 1)[-1] for arg in args], name.lower().startswith("remove")
        if _TAKES_A_MARK.match(name):
            given = given[:1]  # the second one is the text to take off: `removeSuffix(name, ".md")`
        if not given or any(_NAMES_RECORDS.fullmatch(arg) or _A_CLASS.fullmatch(arg) or (removes and ID_NAME.match(arg)) for arg in given):
            return False
        # `return removeTags(post)` hands on what a deletion answers as well as a text.
        if _IDENT.fullmatch(given[0]) and not _HOLDS_A_TEXT.fullmatch(given[0]) and _HANDS_ON.search(before):
            return False
    before = before[:chain.start()] if chain else before
    return not re.search(r"\bawait\s*\Z", before) and not _is_a_statement(before, skel, open_idx, is_py)


def _is_a_statement(before: str, skel: str, open_idx: int, is_py: bool) -> bool:
    """Whether nothing takes the answer of a call, from the code ``before`` it."""
    left = before.rstrip()
    if not left or left[-1] in ";})":
        return True
    if "\n" in before[len(left):]:
        return left[-1] == "{" or (is_py and left[-1] == ":") or not re.search(r"(?:[(\[,=+\-*/%&|?<>.!:]|\b(?:return|and|or|not|in|else))\Z", left)
    close = lexer.find_matching(skel, open_idx) if left[-1] == "{" else -1
    return close > 0 and skel[close + 1:close + 20].lstrip().startswith(";")


def name_words(name: str) -> List[str]:
    """Lower-case words of a camelCase, snake_case, or dotted name."""
    return [w.lower() for w in _WORD.findall(name)]


def classify_name(name: str, lang: str = "") -> str:
    """What a name on its own says: ``authn``, ``role``, ``permission``, ``public``, or ``none``.

    A name is a hint. It is read word by word, so ``enforceHttps``, ``authRateLimit``, and ``getAuthService`` say
    nothing about access, and callers prefer the definition when the scanned code has it.
    """
    words = name_words(name)
    have = set(words)
    if not words or have & OTHER_PURPOSE or words[-1] in _OTHER_THINGS:
        return "none"
    auth_related = bool(have & (_AUTH_WORDS | _AUTHENTICATED_WORDS | _SUBJECT_WORDS | {"login", "user", "identity"}))
    if (have & _OPT_OUT_WORDS and (auth_related or have & {"public", "anonymous", "unauthenticated", "unauthed", "unprotected"})) or (
            have & _OPTIONAL_WORDS and auth_related) or words[:2] == ["allow", "any"] or words[-2:] == ["or", "none"]:
        return "public"
    require = bool(have & _REQUIRE_WORDS)
    checks = require or bool(have & _VERIFY_WORDS)
    gates = checks or bool(have & _GATE_WORDS)

    member_like = bool(have & (_PERMISSION_WORDS | _ROLE_WORDS))
    if have & _TENANT_WORDS and (require or "guard" in have or (checks and member_like)) and not have & _AUTHENTICATED_WORDS:
        return "permission"
    if have & _ROLE_WORDS and (gates or len(words) == 1 or have & {"any", "allow", "allowed", "authorize", "restrict", "accepted", "in"}):
        return "role"
    if have & _ADMIN_WORDS and (gates or len(words) == 1 or "auth" in have or (lang == "python" and "current" in have)):
        return "role"
    if words == ["user", "passes", "test"]:
        return "role"
    if words[0] == "can" or any(re.match(r"authori[sz](?:e|es|ed|er|ation)$", w) for w in words) or words == ["enforce"] or (
            have & _PERMISSION_WORDS and (gates or words[0] in ("permissions", "acl"))) or (
            have & {"allowed", "permitted"} and "is" in have) or {"access", "control"} <= have:
        return "permission"

    if have & _AUTHENTICATED_WORDS or "".join(words) in _FUSED_AUTH:
        return "authn"
    if have & _AUTH_WORDS and (gates or words[-1] in _AUTH_WORDS and words[0] not in _GETTER_WORDS or {"oauth", "scheme"} <= have):
        return "authn"
    signed_in = bool(re.search(r"\b(?:login|log in|logged in|sign in|signin|signed in)\b", " ".join(words)))
    if signed_in and (gates or words in (["logged", "in"], ["signed", "in"])):
        return "authn"
    if checks and (have & _SUBJECT_WORDS or {"api", "key"} <= have or "apikey" in have):
        return "authn"
    if require and "user" in have:
        return "authn"
    if words[0] in ("protect", "protected", "private") and (
            words == ["protect"] or words == ["protected"] or words[1:2] and words[1] in (
                "route", "api", "endpoint", "me", "user", "resource", "procedure", "page")):
        return "authn"
    if lang == "python" and {"current", "user"} <= have:
        return "authn"
    return "none"


def classify_names(names: Sequence[str], config: Config, lang: str = "") -> Tuple[str, str, List[str]]:
    """Classify middleware / decorator / dependency names into (authn, authz, evidence)."""
    authn = "none"
    authz = "none"
    evidence: List[str] = []
    custom_authn = [n.lower() for n in config.auth_middleware]
    custom_authz = [n.lower() for n in config.authz_functions]
    rank = {"none": 0, "role": 1, "permission": 2, "scoped-query": 3, "resource": 4}
    strength = {"none": 0, "public": 1, "unknown": 2, "enforced": 3}
    for raw in names:
        name = raw.strip()
        if not name:
            continue
        base = re.split(r"[\s(]", name, maxsplit=1)[0]
        low = base.lower()
        kind = classify_name(base, lang)
        if any(c in low for c in custom_authz):
            kind = "permission"
        elif any(c in low for c in custom_authn):
            kind = "authn"
        found = {"none": "none", "public": "public"}.get(kind, "enforced")
        if found == "enforced" and _OPTION_OFF.search(name[len(base):]):
            kind = found = "public"
        elif found == "enforced" and re.search(r"\)\s*\.\s*unless\s*\(", name):
            kind, found = "authn", "unknown"
            evidence.append(f"{short(name)} (exempts some paths)")
        if strength[found] > strength[authn]:
            authn = found
        if kind == "public":
            evidence.append(f"{short(name)} (public / identity optional)")
        elif kind == "authn" and found == "enforced":
            evidence.append(f"{short(name)} (authentication)")
        elif kind in ("role", "permission"):
            if rank[kind] > rank[authz]:
                authz = kind
            evidence.append(f"{short(name)} ({'role check' if kind == 'role' else 'permission check'})")
    return authn, authz, evidence


def short(text: str, width: int = 80) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= width else text[: width - 1] + "…"


def path_tags(path: str, method: str, config: Config) -> List[str]:
    tags: List[str] = []
    if method in ("POST", "PUT", "PATCH", "DELETE"):
        tags.append("state-changing")
    if ADMIN_PATH.search(path):
        tags.append("admin")
    if WEBHOOK_PATH.search(path):
        tags.append("webhook")
    if AUTH_FLOW_PATH.search(path):
        tags.append("auth-flow")
    if (
        PUBLIC_PATH.search(path)
        or CAPABILITY_URL.search(path)
        or any(_path_glob(path, p) for p in config.public_paths)
    ):
        tags.append("public-intent")
    return tags


def _path_glob(path: str, pattern: str) -> bool:
    import fnmatch

    return path == pattern or fnmatch.fnmatch(path, pattern) or (pattern.endswith("/**") and path.startswith(pattern[:-3]))


def summarize_authz(body: BodyAnalysis, middleware_authz: str) -> Tuple[str, List[str]]:
    """Combine handler-level evidence with middleware classification into an authz level."""
    evidence: List[str] = []
    level = middleware_authz
    rank = {"unknown": -1, "none": 0, "role": 1, "permission": 2, "scoped-query": 3, "resource": 4}
    roles = [h for h in body.roles if h.enforced]
    if roles and rank["role"] > rank.get(level, 0):
        level = "role"
    for h in roles[:2]:
        evidence.append(f"line {h.line}: role check `{short(h.text, 60)}`")
    perms = [h for h in body.permissions if h.enforced]
    if perms:
        if any(p.resource_level for p in perms):
            level = "resource"
        elif rank["permission"] > rank.get(level, 0):
            level = "permission"
        for h in perms[:2]:
            kind = "instance-level" if h.resource_level else "type-level"
            evidence.append(f"line {h.line}: {kind} permission check `{short(h.text, 60)}`")
    owned = next((h for h in body.ownership if h.enforced), None)
    if owned:
        level = "resource"
        evidence.append(f"line {owned.line}: ownership check `{short(owned.text, 60)}`")
    by_id = [op for op in body.data_ops if op.by_id or op.op == "list"]
    if level not in ("resource",) and by_id and all(op.scoped for op in by_id):
        level = "scoped-query"
        evidence.append(f"line {by_id[0].line}: query scoped to the caller")
    unused = [h for h in body.permissions + body.ownership if not h.enforced]
    if unused and level in ("none", "unknown"):
        evidence.append(f"line {unused[0].line}: the result of `{short(unused[0].text, 60)}` rejects nothing")
    return level, evidence
