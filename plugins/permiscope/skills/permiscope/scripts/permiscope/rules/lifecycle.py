"""Lifecycle rules: PSC-LIFE-001 .. PSC-LIFE-003.

Project-level checks on how access control is maintained over time: tests that prove denials, tests for
policy-as-code, and an audit trail for security-relevant changes. Each finding points at a representative entrypoint or
policy file; its fingerprint comes from a project key, so it survives when another file becomes the representative.
"""

from __future__ import annotations

from typing import Iterator, Tuple

from ..model import Finding
from . import RuleMeta, ScanContext, rule
from .common import REQUEST_KINDS, TOOL_KINDS

_CHECKED = ("role", "permission", "resource", "scoped-query")


def _meta(n: int, title: str, topics: str, standards: str, summary: str, remediation: str,
          tests: Tuple[str, ...]) -> RuleMeta:
    return RuleMeta(
        id=f"PSC-LIFE-{n:03d}", title=title, category="lifecycle", kind="architectural-risk", severity="low",
        summary=summary, remediation=remediation, standards=tuple(standards.split()), topics=tuple(topics.split()),
        tests=tests,
    )


M001 = _meta(
    1, "No negative authorization tests", "secure-development", "",
    "Entrypoints rely on authorization checks, but no test asserts that an unauthorized caller is refused (401/403).",
    "Add tests that call protected entrypoints as the wrong user, the wrong tenant, and an anonymous caller, and "
    "assert 401/403/404. Keep them next to the happy-path tests so a refactor that drops a check fails CI.",
    ("A member of tenant A gets 403 or 404 for each tenant-B resource endpoint.",
     "An anonymous request to each protected endpoint gets 401."),
)


@rule(M001)
def _life_001(ctx: ScanContext) -> Iterator[Finding]:
    if ctx.signals.negative_authz_tests:
        return
    checked = sorted((e for e in ctx.entrypoints if e.kind in REQUEST_KINDS + TOOL_KINDS and e.authz in _CHECKED),
                     key=lambda e: (e.file, e.line))
    if len(checked) < 3:
        return
    first = checked[0]
    yield ctx.finding(
        M001, first.file, first.line,
        f"{len(checked)} entrypoints enforce authorization, but no test asserts that an unauthorized caller gets "
        "401/403, so a refactor that drops a check would pass CI.",
        confidence="medium", project_key="*", evidence=[f"{e.id} ({e.file}:{e.line})" for e in checked[:5]],
        assumptions=["Negative tests are detected by assertions on 401/403/Forbidden in test files; tests in another "
                     "repository are not visible."],
    )


M002 = _meta(
    2, "Policy-as-code without tests", "secure-development", "",
    "Authorization policies are kept as code (Rego, Cedar, OpenFGA) but have no policy tests.",
    "Test policies like code: `opa test` with `_test.rego` files, `fga model test` with `.fga.yaml` test files, or "
    "Cedar test cases. Cover at least one allow and one deny per rule, and run them in CI.",
    ("Each policy rule has an allow case and a deny case that run in CI.",),
)

_POLICY_TESTS = {
    "rego": ("Rego", lambda p: p.endswith("_test.rego"), "`_test.rego` tests (`opa test`)"),
    "openfga": ("OpenFGA", lambda p: p.endswith((".fga.yaml", ".fga.yml")), "`.fga.yaml` tests (`fga model test`)"),
    "cedar": ("Cedar", lambda p: p.endswith(".json") and "cedar" in p, "Cedar test cases"),
}


@rule(M002)
def _life_002(ctx: ScanContext) -> Iterator[Finding]:
    for kind, policy_files in sorted(ctx.signals.policy_files.items()):
        if kind not in _POLICY_TESTS or not policy_files:
            continue
        label, is_test, test_name = _POLICY_TESTS[kind]
        if any(is_test(t.lower()) for t in ctx.signals.policy_tests):
            continue
        n = len(policy_files)
        yield ctx.finding(
            M002, policy_files[0], 1,
            f"{n} {label} policy file{'s' if n != 1 else ''} and no {test_name}, so a policy change can silently "
            "turn a deny into an allow.",
            confidence="high", project_key=kind, evidence=policy_files[:5],
        )


M003 = _meta(
    3, "No audit trail for security-relevant actions", "logging", "asvs:16.3.1 asvs:16.3.2",
    "State-changing entrypoints or tools exist, but no audit logging was found.",
    "Record who did what to which resource, and the authorization decision, for every state-changing and "
    "administrative action: user, acting agent, tool or endpoint, resource, decision, and a request or task ID. "
    "Write it to an append-only store that application users cannot modify.",
    ("Deleting a resource produces an audit record naming the user, the resource, and the decision.",),
)


@rule(M003)
def _life_003(ctx: ScanContext) -> Iterator[Finding]:
    if ctx.signals.audit_logging:
        return
    changing = sorted((e for e in ctx.entrypoints if "state-changing" in e.tags), key=lambda e: (e.file, e.line))
    if len(changing) < 3:
        return
    first = changing[0]
    yield ctx.finding(
        M003, first.file, first.line,
        f"{len(changing)} entrypoints or tools change state, but no audit logging was found, so security-relevant "
        "actions cannot be reconstructed after an incident.",
        confidence="low", project_key="*", evidence=[f"{e.id} ({e.file}:{e.line})" for e in changing[:5]],
        assumptions=["Audit logging may live in a gateway, database triggers, or a platform service outside this "
                     "repository."],
    )
