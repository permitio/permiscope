import ast
import re
import time
import unittest
from collections import Counter
from unittest import mock

from tests.helpers import hits, scan_files, temp_dir, write_tree

from permiscope import compliance, engine, standards
from permiscope.model import CATEGORIES, KINDS, SEVERITIES
from permiscope.rules import REGISTRY, RuleMeta, _innermost_arrow, fingerprint, py_function_at, rule, run_rules

PREFIX_CATEGORY = {"AUTHN": "authentication", "AUTHZ": "authorization", "POLICY": "policy", "TOKEN": "tokens",
                   "AGENT": "agentic", "MCP": "mcp", "LIFE": "lifecycle"}


class Catalog(unittest.TestCase):
    """Every registered rule carries complete, consistent metadata."""

    def metas(self):
        return [meta for meta, _ in REGISTRY.values()]

    def test_ids_are_well_formed_and_numbered_without_gaps(self):
        by_prefix = {}
        for rule_id, (meta, fn) in REGISTRY.items():
            m = re.fullmatch(r"PSC-([A-Z]+)-(\d{3})", rule_id)
            self.assertTrue(m, rule_id)
            self.assertEqual(rule_id, meta.id)
            self.assertTrue(callable(fn))
            by_prefix.setdefault(m.group(1), []).append(int(m.group(2)))
        self.assertEqual(set(PREFIX_CATEGORY), set(by_prefix))
        for prefix, numbers in by_prefix.items():
            self.assertEqual(list(range(1, len(numbers) + 1)), sorted(numbers), prefix)

    def test_category_matches_prefix_and_enums_are_valid(self):
        for meta in self.metas():
            with self.subTest(meta.id):
                self.assertEqual(PREFIX_CATEGORY[meta.id.split("-")[1]], meta.category)
                self.assertIn(meta.category, CATEGORIES)
                self.assertIn(meta.kind, KINDS)
                self.assertIn(meta.severity, SEVERITIES)

    def test_text_fields_are_present_and_punctuated(self):
        for meta in self.metas():
            with self.subTest(meta.id):
                self.assertTrue(meta.title.strip())
                self.assertFalse(meta.title.endswith("."), "titles are labels, not sentences")
                for name in ("summary", "remediation"):
                    text = getattr(meta, name)
                    self.assertTrue(text.strip(), name)
                    self.assertTrue(text.rstrip().endswith((".", ")", "`")), f"{name}: {text[-40:]!r}")
                self.assertTrue(meta.tests, "each rule suggests at least one test")
                self.assertTrue(all(t.strip() for t in meta.tests))
        titles = Counter(meta.title for meta in self.metas())
        self.assertEqual([], [t for t, n in titles.items() if n > 1])

    def test_standards_and_topics_resolve(self):
        for meta in self.metas():
            with self.subTest(meta.id):
                for ref in meta.standards:
                    self.assertIn(ref, standards.REFS)
                self.assertTrue(meta.topics, "topics drive the compliance mapping")
                for topic in meta.topics:
                    self.assertIn(topic, compliance.TOPIC_CONTROLS)
                self.assertIsInstance(meta.verify, tuple)
                self.assertIsInstance(meta.references, tuple)

    def test_agentic_and_mcp_rules_describe_their_agentic_impact(self):
        for meta in self.metas():
            if meta.category in ("agentic", "mcp"):
                with self.subTest(meta.id):
                    self.assertTrue(meta.agentic_impact and meta.agentic_impact.endswith("."))

    def test_most_rules_cite_a_standard(self):
        uncited = sorted(meta.id for meta in self.metas() if not meta.standards)
        self.assertEqual(["PSC-AUTHZ-011", "PSC-LIFE-001", "PSC-LIFE-002"], uncited,
                         "cite a CWE, ASVS, or API Top 10 reference for new rules")


class Registration(unittest.TestCase):
    def test_duplicate_rule_id_is_rejected_and_registry_unchanged(self):
        meta, fn = REGISTRY["PSC-AUTHZ-001"]
        clone = RuleMeta(id=meta.id, title="dup", category=meta.category, kind=meta.kind, severity=meta.severity,
                         summary="s.", remediation="r.")
        with self.assertRaisesRegex(ValueError, "duplicate rule id PSC-AUTHZ-001"):
            rule(clone)(lambda ctx: [])
        self.assertIs(meta, REGISTRY["PSC-AUTHZ-001"][0])
        self.assertIs(fn, REGISTRY["PSC-AUTHZ-001"][1])


JS = (
    "function load(req) {\n"
    "  const rows = items.map((r) => {\n"
    "    return db.find(r.id);\n"
    "  });\n"
    "  return rows;\n"
    "}\n"
    "const top = 1;\n"
    "app.get('/x', async (req, res) => {\n"
    "  res.json(await db.all());\n"
    "});\n"
    "audit('same');\n"
    "audit('same');\n"
    "const SECRET = 'sk_live_" + "A" * 24 + "';\n"
)
PY = (
    "def outer():\n"
    "    x = 1\n"
    "    def inner():\n"
    "        return db.query()\n"
    "    return inner\n"
    "\n"
    "TOP = 2\n"
)


def run_with(rule_fn, files=None, rule_id="PSC-AUTHN-001"):
    """Scan ``files`` with ``rule_fn`` as the only registered rule; return (result, ctx)."""
    tmp = temp_dir("psc-rules-")
    write_tree(tmp, files or {"a.js": JS, "m.py": PY})
    meta = REGISTRY[rule_id][0]
    seen = {}

    def wrapper(ctx):
        seen["ctx"] = ctx
        return rule_fn(ctx, meta)

    with mock.patch.dict(REGISTRY, {rule_id: (meta, wrapper)}, clear=True):
        result = engine.scan(tmp)
    return result, seen["ctx"]


class Runner(unittest.TestCase):
    def test_duplicate_locations_collapse_and_identical_lines_get_distinct_fingerprints(self):
        def emit(ctx, meta):
            line = JS.split("\n").index("audit('same');") + 1
            return [
                ctx.finding(meta, "a.js", 1, "first", confidence="high"),
                ctx.finding(meta, "a.js", 1, "same place again", confidence="low"),
                ctx.finding(meta, "a.js", line, "twin", confidence="high"),
                ctx.finding(meta, "a.js", line + 1, "twin", confidence="high"),
            ]

        result, _ = run_with(emit, rule_id="PSC-AUTHZ-001")  # the snippets of JWT rules are masked after the fingerprint
        self.assertEqual([1, 11, 12], sorted(f.location.line for f in result.findings))
        self.assertEqual("first", next(f for f in result.findings if f.location.line == 1).message,
                         "the first finding at a location wins")
        twins = sorted((f for f in result.findings if f.location.line > 1), key=lambda f: f.location.line)
        self.assertEqual(twins[0].location.snippet, twins[1].location.snippet)
        self.assertEqual(fingerprint(twins[0]), twins[0].fingerprint)
        self.assertEqual(fingerprint(twins[1], 1), twins[1].fingerprint)
        self.assertEqual(3, len({f.fingerprint for f in result.findings}))

    def test_only_filter_and_rule_errors(self):
        def boom(ctx, meta):
            raise RuntimeError("kaput")

        result, _ = run_with(boom)
        self.assertEqual([], result.findings)
        self.assertEqual(["PSC-AUTHN-001: RuntimeError: kaput"], result.coverage.rule_errors)

        def leak(ctx, meta):
            yield ctx.finding(meta, "a.js", 1, "kept", confidence="high")
            raise KeyError("token = 'sk_live_" + "A" * 24 + "'")

        result, _ = run_with(leak)
        self.assertEqual(["kept"], [f.message for f in result.findings], "findings made before the failure are kept")
        self.assertNotIn("A" * 24, result.coverage.rule_errors[0])

        tmp = temp_dir("psc-rules-")
        write_tree(tmp, {"a.js": JS})
        self.assertEqual([], engine.scan(tmp, only_rules=["PSC-NOPE-001"]).findings)

    def test_finding_redacts_and_truncates_snippet_and_message(self):
        line = len(JS.rstrip("\n").split("\n"))

        def emit(ctx, meta):
            return [ctx.finding(meta, "a.js", line, "key is sk_live_" + "A" * 24, confidence="medium",
                                severity="low", evidence=["SECRET = 'sk_live_" + "A" * 24 + "'"])]

        result, _ = run_with(emit)
        f = result.findings[0]
        for text in (f.location.snippet, f.message, f.evidence[0]):
            self.assertNotIn("A" * 24, text)
        self.assertEqual(("low", "medium"), (f.severity, f.confidence))
        self.assertEqual(REGISTRY["PSC-AUTHN-001"][0].remediation, f.remediation)

        long_line = "x = '" + "y" * 400 + "'\n"
        result, _ = run_with(lambda ctx, meta: [ctx.finding(meta, "long.py", 1, "m", confidence="low")],
                             {"long.py": long_line}, rule_id="PSC-AUTHZ-001")
        self.assertEqual(240, len(result.findings[0].location.snippet))


class Fingerprint(unittest.TestCase):
    KEYS = {"first": "github_token: ghp_" + "a1" * 18 + "\n", "rotated": "github_token: ghp_" + "b2" * 18 + "\n",
            "other type": "github_token: AKIA" + "QZ7" * 5 + "Q\n"}

    def secret(self, text, **kwargs):
        found = hits(scan_files({"conf.yaml": text}, **kwargs), "PSC-AUTHN-005")
        self.assertEqual(1, len(found))
        return found[0]

    def test_a_different_secret_in_the_same_place_is_a_different_finding(self):
        found = {name: self.secret(text) for name, text in self.KEYS.items()}
        self.assertEqual(3, len({f.fingerprint for f in found.values()}), found)
        self.assertEqual(found["first"].fingerprint, self.secret("# moved\n" + self.KEYS["first"]).fingerprint)
        accepted = {found["first"].fingerprint}
        self.assertEqual("baseline", self.secret(self.KEYS["first"], baseline=accepted).status)
        self.assertEqual("open", self.secret(self.KEYS["other type"], baseline=accepted).status)

    def test_a_replaced_private_key_is_a_different_finding(self):
        def pem(body):
            return self.secret("key: |\n  -----BEGIN PRIVATE KEY-----\n  " + body * 12 + "\n  -----END PRIVATE KEY-----\n")
        self.assertNotEqual(pem("MIIEv").fingerprint, pem("QkZ0x").fingerprint)

    def test_a_hardcoded_signing_secret_is_fingerprinted_by_value(self):
        def secret(value):
            return hits(scan_files({"a.py": f"JWT_SECRET = '{value}'\n"}), "PSC-AUTHN-004")[0]
        first, second = secret("hj3k-first-9921"), secret("zz81-second-4410")
        self.assertEqual(first.location.snippet, second.location.snippet, "the snippet is redacted")
        self.assertNotEqual(first.fingerprint, second.fingerprint)

    def test_suppressing_a_line_does_not_change_its_fingerprint(self):
        line = "const jwt = require('jsonwebtoken');\nconst u = jwt.decode(t);"
        plain = hits(scan_files({"a.js": line + "\n"}), "PSC-AUTHN-001")[0]
        marked = hits(scan_files({"a.js": line + " // permiscope-ignore PSC-AUTHN-001 -- header only\n"}), "PSC-AUTHN-001")[0]
        self.assertEqual(("open", "suppressed"), (plain.status, marked.status))
        self.assertEqual(plain.fingerprint, marked.fingerprint)

    def test_text_that_is_not_valid_unicode_is_fingerprinted_not_fatal(self):
        def emit(ctx, meta):
            return [ctx.finding(meta, "a.js", 1, "m", confidence="high", entrypoint="GET /x\ud800")]

        result, _ = run_with(emit)
        self.assertRegex(result.findings[0].fingerprint, r"^[0-9a-f]{16}$")


class EnclosingFunction(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, cls.ctx = run_with(lambda ctx, meta: [])

    def span(self, path, source, needle):
        start, end = self.ctx.enclosing_function(path, source.index(needle))
        return source[start:end]

    def test_javascript_innermost_function_or_callback(self):
        self.assertEqual("(r) => {\n    return db.find(r.id);\n  }", self.span("a.js", JS, "db.find"))
        self.assertTrue(self.span("a.js", JS, "return rows").startswith("(req) {\n  const rows"))
        self.assertEqual("=> {\n  res.json(await db.all());\n}", self.span("a.js", JS, "db.all"),
                         "an inline route callback is found from the skeleton")
        self.assertEqual(JS, self.span("a.js", JS, "const top"), "top level falls back to the whole file")

    def test_python_innermost_def(self):
        self.assertEqual("    def inner():\n        return db.query()", self.span("m.py", PY, "db.query"))
        self.assertEqual(PY[:PY.index("\n\nTOP")], self.span("m.py", PY, "x = 1"))
        self.assertEqual(PY, self.span("m.py", PY, "TOP"))

    def test_lookups_in_a_large_module_do_not_walk_it_every_time(self):
        source = "".join(f"def f{i}(x):\n    return x\n" for i in range(3000))
        _, ctx = run_with(lambda ctx, meta: [], {"big.py": source})
        mod = ctx.py_modules["big.py"]
        with mock.patch.object(ast, "walk", side_effect=ast.walk) as walk:
            names = [py_function_at(mod, 2 * i + 2).name for i in range(0, 3000, 100)]
            span = ctx.enclosing_function("big.py", source.index("def f2999"))
        self.assertEqual([f"f{i}" for i in range(0, 3000, 100)], names)
        self.assertEqual("def f2999(x):\n    return x", source[span[0]:span[1]])
        self.assertLessEqual(walk.call_count, 1)

    def test_unknown_language_is_the_whole_file(self):
        _, ctx = run_with(lambda ctx, meta: [], {"notes.txt": "hello world\n"})
        self.assertEqual((0, len("hello world\n")), ctx.enclosing_function("notes.txt", 3))


_EXPRESS = {"package.json": '{"dependencies":{"express":"4.21.0","jsonwebtoken":"9.0.2"}}'}
_HEAD = ("const express = require('express');\nconst jwt = require('jsonwebtoken');\nconst app = express();\n"
         "function requireAuth(req, res, next) {\n"
         "  try { req.user = jwt.verify(req.headers.authorization, process.env.S, { algorithms: ['HS256'] }); next(); }\n"
         "  catch (e) { res.status(401).end(); }\n}\n")
_NEXT = {"package.json": '{"dependencies":{"next":"15.4.0","next-auth":"5.0.0"}}',
         "middleware.ts": "import { getToken } from 'next-auth/jwt';\nexport async function middleware(req) {\n"
                          "  if (!(await getToken({ req }))) return NextResponse.redirect('/login');\n}\n"
                          "export const config = { matcher: ['/api/:path*'] };\n"}
# (rule, path, source with a COMMENT line, text that would match the rule's evidence if comments were code)
COMMENTED = (
    ("PSC-AUTHN-012", "app.js", _HEAD + "app.post('/webhooks/stripe', async (req, res) => {\n  // COMMENT\n"
     "  await prisma.order.update({ where: { id: req.body.id }, data: { paid: true } });\n  res.end();\n});\n",
     "TODO: check the stripe-signature header with stripe.webhooks.constructEvent"),
    ("PSC-AUTHZ-003", "app.js", _HEAD + "app.put('/me', requireAuth, async (req, res) => {\n  // COMMENT\n"
     "  res.json(await prisma.user.update({ where: { id: req.user.id }, data: { name: 'x' }, select: { id: true } }));\n});\n",
     "never do user.role = req.body.role here"),
    ("PSC-AUTHZ-008", "app.js", _HEAD + "app.get('/me', requireAuth, async (req, res) => {\n  // COMMENT\n"
     "  const user = await prisma.user.findUnique({ where: { id: req.user.id } });\n  res.json(user);\n});\n",
     "TODO: serialize this"),
    ("PSC-AUTHZ-012", "app/api/invoices/route.ts", "export async function GET() {\n  // COMMENT\n"
     "  return Response.json(await prisma.invoice.findMany({ take: 10 }));\n}\n", "auth() already ran in middleware"),
    ("PSC-TOKEN-003", "app.js", _HEAD + "app.post('/refresh', async (req, res) => {\n  // COMMENT\n"
     "  const p = jwt.verify(req.body.refreshToken, process.env.R);\n  const user = await User.findById(p.sub);\n"
     "  res.json({ t: jwt.sign({ sub: user.id }, process.env.S, { expiresIn: '15m' }) });\n});\n",
     "TODO: revoke(oldToken) when there is a denylist"),
)


class CommentsAreNotCode(unittest.TestCase):
    def test_comment_text_neither_hides_nor_creates_a_finding(self):
        for rule_id, path, source, comment in COMMENTED:
            with self.subTest(rule_id):
                manifest = _NEXT if path.endswith(".ts") else _EXPRESS
                plain = scan_files({**manifest, path: source.replace("COMMENT", "note")})
                noted = scan_files({**manifest, path: source.replace("COMMENT", comment)})
                self.assertEqual([f.location.line for f in hits(plain, rule_id)],
                                 [f.location.line for f in hits(noted, rule_id)])
                self.assertEqual(rule_id != "PSC-AUTHZ-003", bool(hits(plain, rule_id)), "the control behaves as designed")


class Time(unittest.TestCase):
    """Rules take time in proportion to the source, however often a pattern repeats in it. Only the rules are timed."""

    JS = ("import a \n", "const { a, \n", "const c = jwt.decode(t);\n", "const c = jwt.decode(t); jwt.verify(t, k);\n",
          "function f(t) { jwt.decode(t); verify(t); }\n", "const t%d = read(); const c%d = jwt.decode(t%d);\n",
          "const u = jwtDecode(t); req.user = u;\n", "jwt.verify(t, k);\n", "jwt.sign({ a }, k);\n",
          "const p = { sub: 1 }; jwt.sign(p, k, opts);\n", "req.session.userId = u; regenerate();\n", "req.session.userId = u;\n",
          "const u = new User(req.body); u.save();\n", "const { role } = req.body; if (role === 'admin') { a(); }\n",
          "User.create({ email, password: req.body.password });\n", "createHash('md5').update(password);\n",
          "const d%d = createHash('md5').update(password).digest(); bcrypt.hash(d%d, 10);\n", "const u%d = req.headers['x-user-id'];\n",
          "app.post('/u%d', (req, res) => { req.body = S.parse(req.body); new User(req.body).save(); });\n")
    PY = ("hashlib.md5(password).hexdigest()\n", "jwt.decode(t, k, options=opts)\n", "def f(t):\n    return jwt.decode(t, k)\n",
          "def f(t):\n    c = jwt.decode(t, options={'verify_signature': False})\n    verify(t)\n    return c['iss'] == I\n",
          "for i in x:\n    permit.check(u, 'a', i)\n", "request.session['user_id'] = u\n",
          "u = request.headers.get('x-user-id')\n", "bcrypt.hashpw(hashlib.sha256(password).digest(), salt)\n")

    def seconds(self, path, source):
        spent = []

        def timed(*args):
            start = time.perf_counter()
            found = run_rules(*args)
            spent.append(time.perf_counter() - start)
            return found

        with mock.patch.object(engine, "run_rules", timed):
            scan_files({**_EXPRESS, path: source})
        return spent[0]

    def test_time_grows_with_the_source_and_not_with_its_square(self):
        js = "const jwt = require('jsonwebtoken');\nconst { jwtDecode } = require('jwt-decode');\n"
        py = "import hashlib, jwt\n"
        for path, head, lines in (("app.js", js, self.JS), ("m.py", py, self.PY)):
            for line in lines:
                count = 10_000 // len(line)
                source = [line.replace("%d", str(i)) for i in range(4 * count)]
                with self.subTest(line=line, count=count):
                    for _attempt in range(3):  # a busy machine can slow one run down, but not the same one three times
                        small = self.seconds(path, head + "".join(source[:count]))
                        large = self.seconds(path, head + "".join(source))
                        # Four times the source takes 4 times as long when the rules are linear, and 16 when quadratic.
                        if large < 8 * max(small, 0.04):
                            break
                    else:
                        self.fail(f"{small:.3f}s became {large:.3f}s")


class InnermostArrow(unittest.TestCase):
    def test_nested_arrows(self):
        skel = "a(() => { b(); c(() => { d(); }); });"
        inner = _innermost_arrow(skel, skel.index("d()"))
        self.assertEqual("=> { d(); }", skel[inner[0]:inner[1]])
        outer = _innermost_arrow(skel, skel.index("b()"))
        self.assertEqual("=> { b(); c(() => { d(); }); }", skel[outer[0]:outer[1]])

    def test_function_expressions_with_and_without_return_types(self):
        for skel in ("x = function (a, b) { body(); };", "x = async function named(a): Promise<void> { body(); };"):
            with self.subTest(skel):
                s, e = _innermost_arrow(skel, skel.index("body"))
                self.assertTrue(skel[s:e].startswith("function"))
                self.assertTrue(skel[s:e].endswith("{ body(); }"))

    def test_outside_any_block(self):
        skel = "const a = 1; f(() => { g(); });"
        self.assertIsNone(_innermost_arrow(skel, skel.index("a = 1")))
        self.assertIsNone(_innermost_arrow(skel, len(skel) - 1))


if __name__ == "__main__":
    unittest.main()
