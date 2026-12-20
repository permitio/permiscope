"""One hostile or odd file must not stop the scan, hide the other files' findings, or make it hang."""

import json
import re
import time
import unittest
from functools import lru_cache
from pathlib import Path
from unittest import mock

from tests.helpers import hits, scan_files

from permiscope import lexer
from permiscope.config import Config
from permiscope.extract_py import extract_py
from permiscope.files import FileSet
from permiscope.report import render
from permiscope.signals import CLIENT_DIRECTIVE

GOOD = {"good.py": (
    "from fastapi import FastAPI\napp = FastAPI()\n"
    "@app.delete('/admin/users/{id}')\ndef remove(id: str):\n    db.query(User).filter(User.id == id).delete()\n")}
EXPRESS = "const express = require('express');\nconst app = express();\n"
FLASK = "from flask import Flask\napp = Flask(__name__)\n"
DRF_URLS = "from django.urls import path\nfrom v import V\nurlpatterns = [path('x/', V.as_view())]\n"


def padded(text):
    """Short lines after ``text`` keep the average below the minified-file cutoff."""
    return text + "\n" + "//x\n" * (len(text) // 250 + 1)


ODD_FILES = {
    "deep manifest": {"package.json": "[" * 200_000},
    "lockfile that is a list": {"package.json": '{"dependencies":{"express":"^4"}}', "package-lock.json": "[]"},
    "lockfile packages that are a list": {"package.json": '{"dependencies":{"express":"^4"}}', "package-lock.json": '{"packages":[1]}'},
    "methods that are None": {"bad.py": FLASK + "@app.route('/x', methods=[None])\ndef x(): pass\n"},
    "methods that are a number": {"bad.py": FLASK + "@app.route('/x', methods=5)\ndef x(): pass\n"},
    "methods that are a list": {"bad.py": "from fastapi import FastAPI\napp = FastAPI()\n@app.api_route('/x', methods=[['GET']])\ndef x(): pass\n"},
    "api_view of a number": {"u.py": DRF_URLS.replace("V.as_view()", "V"), "v.py": "from rest_framework.decorators import api_view\n@api_view(5)\ndef V(r): pass\n"},
    "require_http_methods of numbers": {"u.py": DRF_URLS.replace("V.as_view()", "V"), "v.py": "@require_http_methods([1, 2])\ndef V(r): pass\n"},
    "action methods that are numbers": {"u.py": DRF_URLS, "v.py": (
        "from rest_framework.viewsets import ViewSet\nclass V(ViewSet):\n  @action(detail=True, methods=[1])\n  def f(self, r): pass\n")},
    "long attribute chain": {"bad.py": "x = a" + ".a" * 3000 + "()\n"},
    "long call chain": {"bad.py": FLASK + "@app.route('/x')\ndef x():\n    return a" + ".f()" * 1500 + "\n"},
    "long decorator": {"bad.py": FLASK + "@" + "a." * 2000 + "b\n@app.route('/x')\ndef x(): pass\n"},
    "long expression": {"models.py": "class A(Base):\n  tenant_id = Column(1)\nQ = " + "+".join(["1"] * 100_000) + "\n"},
    "deep unary": {"models.py": "class A(Base):\n  tenant_id = Column(1)\nx = " + "-" * 50_000 + "1\n"},
    "deep destructuring": {"bad.js": padded(EXPRESS + "app.get('/x', (req, res) => {\n const " + "{a:" * 1500 + "{b}" + "}" * 1500 + " = req.body;\n});")},
    "deep middleware array": {"bad.js": padded(EXPRESS + "app.use(" + "[" * 1500 + "mw" + "]" * 1500 + ");")},
    "lone surrogate": {"bad.js": EXPRESS + "app.delete('/admin/\\ud800', (req, res) => { prisma.user.delete({ where: { id: req.params.id } }); });\n"},
    "unsupported settings": {"settings.py": "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': 5}\nMIDDLEWARE = 'x'\n", "u.py": DRF_URLS,
                             "v.py": "from rest_framework.views import APIView\nclass V(APIView):\n  def get(self, r): pass\n"},
}


class Isolation(unittest.TestCase):
    def test_an_odd_file_does_not_stop_the_scan(self):
        for name, files in ODD_FILES.items():
            with self.subTest(case=name):
                result = scan_files({**GOOD, **files})
                self.assertEqual(["good.py"], [f.location.path for f in hits(result, "PSC-AUTHN-011") if f.location.path == "good.py"])
                for fmt in ("terminal", "md", "json"):
                    render(result, fmt).encode("utf-8")

    def test_a_failing_step_is_recorded_and_the_rest_of_the_scan_is_kept(self):
        app = EXPRESS + "app.delete('/admin/x/:id', (req, res) => prisma.user.delete({ where: { id: req.params.id } }));\n"
        targets = ("discover.discover", "extract_js._Registrations", "extract_js._nest_file", "extract_js._next_file", "extract_js._trpc_file",
                   "extract_py._emit_web", "extract_py._django_entry", "extract_agents._Js.file_tools", "extract_agents._Py.module_tools",
                   "assess._python_tenancy")
        files = {**GOOD, "app.js": app, "a.controller.ts": "@Controller('x')\nclass X { @Get() a() {} }\n",
                 "app/x/route.ts": "export async function GET() {}\n", "trpc.ts": "const r = { a: publicProcedure.query(() => 1) };\n",
                 "urls.py": "from django.urls import path\nfrom views import v\nurlpatterns = [path('x/', v)]\n", "views.py": "def v(request): pass\n",
                 "mcp.ts": "import { McpServer } from '@modelcontextprotocol/sdk';\nserver.tool('x', () => 1);\n",
                 "models.py": "class A(Base):\n  tenant_id = Column(1)\n"}
        for target in targets:
            module = "permiscope." + ("engine.discover" if target == "discover.discover" else target)
            with self.subTest(step=target), mock.patch(module, side_effect=RuntimeError("boom")):
                result = scan_files(files)
                self.assertTrue(result.entrypoints)
                self.assertTrue(any("RuntimeError" in e for e in result.coverage.parse_errors), result.coverage.parse_errors)


@lru_cache(maxsize=None)
def machine_factor():
    """How much slower this machine and interpreter are than the ones the limits were set on, which took 6 ms; at least 1."""
    text = "name = call(argument); other.method('text', [1, 2])\n" * 1500

    def work():
        start = time.perf_counter()
        depth = sum({"(": 1, ")": -1}.get(ch, 0) for ch in text)
        words = [m.group(1) for m in re.finditer(r"([A-Za-z_]\w*)\s*\(", text)]
        assert depth == 0 and len(words) == 3000
        return time.perf_counter() - start

    return max(1.0, min(work() for _ in range(5)) / 0.006)


class Time(unittest.TestCase):
    """Inputs that used to take minutes. Each runs in milliseconds when nothing is quadratic."""

    def assert_quick(self, files, seconds=4.0):
        limit, spent = seconds * machine_factor(), []
        for _attempt in range(3):  # a busy machine can slow one run down, but not the same one three times
            start = time.perf_counter()
            result = scan_files(files)
            spent.append(time.perf_counter() - start)
            if spent[-1] < limit:
                break
        self.assertLess(min(spent), limit)
        return result

    def test_long_lines_in_handlers(self):
        blob = "a" * 200_000
        self.assert_quick({"app.py": FLASK + f"@app.route('/x')\ndef x():\n    y = '{blob}'\n    return y\n"})
        self.assert_quick({"app.js": padded(EXPRESS + f"app.get('/x', (req, res) => {{\n const y = '{blob}';\n res.send(y);\n}});")})

    def test_blank_lines(self):
        self.assert_quick({"app.py": FLASK + "@app.route('/x')\ndef x():\n    y = 1\n" + "\n" * 40_000 + "    return y\n"})
        self.assert_quick({"app.js": EXPRESS + "app.get('/x', (req, res) => {\n" + "\n" * 40_000 + "});\n"})
        self.assert_quick({"pyproject.toml": "[project]\n" + "\n" * 80_000, "setup.cfg": "[x]\n" + "\n" * 80_000, "Pipfile": "[packages]\n" + "\n" * 80_000})

    def test_unfinished_and_unbalanced_source(self):
        for text in ("dependencies = [\n" * 5000,):
            self.assert_quick({"pyproject.toml": text})
        for text in ("const a = (\n" * 8000, "const app = express()\n" + "app.get(\n" * 8000, "import a \n" * 20_000, "class a \n" * 20_000,
                     padded("(/[" * 40_000), padded("const {" * 40_000), padded("const a: " * 8000), "function f(a) : b \n" * 10_000, "const a=b\n " * 20_000, "const a=b " * 20_000, "export const config = {" * 5000):
            with self.subTest(text=text[:24]):
                self.assert_quick({"app.js": EXPRESS + text}, 2)
        self.assert_quick({"app.ts": EXPRESS + "function f(a) : b \n" * 10_000}, 2)

    def test_hostile_schema_files(self):
        chain = "".join(f"model M{i} {{\n a M{i + 1} @relation(fields: [x])\n}}\n" for i in range(15_000)) + "model M15000 {\n userId Int\n}\n"
        for path, text in (
            ("p.prisma", "model A {\n" * 20_000), ("p.prisma", "model A {\n" * 20_000 + "}\n" * 20_000), ("p.prisma", "/*\n" * 60_000),
            ("p.prisma", padded("model A {\n a B " + "@relation(fields:[" * 15_000 + "\n}")),
            ("p.prisma", padded("model A {\n " + "@@id([" * 40_000 + "\n}")), ("p.prisma", chain),
            ("s.sql", "CREATE TABLE a (" * 30_000), ("s.sql", "CREATE TABLE a (\n" * 20_000 + ")\n" * 20_000), ("s.sql", "/*\n" * 100_000),
            ("s.sql", "CREATE TABLE a ('\\'" * 20_000), ("s.sql", "CREATE POLICY a " * 20_000),
            ("t.js", "pgTable('a', {\n" * 30_000), ("t.js", "pgTable('a', {\n" * 10_000 + "})\n" * 10_000),
            ("e.ts", "@Entity() class A {\n" * 30_000), ("e.ts", padded("@Entity('a' " * 20_000)), ("e.ts", "@Entity() class A \n" * 20_000),
        ):
            with self.subTest(path=path, text=text[:24]):
                self.assert_quick({path: text})

    def test_many_checks_in_a_gate(self):
        refuse = "return NextResponse.json({}, { status: 403 });"
        head = ('import { NextResponse } from "next/server";\nimport { auth } from "@/auth";\nexport default auth((req) => {\n'
                "  const pathname = req.nextUrl.pathname;\n  const role = req.auth?.user.role;\n")
        write = "  return Response.json(await db.payout.create({ data: {} }));\n}\n"
        for checks in (f'  if (pathname.startsWith("/z") && role !== "admin") {{ {refuse} }}\n' * 1500,
                       f'  try {{ if (role !== "admin") {{ {refuse} }} }} catch (e) {{ log(e); }}\n' * 1500,
                       f'  if (role !== "admin" && q) {{ {refuse} }} else\n' * 1500 + "  x();\n"):
            with self.subTest(checks=checks[:60]):
                self.assert_quick({"middleware.ts": head + checks + "});\n", "app/api/admin/x/route.ts": "export async function POST(req) {\n" + write,
                                   "package.json": '{"dependencies": {"next": "15.2.4"}}'}, 2)
        gate = "export async function gate(session) {\n" + '  if (session.user.role !== "a") return;\n  if (x) {\n    throw 1;\n  }\n' * 400 + "}\n"
        self.assert_quick({"lib/guards.ts": gate, "package.json": '{"dependencies": {"next": "15.2.4"}}', "app/api/admin/x/route.ts": (
            'import { gate } from "@/lib/guards";\nexport async function POST(req) {\n  const session = await auth();\n  await gate(session);\n' + write)}, 2)

    def test_many_routes(self):
        n = 1000
        source = "from fastapi import FastAPI\napp = FastAPI()\n" + "".join(
            f"@app.get('/x{i}')\n@cached\ndef f{i}():\n    return 1\n" for i in range(n))
        files = FileSet.from_mapping(Path("."), {"a.py": source.encode()}, Config(), "test")
        start = time.perf_counter()
        self.assertEqual(n, len(extract_py(files, Config()).entrypoints))
        self.assertLess(time.perf_counter() - start, 2 * machine_factor())
        self.assert_quick({"a.controller.ts": "@Controller('x')\nexport class X {\n" + "".join(
            f"  @Get('p{i}')\n  @Roles('a')\n  m{i}(@Param('id') id: string) {{ return 1; }}\n" for i in range(n)) + "}\n"}, 12)
        self.assert_quick({"a.js": EXPRESS + "".join(f"app.use('/p{i}', mw{i});\napp.get('/p{i}', (req, res) => {{ res.json({{}}); }});\n" for i in range(600))}, 12)

    def test_many_composed_route_decorators(self):
        nested = "".join(f"function f{i}() {{\n" for i in range(4000)) + "applyDecorators(Get('a'));\n" * 4000 + "}\n" * 4000
        uses = "".join(f"  @f0('p{i}')\n  m{i}() {{ return 1; }}\n" for i in range(4000))
        result = self.assert_quick({"a.ts": nested, "a.controller.ts": "@Controller('x')\nexport class X {\n" + uses + "}\n"}, 4)
        self.assertEqual((2, 4000), (result.coverage.files_analyzed, result.coverage.routes_unread))

    def test_many_procedures(self):
        head = "import { initTRPC } from '@trpc/server';\nconst t = initTRPC.create();\n"
        for procs in ("\n".join(f"  p{i}: authed.query(() => {i})," for i in range(2000)), "\n".join(f"  p{i}," for i in range(2000)),
                      "\n".join(f"  p{i}: t.procedure.use(isAuthed).query(() => {i})," for i in range(1000)), "\n".join(f"  p{i}: base{i}.query(() => {i})," for i in range(4000))):
            with self.subTest(procs=procs[:30]):
                self.assert_quick({"r.ts": f"{head}const isAuthed = t.middleware(({{ next }}) => next());\nconst authed = t.procedure.use(isAuthed);\nexport const r = t.router({{\n{procs}\n}});\n"}, 1.5)
        chain = "".join(f"const c{i} = " + (f"c{i - 1}" if i else "t.procedure") + f".concat(c{i - 1})" * 12 + ";\n" for i in range(8))
        for text in (chain + "export const r = t.router({ a: c7.query(() => 1) });\n", "const a = b.use(x);\nconst b = a.use(y);\nexport const r = t.router({ z: a.query(() => 1) });\n",
                     "t.router({a:\n" * 3000 + "1" + "})\n" * 3000, "a:b.c({\n" * 4000 + "})\n" * 4000 + ".query(x)", "x: a.query(\n" * 4000 + ")\n" * 4000, "x: t.procedure.query(\n" * 4000 + ")\n" * 4000,
                     "const x = t.router({ a: foo.query(() => 1) }); {" + "procedure " * 40_000 + "}", "t.router({ a: b" + ".c" * 20_000 + " })",
                     "t.router({ a: x" + ".query(y)" * 4000 + " })", "const t = " * 8000, "a:" * 20_000, "t.router({ a: {\n" * 2000 + "}})\n" * 2000):
            with self.subTest(text=text[:40]):
                result = self.assert_quick({"r.ts": padded(head + text)}, 2)
                self.assertEqual(1, result.coverage.files_analyzed, "skipped, so nothing was measured")

    def test_mounts_that_repeat_or_include_themselves(self):
        self.assert_quick({"a.py": "from fastapi import FastAPI, APIRouter\napp = FastAPI()\nr = APIRouter()\n" + "r.include_router(r)\n" * 30
                           + "app.include_router(r)\n@r.get('/x')\ndef x(): return 1\n"})
        self.assert_quick({"p/urls.py": "from django.urls import path, include\nurlpatterns = [" + "path('x/', include('p.urls'))," * 30 + "]\n",
                           "q/urls.py": "from django.urls import path, include\nurlpatterns = [path('', include('p.urls'))]\n"})
        dag = EXPRESS + "".join(f"const r{i} = express.Router();\n" for i in range(8)) + "".join(f"app.use('/p{k}', r0);\n" for k in range(6))
        dag += "".join(f"r{i}.use('/q{k}', r{i + 1});\n" for i in range(7) for k in range(6)) + "r7.get('/x', (req, res) => res.json({}));\n"
        result = self.assert_quick({"a.js": dag}, 8)
        self.assertTrue(any("mounted in more than" in n for n in result.coverage.notes), result.coverage.notes)

    def test_hostile_next_matchers(self):
        for matcher in ("/(?!x)(a|a)*b", "/(?!a{99999999999999999999})", "/((a+)+)+$"):
            with self.subTest(matcher=matcher):
                self.assert_quick({"middleware.ts": f"export function middleware(req) {{ if (!req.cookies.get('session')) return NextResponse.redirect(new URL('/login', req.url)); }}\nexport const config = {{ matcher: ['{matcher}'] }};\n",
                                   f"app/{'a' * 40}/route.ts": "export async function GET() { return Response.json({}); }\n"})

    def test_client_directive(self):
        start = time.perf_counter()
        for head in ("/" * 5000, "/* a */" * 5000, "// a\n" * 5000, " " * 5000, "/*" * 5000, "*/" * 5000):
            self.assertFalse(CLIENT_DIRECTIVE.match(head + "\nimport x"))
        self.assertLess(time.perf_counter() - start, 0.5 * machine_factor())
        for head in ("", "\n\n", "// banner\n", "/* a */ /* b **/\n// c\n", "/*\n * multi\n */\n"):
            self.assertTrue(CLIENT_DIRECTIVE.match(head + "'use client';\n"))
            self.assertTrue(CLIENT_DIRECTIVE.match(head + '"use client"\n'))

    def test_bracket_matching_agrees_with_a_direct_scan(self):
        def direct(skel, i):
            stack = []
            for j in range(i, len(skel)):
                if skel[j] in "([{":
                    stack.append(skel[j])
                elif skel[j] in ")]}":
                    if not stack or stack[-1] + skel[j] not in ("()", "[]", "{}"):
                        return -1
                    stack.pop()
                    if not stack:
                        return j
            return -1

        import itertools
        import random

        rng = random.Random(7)
        samples = ["".join(p) for n in range(6) for p in itertools.product("({)}", repeat=n)]
        samples += ["".join(rng.choice("([{)]}a ") for _ in range(400)) for _ in range(60)]
        for skel in samples:
            for i, ch in enumerate(skel):
                if ch in "([{":
                    self.assertEqual(direct(skel, i), lexer.find_matching(skel, i), (skel, i))


class Json(unittest.TestCase):
    def test_reports_of_odd_files_are_valid_json(self):
        result = scan_files({**GOOD, **ODD_FILES["lone surrogate"]})
        json.loads(render(result, "json"))
        json.loads(render(result, "sarif"))


class DeepConditions(unittest.TestCase):
    def test_a_helper_whose_condition_is_too_deep_keeps_the_routes_of_the_file(self):
        app = ("from fastapi import Depends, FastAPI, HTTPException\nfrom .auth import get_current_user\napp = FastAPI()\n\ndef require_admin(user):\n"
               "    if CONDITION:\n        raise HTTPException(status_code=403)\n\n@app.post('/admin/payouts')\n"
               "def payouts(body: dict, user=Depends(get_current_user)):\n    require_admin(user)\n    Payout.objects.create(amount=body['amount'])\n")
        for condition in ("user" + ".a" * 400 + ".role != 'admin'", "not " * 1200 + "user.is_staff", " + ".join(["a"] * 400) + " != user.role"):
            with self.subTest(condition=condition[:12]):
                result = scan_files({"app/main.py": app.replace("CONDITION", condition), "requirements.txt": "fastapi\n"})
                self.assertEqual(["/admin/payouts"], [ep.path for ep in result.entrypoints])
                self.assertEqual([], result.coverage.parse_errors)


class DeepJson(unittest.TestCase):
    SERVER = {"server.py": (
        "import subprocess\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP('ops')\n@mcp.tool()\ndef run_shell(command: str) -> str:\n"
        "    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout\nmcp.run(transport='streamable-http')\n")}

    def test_one_unreadable_json_file_keeps_the_other_results(self):
        def loads(text):
            raise RecursionError("maximum recursion depth exceeded")

        with mock.patch("permiscope.extract_agents.json.loads", loads):  # how deep is too deep depends on the interpreter
            result = scan_files({**self.SERVER, "data/deep.json": "[[1]]"})
        self.assertTrue(hits(result, "PSC-AGENT-003"))
        self.assertTrue(hits(result, "PSC-MCP-001"))
        self.assertEqual(1, len(result.coverage.parse_errors))
        self.assertIn("data/deep.json", result.coverage.parse_errors[0])


if __name__ == "__main__":
    unittest.main()
