import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'plugins' / 'permiscope' / 'skills' / 'permiscope' / 'scripts'))

import random
import re
import time
import unittest

from permiscope import lexer


def newline_positions(text):
    return [i for i, ch in enumerate(text) if ch in "\r\n"]


class InvariantMixin:
    def assertAligned(self, src):
        stripped, skel, _ = lexer.lex_js(src)
        self.assertEqual(len(stripped), len(src))
        self.assertEqual(len(skel), len(src))
        self.assertEqual(newline_positions(stripped), newline_positions(src))
        self.assertEqual(newline_positions(skel), newline_positions(src))
        self.assertEqual(stripped, lexer.strip_comments_js(src))
        self.assertEqual(skel, lexer.skeleton_js(src))
        return stripped, skel


class Matching(InvariantMixin, unittest.TestCase):
    def test_nested_parens_braces(self):
        src = "f(a, {b: [1, (2)]}, () => { g(); })"
        _, skel = self.assertAligned(src)
        self.assertEqual(lexer.find_matching(skel, src.index("(")), len(src) - 1)
        brace = src.index("{")
        self.assertEqual(lexer.find_matching(skel, brace), src.index("}"))
        bracket = src.index("[")
        self.assertEqual(lexer.find_matching(skel, bracket), src.index("]"))
        arrow_body = src.index("{ g")
        self.assertEqual(lexer.find_matching(skel, arrow_body), len(src) - 2)

    def test_string_with_parens_ignored(self):
        src = "f(\")\", '(', \"{[\", `)]}`) + g()"
        _, skel = self.assertAligned(src)
        self.assertEqual(lexer.find_matching(skel, 1), src.index(") +"))

    def test_template_literal_expression_kept(self):
        src = "const key = `perm:${userId}`;"
        _, skel = self.assertAligned(src)
        self.assertIn("userId", skel)
        self.assertNotIn("perm", skel)
        self.assertEqual(skel, "const key = `     ${userId}`;")

    def test_template_braces_inside_expression(self):
        src = "f(`a ${ {x: 1}.x } b`, y)"
        _, skel = self.assertAligned(src)
        self.assertEqual(lexer.find_matching(skel, 1), len(src) - 1)
        self.assertIn("{x: 1}.x", skel)

    def test_unbalanced_and_mismatched_return_minus_one(self):
        self.assertEqual(lexer.find_matching(lexer.skeleton_js("f(a, b"), 1), -1)
        self.assertEqual(lexer.find_matching(lexer.skeleton_js("f(a]"), 1), -1)
        self.assertEqual(lexer.find_matching("abc", 0), -1)
        self.assertEqual(lexer.find_matching("()", -1), -1)
        self.assertEqual(lexer.find_matching("()", 5), -1)

    def test_brackets_in_regex_and_comments_ignored(self):
        src = "check(/[)\\]}]+/.test(s) /* ) */, b // )\n)"
        _, skel = self.assertAligned(src)
        self.assertEqual(lexer.find_matching(skel, src.index("(")), len(src) - 1)


class Regex(InvariantMixin, unittest.TestCase):
    def test_regex_literal_with_quote_does_not_break_matching(self):
        src = "x.replace(/\"/g, '')"
        _, skel = self.assertAligned(src)
        self.assertEqual(lexer.find_matching(skel, src.index("(")), len(src) - 1)
        self.assertEqual(skel, "x.replace(/ /g, '')")

    def test_division_is_not_regex(self):
        src = "const r = a / b / c; f(')')"
        _, skel = self.assertAligned(src)
        self.assertTrue(skel.startswith("const r = a / b / c; f("))
        self.assertEqual(lexer.find_matching(skel, src.index("f(") + 1), len(src) - 1)

    def test_division_after_closing_paren_bracket_and_number(self):
        src = "x = (a + b) / 2 / arr[i] / 3; g(\"/\")"
        _, skel = self.assertAligned(src)
        self.assertIn("(a + b) / 2 / arr[i] / 3;", skel)
        self.assertEqual(lexer.find_matching(skel, src.index("g(") + 1), len(src) - 1)

    def test_division_after_string_and_template(self):
        src = "y = 'a'.length / 2 / `b`.length; h(1)"
        _, skel = self.assertAligned(src)
        self.assertIn(".length / 2 / `", skel)
        self.assertEqual(lexer.find_matching(skel, src.index("h(") + 1), len(src) - 1)

    def test_regex_after_keyword(self):
        src = "function f(s) { return /[)}]/.test(s); }"
        _, skel = self.assertAligned(src)
        self.assertEqual(lexer.find_matching(skel, src.index("{")), len(src) - 1)
        self.assertIn("return /    /.test(s)", skel)

    def test_keyword_as_property_is_not_regex_context(self):
        src = "a = obj.return / 2 / 3; f()"
        _, skel = self.assertAligned(src)
        self.assertIn("obj.return / 2 / 3;", skel)

    def test_regex_at_start_of_file_and_after_operators(self):
        for src in ["/a(b/.test(x)", "x = /\\(/g", "y = c || /\\)/.exec(z)", "f(a, /[(]/)"]:
            with self.subTest(src=src):
                _, skel = self.assertAligned(src)
                self.assertEqual(skel.count("("), skel.count(")"))

    def test_slash_inside_class_and_escaped_slash(self):
        src = "s.split(/[/]/); u.match(/https?:\\/\\//); // tail"
        stripped, skel = self.assertAligned(src)
        self.assertEqual(lexer.find_matching(skel, src.index("(")), src.index(");"))
        self.assertEqual(skel.rstrip(), "s.split(/   /); u.match(/           /);")
        self.assertIn("/https?:\\/\\//", stripped)
        self.assertNotIn("tail", stripped)

    def test_regex_flags_kept_as_code(self):
        _, skel = self.assertAligned("const re = /ab+c/gi;")
        self.assertEqual(skel, "const re = /    /gi;")

    def test_unterminated_regex_falls_back_to_division(self):
        src = "a = b\n  / c; f(')')\n"
        _, skel = self.assertAligned(src)
        self.assertEqual(lexer.find_matching(skel, src.index("f(") + 1), src.index("')')") + 3)


class Comments(InvariantMixin, unittest.TestCase):
    def test_url_in_string_not_comment(self):
        src = "const u = 'http://a'; // real comment"
        stripped, skel = self.assertAligned(src)
        self.assertTrue(stripped.startswith("const u = 'http://a';"))
        self.assertNotIn("real", stripped)
        self.assertEqual(skel.rstrip(), "const u = '        ';")

    def test_block_comment_newlines_preserved(self):
        src = "a /* x\ny */ b"
        stripped, _ = self.assertAligned(src)
        self.assertEqual(stripped, "a     \n     b")

    def test_comment_markers_inside_template(self):
        src = "t = `// not ${x /* c */} /* nope */`; done()"
        stripped, skel = self.assertAligned(src)
        self.assertIn("// not ${x", stripped)
        self.assertIn("/* nope */", stripped)
        self.assertNotIn("/* c */", stripped)
        self.assertIn("${x", skel)
        self.assertTrue(stripped.endswith("done()"))

    def test_hashbang_blanked(self):
        src = "#!/usr/bin/env node\nmain()"
        stripped, _ = self.assertAligned(src)
        self.assertEqual(stripped, " " * 19 + "\nmain()")

    def test_unterminated_block_comment(self):
        src = "a(); /* never closed (\n{"
        stripped, _ = self.assertAligned(src)
        self.assertEqual(stripped, "a(); " + " " * (src.index("\n") - 5) + "\n ")


class Templates(InvariantMixin, unittest.TestCase):
    def test_nested_templates(self):
        src = "const s = `a ${ `b ${c} d` } e ${f({g: 1})}`; call(x)"
        _, skel = self.assertAligned(src)
        self.assertIn("${c}", skel)
        self.assertIn("${f({g: 1})}", skel)
        for word in ("a ", "b ", " d", " e "):
            self.assertNotIn("`" + word, skel)
        self.assertEqual(lexer.find_matching(skel, src.index("call(") + 4), len(src) - 1)
        self.assertEqual(lexer.find_matching(skel, src.index("f(") + 1), src.index("})}") + 1)

    def test_strings_inside_template_expression(self):
        src = "t = `${ \"}\" + '`' + `x` }`; ok()"
        _, skel = self.assertAligned(src)
        self.assertTrue(skel.endswith("`; ok()"))
        self.assertEqual(lexer.find_matching(skel, src.index("ok(") + 2), len(src) - 1)

    def test_escaped_backtick_and_dollar(self):
        src = "t = `\\` \\${x} $notexpr`; g()"
        _, skel = self.assertAligned(src)
        self.assertNotIn("x", skel[: skel.index("; g()")])
        self.assertTrue(skel.endswith("; g()"))

    def test_multiline_template_preserves_newlines(self):
        src = "q = `line1\nline2 ${a}\r\nline3`;\nf()"
        _, skel = self.assertAligned(src)
        self.assertEqual(skel, "q = `     \n      ${a}\r\n     `;\nf()")

    def test_regex_inside_template_expression(self):
        src = "t = `${/[}`]/.test(s) ? 'y' : 'n'}`; h()"
        _, skel = self.assertAligned(src)
        self.assertTrue(skel.endswith("`; h()"))


class Skeleton(InvariantMixin, unittest.TestCase):
    def test_quotes_kept_contents_blanked(self):
        _, skel = self.assertAligned("a = \"ab\" + 'c\\'d';")
        self.assertEqual(skel, "a = \"  \" + '    ';")

    def test_strip_keeps_literals(self):
        src = "a = \"x // y\" + /re/ + `t`; // c"
        stripped, _ = self.assertAligned(src)
        self.assertEqual(stripped.rstrip(), "a = \"x // y\" + /re/ + `t`;")

    def test_unicode_lengths_preserved(self):
        content = "ünï\u00e7ode 😀"
        comment = "// コメント"
        src = "const é = '" + content + "'; " + comment + "\nf(é)"
        _, skel = self.assertAligned(src)
        self.assertEqual(skel, "const é = '" + " " * len(content) + "'; " + " " * len(comment) + "\nf(é)")

    def test_string_line_continuation(self):
        src = "s = 'a\\\nb'; f()"
        _, skel = self.assertAligned(src)
        self.assertEqual(skel, "s = '  \n '; f()")


class Args(InvariantMixin, unittest.TestCase):
    def test_split_args_route(self):
        src = "app.get('/a/:id', auth, (req,res)=>{ res.json({ok: true, n: [1,2]}) })"
        _, skel = self.assertAligned(src)
        open_idx = src.index("(")
        close_idx = lexer.find_matching(skel, open_idx)
        self.assertEqual(close_idx, len(src) - 1)
        spans = lexer.split_args(skel, open_idx, close_idx)
        self.assertEqual(len(spans), 3)
        self.assertEqual(lexer.string_literal(src, *spans[0]), "/a/:id")
        self.assertEqual(src[spans[1][0] : spans[1][1]], "auth")
        self.assertTrue(src[spans[2][0] : spans[2][1]].startswith("(req,res)=>{"))
        self.assertTrue(src[spans[2][0] : spans[2][1]].endswith("}) }"))

    def test_trailing_comma_and_empty_args(self):
        for src, count in [("f(a, b,)", 2), ("f()", 0), ("f(   )", 0), ("f(\n  a,\n  b,\n)", 2)]:
            with self.subTest(src=src):
                skel = lexer.skeleton_js(src)
                close = lexer.find_matching(skel, 1)
                self.assertEqual(len(lexer.split_args(skel, 1, close)), count)

    def test_nested_and_literal_commas_do_not_split(self):
        src = "f(g(a, b), [c, d], {e, f}, `${h, i}`, 'j, k', /,/)"
        skel = lexer.skeleton_js(src)
        close = lexer.find_matching(skel, 1)
        spans = lexer.split_args(skel, 1, close)
        self.assertEqual(
            [src[a:b] for a, b in spans],
            ["g(a, b)", "[c, d]", "{e, f}", "`${h, i}`", "'j, k'", "/,/"],
        )

    def test_spans_trimmed(self):
        src = "f(  a  ,\n\t b \n)"
        skel = lexer.skeleton_js(src)
        spans = lexer.split_args(skel, 1, lexer.find_matching(skel, 1))
        self.assertEqual([src[a:b] for a, b in spans], ["a", "b"])


class Strings(unittest.TestCase):
    def lit(self, text):
        return lexer.string_literal(text, 0, len(text))

    def test_simple_escapes(self):
        self.assertEqual(self.lit("'a\\nb\\tc'"), "a\nb\tc")
        self.assertEqual(self.lit("'it\\'s'"), "it's")
        self.assertEqual(self.lit('"say \\"hi\\""'), 'say "hi"')
        self.assertEqual(self.lit("'back\\\\slash'"), "back\\slash")
        self.assertEqual(self.lit("'\\x41\\u0042\\u{43}'"), "ABC")
        self.assertEqual(self.lit("'\\d'"), "d")

    def test_template_without_substitution(self):
        self.assertEqual(self.lit("`/api/users`"), "/api/users")
        self.assertEqual(self.lit("`a\\${b}`"), "a${b}")
        self.assertEqual(self.lit("`$5`"), "$5")

    def test_template_with_substitution_is_none(self):
        self.assertIsNone(self.lit("`/api/${id}`"))

    def test_not_a_single_literal(self):
        for text in ["'a' + 'b'", "foo", "'abc", "'a\\'", "''x", "'a\nb'", "`a` + `b`", "x'a'"]:
            with self.subTest(text=text):
                self.assertIsNone(self.lit(text))

    def test_empty_and_whitespace(self):
        self.assertEqual(self.lit("''"), "")
        self.assertEqual(lexer.string_literal("  'x'  ", 0, 7), "x")
        self.assertIsNone(lexer.string_literal("", 0, 0))

    def test_span_inside_larger_source(self):
        src = "router.post(\"/users/:id/role\", handler)"
        start = src.index('"')
        end = src.index('",') + 1
        self.assertEqual(lexer.string_literal(src, start, end), "/users/:id/role")


class Lines(unittest.TestCase):
    def test_line_of_crlf(self):
        src = "a\r\nb\r\nc"
        idx = lexer.LineIndex(src)
        self.assertEqual(idx.line_of(0), 1)
        self.assertEqual(idx.line_of(1), 1)  # the \r
        self.assertEqual(idx.line_of(2), 1)  # the \n
        self.assertEqual(idx.line_of(3), 2)
        self.assertEqual(idx.line_of(src.index("c")), 3)

    def test_mixed_line_endings(self):
        src = "a\nb\rc\r\nd"
        idx = lexer.LineIndex(src)
        self.assertEqual([idx.line_of(src.index(ch)) for ch in "abcd"], [1, 2, 3, 4])

    def test_line_start(self):
        src = "one\r\ntwo\nthree"
        idx = lexer.LineIndex(src)
        self.assertEqual(idx.line_start(1), 0)
        self.assertEqual(idx.line_start(2), src.index("two"))
        self.assertEqual(idx.line_start(3), src.index("three"))

    def test_skeleton_offsets_keep_line_numbers(self):
        src = "/* a\r\n b */\r\nconst t = `x\r\ny`;\r\njwt.decode(token)\r\n"
        skel = lexer.skeleton_js(src)
        offset = skel.index("jwt.decode")
        self.assertEqual(lexer.LineIndex(src).line_of(offset), 5)
        self.assertEqual(lexer.LineIndex(skel).line_of(offset), 5)


class Calls(unittest.TestCase):
    def test_iter_calls_basic(self):
        src = "jwt.verify(token, key, { audience: 'x' });\njwt.sign (payload, secret)\njwt.decode"
        skel = lexer.skeleton_js(src)
        calls = list(lexer.iter_calls(skel, re.compile(r"\bjwt\.(verify|sign|decode)\b")))
        self.assertEqual([m.group(1) for m, _, _ in calls], ["verify", "sign"])
        m, open_idx, close_idx = calls[0]
        self.assertEqual(skel[open_idx], "(")
        self.assertEqual(skel[close_idx], ")")
        self.assertEqual(len(lexer.split_args(skel, open_idx, close_idx)), 3)
        _, open_idx, close_idx = calls[1]
        self.assertEqual(src[open_idx : close_idx + 1], "(payload, secret)")

    def test_iter_calls_regex_ending_with_paren_and_string_pattern(self):
        src = "app.use(cors({ origin: true }))"
        skel = lexer.skeleton_js(src)
        calls = list(lexer.iter_calls(skel, r"\bcors\("))
        self.assertEqual(len(calls), 1)
        _, open_idx, close_idx = calls[0]
        self.assertEqual(src[open_idx : close_idx + 1], "({ origin: true })")

    def test_iter_calls_skips_unbalanced_and_literals(self):
        src = "fetch('fetch(x)'); fetch(url"
        skel = lexer.skeleton_js(src)
        calls = list(lexer.iter_calls(skel, r"\bfetch\b"))
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1], src.index("("))


class Py(unittest.TestCase):
    def test_strip_comments_py_keeps_strings(self):
        src = 'x = "# not a comment"  # real comment\ny = \'#\'\n'
        out = lexer.strip_comments_py(src)
        self.assertEqual(len(out), len(src))
        self.assertIn('"# not a comment"', out)
        self.assertIn("y = '#'", out)
        self.assertNotIn("real", out)
        self.assertEqual(out.index("y ="), src.index("y ="))

    def test_docstrings_and_fstrings_kept(self):
        src = 'def f():\n    """Doc # here."""\n    return f"{1}#x"  # done\n'
        out = lexer.strip_comments_py(src)
        self.assertIn('"""Doc # here."""', out)
        self.assertIn('f"{1}#x"', out)
        self.assertNotIn("done", out)

    def test_crlf_and_unicode(self):
        src = 's = "é"  # ü note\r\ny = 1  # second\r\n'
        out = lexer.strip_comments_py(src)
        self.assertEqual(len(out), len(src))
        self.assertEqual(newline_positions(out), newline_positions(src))
        self.assertNotIn("note", out)
        self.assertNotIn("second", out)
        self.assertTrue(out.startswith('s = "é"'))

    def test_tokenize_error_returns_unchanged(self):
        for src in ["x = '''unterminated # c\n", "def f(:\n    # c\n  return 1\n"]:
            with self.subTest(src=src):
                out = lexer.strip_comments_py(src)
                self.assertEqual(len(out), len(src))
        self.assertEqual(lexer.strip_comments_py("x = '''never # closed\n"), "x = '''never # closed\n")

    def test_no_comments_returns_same_object_content(self):
        src = "a = 1\n"
        self.assertEqual(lexer.strip_comments_py(src), src)


class Robustness(InvariantMixin, unittest.TestCase):
    def test_unterminated_string_at_eof_does_not_crash(self):
        for src in ["f('abc", 'f("abc', "f(`abc ${x", "f(/abc", "f('a\\", "'", "`", "/", "/*", "//", "${", "}"]:
            with self.subTest(src=src):
                _, skel = self.assertAligned(src)
                if src.startswith("f("):
                    self.assertEqual(lexer.find_matching(skel, 1), -1)

    def test_unterminated_string_stops_at_newline(self):
        src = "a('oops\nb(1)"
        _, skel = self.assertAligned(src)
        self.assertEqual(lexer.find_matching(skel, src.index("b(") + 1), len(src) - 1)

    def test_jsx_snippet_does_not_crash(self):
        src = (
            "export function List({ items }: { items: Item[] }) {\n"
            "  return (\n"
            "    <ul className=\"list\">\n"
            "      {items.map((item) => (\n"
            "        <li key={item.id} onClick={() => select(item.id)}>\n"
            "          <a href={`/items/${item.id}`}>{item.title}</a> <Badge value={item.n} />\n"
            "        </li>\n"
            "      ))}\n"
            "      <></>\n"
            "    </ul>\n"
            "  );\n"
            "}\n"
        )
        _, skel = self.assertAligned(src)
        body = src.index(") {") + 2
        self.assertEqual(lexer.find_matching(skel, body), len(src) - 2)
        self.assertIn("${item.id}", skel)

    def test_crlf_file(self):
        src = "// header\r\nconst a = 'x'; /* c\r\n */\r\nfunction f() {\r\n  return `t\r\n${a}`;\r\n}\r\n"
        stripped, skel = self.assertAligned(src)
        self.assertEqual(lexer.find_matching(skel, src.index("{")), src.rindex("}"))
        self.assertEqual(stripped.count("\r\n"), src.count("\r\n"))
        self.assertEqual(lexer.LineIndex(src).line_of(src.index("function")), 4)

    def test_typescript_generics_and_decorators(self):
        src = (
            "@Controller('invoices')\n"
            "export class C<T extends Record<string, unknown>> {\n"
            "  @Get(':id') find(@Param('id') id: string): Promise<Map<string, T[]>> { return this.s.get<T>(id); }\n"
            "}\n"
        )
        _, skel = self.assertAligned(src)
        self.assertEqual(lexer.find_matching(skel, src.index("{")), src.rindex("}"))

    def test_large_input_is_fast(self):
        chunk = (
            "router.get('/a/:id', auth, async (req, res) => {\n"
            "  const x = `k:${req.params.id}` + 'y' / 2; // note\n"
            "  if (/^[a-z]+$/i.test(x)) { res.json({ ok: true }); }\n"
            "  /* block */ return res.status(404).end();\n"
            "});\n"
        )
        src = chunk * 2000
        start = time.perf_counter()
        _, skel = self.assertAligned(src)
        self.assertLess(time.perf_counter() - start, 10.0)
        self.assertEqual(skel.count("("), skel.count(")"))
        self.assertEqual(skel.count("{"), skel.count("}"))

    def test_random_input_never_crashes(self):
        rng = random.Random(1234)
        alphabet = "ab1 ()[]{}<>/\\*'\"`$=+-,;:!?.\n\r\t#é"
        for _ in range(300):
            src = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 120)))
            stripped, skel = self.assertAligned(src)
            for idx, ch in enumerate(skel):
                if ch in "([{":
                    close = lexer.find_matching(skel, idx)
                    self.assertTrue(close == -1 or close > idx)
            lexer.LineIndex(src).line_of(len(src))
            lexer.strip_comments_py(src)


class RegexAfterACondition(unittest.TestCase):
    def test_a_regex_after_a_condition_keeps_the_code_that_follows(self):
        for src in ("function f(s) { if (s) /[`'\"]/.test(s); return 1; }\nnext(1);", "while (next()) /`/.exec(s);\nnext(1);",
                    "for (const a of b(c)) /'/g.test(a) && d();\nnext(1);", "if (a && (b || 'c)')) /\"/.test(s);\nnext(1);"):
            with self.subTest(src=src):
                _, skel, unterminated = lexer.lex_js(src)
                self.assertTrue(skel.endswith("next(1);"), skel)
                self.assertIsNone(unterminated)

    def test_a_division_after_a_call_or_a_group_stays_one(self):
        for src in ("const x = (a + b) / c / d; 'e'", "const x = f(a) / 2; const s = g('/');", "x = obj.if(a) / b / c;"):
            with self.subTest(src=src):
                self.assertEqual(src.replace("'e'", "' '").replace("'/'", "' '"), lexer.skeleton_js(src))


class JsxText(unittest.TestCase):
    def test_quotes_and_comment_markers_in_text_are_text(self):
        for jsx in ("<p>Accepts image/* files</p>", "<p>Don't {name} it's `x</p>", "<p>{name}'s image // here</p>", "<a href=\"/x\">it's</a>", "<>don't</>",
                    "<b onClick={() => go('a')}>Can't `go`</b>", "<p>see http://x.y</p>", "<p>a {'b'} c's {`d`} e/*</p>", "<li>Hello <b>don't</b> isn't</li>"):
            src = f"const x = {jsx};\nfunction f() {{ next('a'); }}\n"
            with self.subTest(jsx=jsx):
                _, skel, unterminated = lexer.lex_js(src, jsx=True)
                self.assertTrue(skel.endswith("function f() { next(' '); }\n"), skel)
                self.assertEqual((skel.count("{"), len(src), None), (skel.count("}"), len(skel), unterminated))

    def test_code_after_an_element_is_code(self):
        follows = "app.delete('/x', async (c) => { next('a'); });\n"
        for before in ("app.get('/', (c) => c.html(<h1>Home</h1>));\n", "res.send(renderToString(<App url={req.url} />));\n", "const Home = () => <h1>Home</h1>;\n",
                       "const Home = () => (\n  <h1>\n    Home <b>x</b>, don't\n  </h1>\n);\n", "const f = <><b>x</b></>;\n", "const a = <p>{ok ? <b>x</b> : t('it', { n })}</p>;\n",
                       "const b = <A icon={<p>don't</p>} on={() => go()}>it's</A>;\n", "const f = <T extends object>(x: T) => x;\nconst c = <i>x</i>;\n"):
            with self.subTest(before=before):
                skel = lexer.lex_js(before + follows, jsx=True)[1]
                self.assertTrue(skel.endswith("app.delete('  ', async (c) => { next(' '); });\n"), skel)

    def test_text_after_a_nested_element_is_text(self):
        items = "<li>x</li>" * 400  # the opening tag is far behind
        for jsx in ("<p><b>x</b>, don't {n}</p>", f"<ul>{items}<li>x</li> don't <b>y</b></ul>", "<p>a<b>x</b> it's <i>y</i></p>", "<p><br/> isn't <i>y</i></p>"):
            with self.subTest(jsx=jsx[:40]):
                skel = lexer.lex_js(f"const x = {jsx};\nfunction f() {{ next('a'); }}\n", jsx=True)[1]
                self.assertTrue(skel.endswith("function f() { next(' '); }\n"), skel[-80:])

    def test_code_that_resembles_tags_is_code(self):
        for src in ("if (a < b && c > 'd') { e('f'); }", "const f = <T extends object>(x = 'a{') => { g('h'); };", "x = useState<string>('a{');",
                    "const p: Promise<string> = q('a{'); /* c */", "for (let i = 0; i < n; i++) { if (i > 1) r('{'); }",
                    "$('<p>' + x + \"</p>\").on('a{', function () { f('<b class=\"y\">it'); });", "el.innerHTML = '<div><a href=\"#\">' + t + '</a> </div>'; g('{');",
                    "var r = /<p>/.test('a{'); h(`<b>${c('}')}</b>`); // <i>'"):
            with self.subTest(src=src):
                self.assertEqual(lexer.lex_js(src)[1], lexer.lex_js(src, jsx=True)[1])


class Unterminated(unittest.TestCase):
    def test_the_start_is_reported(self):
        for src, want in (("a();\n/* start\nb();", 5), ("a = `abc;\nb();", 4), ("a = `x ${b;\nc();", 4), ("a = 'b", 4), ("a = `b`; /* c */ 'd'", None), ("", None),
                          ("a = 'b\nc = `d`;", None)):
            with self.subTest(src=src):
                self.assertEqual(want, lexer.lex_js(src)[2])


class SkeletonPy(unittest.TestCase):
    TQ = '"' * 3
    SQ = "'" * 3

    def test_contents_are_blanked_and_offsets_kept(self):
        tq, sq = self.TQ, self.SQ
        cases = {
            "x = 'a(b' + y": "x = '   ' + y",
            'x = "it\'s" # (c': 'x = "    "     ',
            f"x = {tq}a )\n b ` /* \n{tq} + f(z)": f"x = {tq}   \n        \n{tq} + f(z)",
            f"x = r'\\\\' + {sq}q'q{sq} + (1)": f"x = r'  ' + {sq}   {sq} + (1)",
            "a = 7 // 2 # rest": "a = 7 // 2       ",
            "x = 'unterminated\ny = (1)": "x = '            \ny = (1)",
            f"x = {tq}never closed (\n( {{": f"x = {tq}              \n   ",
            "x = 'a\\'b' + c": "x = '    ' + c",
        }
        for src, want in cases.items():
            with self.subTest(src=src):
                self.assertEqual(want, lexer.skeleton_py(src))
                self.assertEqual(newline_positions(src), newline_positions(lexer.skeleton_py(src)))


if __name__ == "__main__":
    unittest.main()
