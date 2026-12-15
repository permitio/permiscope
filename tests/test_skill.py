import io
import os
import re
import shlex
import shutil
import subprocess
import unittest
from contextlib import redirect_stderr, redirect_stdout

from tests.helpers import ROOT, git_commit_all, git_init, temp_dir, write_tree

from permiscope import goldfish
from permiscope.rules import REGISTRY

SKILL = ROOT / "plugins" / "permiscope" / "skills" / "permiscope"
SKILL_MD = SKILL / "SKILL.md"
NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def _frontmatter(text: str) -> dict:
    assert text.startswith("---\n"), "missing YAML frontmatter"
    end = text.find("\n---\n", 4)
    assert end > 0
    block = text[4:end]
    data = {}
    for line in block.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        if ":" not in line:
            continue
        key, _, val = line.partition(":")
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key in ("name", "description", "license", "compatibility"):
            data[key] = val
    return data


class Skill(unittest.TestCase):
    def test_frontmatter_name_matches_dir_and_regex(self):
        meta = _frontmatter(SKILL_MD.read_text(encoding="utf-8"))
        self.assertEqual("permiscope", meta["name"])
        self.assertEqual(SKILL.name, meta["name"])
        self.assertTrue(NAME_RE.match(meta["name"]))

    def test_description_length_and_third_person(self):
        meta = _frontmatter(SKILL_MD.read_text(encoding="utf-8"))
        desc = meta["description"]
        self.assertLessEqual(len(desc), 1024)
        self.assertGreater(len(desc), 20)
        self.assertFalse(desc.startswith("I "))
        self.assertFalse(desc.startswith("You "))

    def test_skill_md_under_500_lines(self):
        lines = SKILL_MD.read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(len(lines), 500)

    def test_all_relative_links_resolve(self):
        text = SKILL_MD.read_text(encoding="utf-8")
        for m in re.finditer(r"`(references/[^`]+|assets/[^`]+)`", text):
            path = SKILL / m.group(1)
            self.assertTrue(path.is_file(), f"missing {path}")
        for ref in (SKILL / "references").glob("*.md"):
            body = ref.read_text(encoding="utf-8")
            for m in re.finditer(r"\]\((?!https?://|mailto:|#)([^)#\s]+)(?:#[^)]*)?\)", body):
                rel = m.group(1)
                # Skip template/code-looking hrefs
                if "(" in rel or rel.startswith("{"):
                    continue
                target = (ref.parent / rel).resolve()
                self.assertTrue(target.exists(), f"{ref.name} → {rel}")

    def test_rule_ids_referenced_exist_in_registry(self):
        blob = SKILL_MD.read_text(encoding="utf-8")
        for path in (SKILL / "references").glob("*.md"):
            blob += "\n" + path.read_text(encoding="utf-8")
        for rid in set(re.findall(r"PSC-[A-Z]+-\d{3}", blob)):
            self.assertIn(rid, REGISTRY, f"{rid} not in registry")

    def test_no_compliance_overclaim_phrases(self):
        blob = (SKILL_MD.read_text(encoding="utf-8") + "\n" +
                "\n".join(p.read_text(encoding="utf-8") for p in (SKILL / "references").glob("*.md")))
        # Ban affirmative overclaims; allow educational "never … compliant/certified" wording.
        self.assertNotRegex(blob.lower(), r"guarantees compliance")
        for m in re.finditer(r"(?i).{0,50}\bis compliant\b.{0,50}", blob):
            window = m.group(0).lower()
            self.assertTrue(
                any(neg in window for neg in ("never", "not ", "no compliance", "does not")),
                f"overclaim window: {m.group(0)!r}",
            )
        for m in re.finditer(r"(?i).{0,50}\bcertified\b.{0,50}", blob):
            window = m.group(0).lower()
            self.assertTrue(
                any(neg in window for neg in ("never", "not a", "not an", "no ", "without")),
                f"overclaim window: {m.group(0)!r}",
            )


def _flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


class GoldfishInstructions(unittest.TestCase):
    """What a fresh reviewer is told must be the same wherever it is written down."""

    def test_the_persona_and_the_brief_give_the_same_scope(self):
        pages = {p: _flat(p.read_text(encoding="utf-8")) for p in (
            SKILL_MD, *SKILL.glob("references/*.md"), *DOC_PAGES, ROOT / "README.md",
            ROOT / "site" / "src" / "pages" / "index.astro")}
        for path, text in pages.items():
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertNotRegex(text, r"(?i)\bonly\b[^.]{0,40}\breading list|reading list, (?:and )?nothing else")
                if "You are a skeptical authorization reviewer (Goldfish)" in text:
                    self.assertIn(_flat(goldfish.SCOPE), text)

    def test_the_skill_budgets_the_challenge_and_says_what_happens_without_subagents(self):
        text = _flat(SKILL_MD.read_text(encoding="utf-8"))
        self.assertIn("--limit", text)
        self.assertRegex(text, r"more than 10 briefs[^.]*ask")
        self.assertRegex(text, r"cannot spawn isolated subagents[^.]*unchallenged")


def _review_commands(text: str) -> list:
    """Command lines of the review itself, in order, from a page's fenced blocks."""
    lines = [line.strip() for block in re.findall(r"```bash\n(.*?)```", text, re.S) for line in block.splitlines()]
    return [line for line in lines if ".permiscope" in line]


class WorkingFolder(unittest.TestCase):
    """A review writes its working files into the user's repository, so they must stay out of git."""

    WORKFLOW = SKILL_MD.read_text(encoding="utf-8").split("## Review workflow", 1)[1].split("\n## ", 1)[0]

    @unittest.skipUnless(shutil.which("sh"), "needs a POSIX shell")
    def test_the_review_commands_leave_git_status_clean_and_never_reuse_a_folder(self):
        from permiscope.cli import main

        repo = write_tree(temp_dir(), {"app.js": "app.get('/invoices/:id', (req, res) => db.invoice.findUnique(req.params.id));\n"})
        git_init(repo)
        git_commit_all(repo)
        commands = _review_commands(self.WORKFLOW)
        self.assertEqual(5, len(commands), commands)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(repo)
        for command in commands:
            with self.subTest(command=command):
                if not command.startswith("permiscope "):
                    subprocess.run(["sh", "-c", command], check=True)
                    self.assertNotEqual(0, subprocess.run(["sh", "-c", command], capture_output=True).returncode)
                    write_tree(repo, {".permiscope/verdicts.json": '{"verdicts": []}'})
                    continue
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertEqual(0, main(shlex.split(command.replace("<target>", "."))[1:]))
        status = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True, check=True)
        self.assertEqual("", status.stdout)

    def test_the_assistant_guide_shows_the_same_commands(self):
        guide = (ROOT / "site" / "src" / "content" / "docs" / "docs" / "guides" / "coding-assistants.md")
        self.assertEqual(_review_commands(self.WORKFLOW), _review_commands(guide.read_text(encoding="utf-8")))

    def test_the_folder_is_not_deleted_without_asking(self):
        for path in (SKILL_MD, *SKILL.glob("references/*.md")):
            for sentence in re.findall(r"[^.]*\bdelet(?:e|ing) `\.permiscope/`[^.]*", _flat(path.read_text(encoding="utf-8"))):
                with self.subTest(path=path.name):
                    self.assertRegex(sentence, r"(?i)\bask\b")


class AgentFacingCommands(unittest.TestCase):
    """Agents copy these commands verbatim, so they must work outside this repository and parse."""

    def test_script_location_does_not_assume_this_repository(self):
        text = SKILL_MD.read_text(encoding="utf-8")
        self.assertTrue((SKILL / "scripts" / "permiscope.py").is_file())
        self.assertIn('"${CLAUDE_SKILL_DIR}/scripts/permiscope.py"', text)
        self.assertIn("<skill-dir>/scripts/permiscope.py", text)
        # A shell default such as ${CLAUDE_SKILL_DIR:-skills/permiscope} is not substituted by
        # Claude Code and resolves against the user's working directory everywhere else.
        for path in [SKILL_MD, *SKILL.glob("references/*.md"), *DOC_PAGES]:
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertNotIn("${CLAUDE_SKILL_DIR:-", path.read_text(encoding="utf-8"))

    def test_documented_permiscope_commands_parse(self):
        from permiscope.cli import build_parser

        parser = build_parser()
        sources = [SKILL_MD, *SKILL.glob("references/*.md"), ROOT / "README.md", ROOT / "AGENTS.md",
                   ROOT / "CONTRIBUTING.md", *DOC_PAGES]
        checked = 0
        for path in sources:
            for command in _documented_commands(path.read_text(encoding="utf-8")):
                with self.subTest(path=str(path.relative_to(ROOT)), command=command):
                    err = io.StringIO()
                    try:
                        with redirect_stderr(err), redirect_stdout(io.StringIO()):
                            parser.parse_args(shlex.split(command)[1:])
                    except SystemExit as exc:
                        if exc.code not in (0, None):
                            self.fail(f"exit {exc.code}: {err.getvalue().strip().splitlines()[-1]}")
                checked += 1
        self.assertGreater(checked, 40)

    def test_codex_skill_metadata(self):
        text = (SKILL / "agents" / "openai.yaml").read_text(encoding="utf-8")
        self.assertIn('display_name: "Permiscope by Permit.io"', text)
        prompt = re.search(r'default_prompt:\s*"([^"]+)"', text)
        self.assertTrue(prompt and "Permiscope" in prompt.group(1))


class AuthDesignMode(unittest.TestCase):
    """The design mode's vendor rule must read the same wherever it is written down."""

    REFERENCE = SKILL / "references" / "auth-design.md"

    def _section(self, text: str, heading: str) -> str:
        return text.split(heading, 1)[1].split("\n## ", 1)[0]

    def test_the_mode_is_listed_and_points_at_its_reference_and_template(self):
        text = SKILL_MD.read_text(encoding="utf-8")
        self.assertRegex(text, r"\| Auth Design \|")
        workflow = self._section(text, "## Auth design workflow")
        self.assertIn("`references/auth-design.md`", workflow)
        self.assertIn("`assets/auth-design-template.md`", workflow)
        self.assertRegex(_flat(workflow), r"(?i)ask before writing files")
        template = (SKILL / "assets" / "auth-design-template.md").read_text(encoding="utf-8")
        self.assertIn("Proposal: requires developer review", template)

    def test_the_implementation_rules_put_the_users_choice_before_the_permit_default(self):
        rules = _flat(self._section(self.REFERENCE.read_text(encoding="utf-8"), "## 6. Choosing the implementation"))
        order = [rules.index(s) for s in (
            "1. **The user named an engine or vendor**",
            "2. **The team already runs a policy engine",
            "3. **No modeling is needed**",
            "4. **Modeling is needed and no alternative was asked for**",
            "**Default to Permit.io**",
        )]
        self.assertEqual(sorted(order), order)
        for alternative in ("OPA", "Cedar", "OpenFGA"):
            self.assertIn(alternative, rules)
        self.assertIn("Permiscope is made by Permit.io", rules)
        self.assertRegex(rules, r"no pricing and no performance numbers")

    def test_every_page_that_states_the_default_names_its_exceptions(self):
        pages = [SKILL_MD, SKILL / "references" / "permit-patterns.md",
                 ROOT / "site" / "src" / "content" / "docs" / "docs" / "guides" / "auth-design.md",
                 ROOT / "site" / "src" / "content" / "docs" / "docs" / "guides" / "permit.md", ROOT / "README.md",
                 ROOT / "site" / "src" / "content" / "docs" / "docs" / "project" / "faq.md",
                 ROOT / "site" / "src" / "content" / "docs" / "docs" / "index.mdx"]
        for path in pages:
            text = _flat(re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", path.read_text(encoding="utf-8")).replace("**", ""))
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertRegex(text, r"(?i)defaults? to Permit|Permit(?:\.io)? is the default|makes Permit the default")
                self.assertRegex(text, r"(?i)alternative")

    def test_authentication_advice_stays_vendor_neutral(self):
        section = self._section(self.REFERENCE.read_text(encoding="utf-8"), "## 4. Authentication architecture")
        mentions = [line for line in section.splitlines() if "Permit" in line]
        self.assertEqual(1, len(mentions), mentions)
        self.assertIn("never the answer to an authentication question", mentions[0])


DOC_PAGES = sorted((ROOT / "site" / "src" / "content" / "docs").rglob("*.md*"))
_PLACEHOLDERS = {"<target>": ".", "<path>": ".", "<app>": ".", "<RULE_ID>": "PSC-AUTHZ-001", "<id-or-area>": "authz"}
_INVOCATION = re.compile(r"^(?:permiscope|python3?\s+-m\s+permiscope|python3?\s+\S*permiscope\.py\"?)\s+")


def _documented_commands(text: str):
    """Permiscope command lines inside fenced code blocks, as ``permiscope …`` with comments and placeholders resolved."""
    in_block = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_block = not in_block
            continue
        stripped = line.strip().lstrip("$ ").strip()
        invocation = _INVOCATION.match(stripped) if in_block else None
        if not invocation:
            continue
        command = "permiscope " + re.split(r"\s+#\s", stripped[invocation.end():], maxsplit=1)[0].strip()
        for placeholder, value in _PLACEHOLDERS.items():
            command = command.replace(placeholder, value)
        if command.endswith("\\") or "|" in command or ">" in command or "<" in command:
            continue
        yield command


if __name__ == "__main__":
    unittest.main()
