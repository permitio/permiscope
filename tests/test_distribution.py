import importlib.util
import json
import re
import subprocess
import unittest

from tests.helpers import ROOT

from permiscope import __version__

def _load_set_version():
    spec = importlib.util.spec_from_file_location("set_version", ROOT / "scripts" / "set_version.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PLUGIN = ROOT / "plugins" / "permiscope"
MANIFESTS = [
    PLUGIN / "plugin.json",
    PLUGIN / ".claude-plugin" / "plugin.json",
    PLUGIN / ".cursor-plugin" / "plugin.json",
    PLUGIN / ".codex-plugin" / "plugin.json",
    PLUGIN / "gemini-extension.json",
]
MARKETPLACES = [
    ROOT / ".claude-plugin" / "marketplace.json",
    ROOT / ".cursor-plugin" / "marketplace.json",
    ROOT / ".agents" / "plugins" / "marketplace.json",
]


def _load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _plugin_files():
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "plugins/permiscope"],
                         capture_output=True, text=True, check=True).stdout
    return [ROOT / name for name in out.splitlines()]


class Distribution(unittest.TestCase):
    def test_manifests_valid_json_and_names_versions_consistent(self):
        for path in MANIFESTS:
            with self.subTest(path=str(path.relative_to(ROOT))):
                data = _load(path)
                self.assertEqual("permiscope", data.get("name"))
                self.assertEqual(__version__, data.get("version"))
                self.assertTrue(data["description"].startswith("Permiscope by Permit.io"))
                if "author" in data:
                    self.assertEqual("Permit.io", data["author"]["name"])

    def test_documented_workflows_do_not_keep_the_checkout_credentials(self):
        skill = PLUGIN / "skills" / "permiscope"
        for path in (ROOT / "README.md", ROOT / "docs" / "ci.md", skill / "references" / "ci-cd.md",
                     skill / "assets" / "github-workflow.yml", ROOT / "site" / "src" / "pages" / "index.astro",
                     ROOT / "site" / "src" / "content" / "docs" / "docs" / "guides" / "ci-cd.md"):
            with self.subTest(path=str(path.relative_to(ROOT))):
                text = re.sub(r"<[^<>]*>", "", path.read_text(encoding="utf-8"))
                self.assertGreater(text.count("actions/checkout@"), 0)
                self.assertEqual(text.count("actions/checkout@"), text.count("persist-credentials: false"))

    def test_marketplaces_list_permiscope_owned_by_permit(self):
        for path in MARKETPLACES:
            with self.subTest(path=str(path.relative_to(ROOT))):
                data = _load(path)
                self.assertEqual("Permit.io", data["owner"]["name"])
                self.assertEqual(["permiscope"], [p["name"] for p in data["plugins"]])
                source = data["plugins"][0]["source"]
                self.assertEqual("./plugins/permiscope", source if isinstance(source, str) else source["path"])
        skills_sh = _load(ROOT / "skills.sh.json")
        self.assertTrue((ROOT / skills_sh["paths"][0] / "permiscope" / "SKILL.md").is_file())

    def test_plugin_component_and_logo_paths_exist(self):
        cursor = _load(PLUGIN / ".cursor-plugin" / "plugin.json")
        codex = _load(PLUGIN / ".codex-plugin" / "plugin.json")
        # Codex reads `skills` from the manifest root; `interface` holds presentation fields only.
        self.assertNotIn("skills", codex["interface"])
        ui = codex["interface"]
        for rel in (cursor["skills"], cursor["logo"], codex["skills"], ui["logo"], ui["composerIcon"]):
            with self.subTest(path=rel):
                self.assertTrue((PLUGIN / rel).exists(), rel)
        self.assertTrue((PLUGIN / codex["skills"] / "permiscope" / "SKILL.md").is_file())

    def test_agent_plugins_manifest_uses_only_spec_fields(self):
        """Agent Plugins 1.0's schema is closed; Awesome Copilot and Kiro reject unknown keys."""
        data = _load(PLUGIN / "plugin.json")
        self.assertEqual("https://agent-plugins.org/schemas/1.0.0/plugin.schema.json", data["$schema"])
        allowed = {"$schema", "name", "version", "description", "author", "homepage", "repository", "license",
                   "keywords", "extensions"}
        self.assertLessEqual(set(data), allowed)
        self.assertLessEqual(set(data["author"]), {"name", "email", "url"})
        for key in ("version", "description", "license", "keywords"):  # Kiro's registry requires these
            self.assertIn(key, data)

    def test_gemini_manifest_has_only_listing_fields(self):
        self.assertEqual({"name", "version", "description"}, set(_load(PLUGIN / "gemini-extension.json")))

    def test_plugin_folder_fits_directory_limits(self):
        """Anthropic's directory holds or blocks a plugin folder outside these limits."""
        files = _plugin_files()
        self.assertLessEqual(len(files), 512)
        images = (".png", ".jpg", ".jpeg", ".gif", ".webp")
        for path in files:
            rel = str(path.relative_to(ROOT))
            with self.subTest(path=rel):
                self.assertNotIn(path.name, (".DS_Store", "Thumbs.db", "desktop.ini"))
                self.assertFalse(path.is_symlink())
                if path.suffix.lower() not in images:
                    self.assertLessEqual(path.stat().st_size, 256 * 1024)
                    path.read_bytes().decode("utf-8")
        readme = (PLUGIN / "README.md").read_text(encoding="utf-8")
        prose = re.sub(r"```.*?```", "", readme, flags=re.S)
        self.assertGreaterEqual(len(prose.split()), 40)

    def test_plugin_copies_match_their_sources(self):
        self.assertEqual((ROOT / "LICENSE").read_bytes(), (PLUGIN / "LICENSE").read_bytes())
        for name in ("permiscope-icon.svg", "permiscope-icon.png"):
            with self.subTest(name=name):
                self.assertEqual((ROOT / "assets" / "brand" / name).read_bytes(),
                                 (PLUGIN / "assets" / name).read_bytes())

    def test_codex_listing_fits_directory_limits(self):
        """The OpenAI plugin directory rejects listings outside these limits."""
        ui = _load(PLUGIN / ".codex-plugin" / "plugin.json")["interface"]
        self.assertLessEqual(len(ui["shortDescription"]), 30)
        self.assertLessEqual(len(ui["longDescription"]), 4000)
        self.assertLessEqual(len(ui["developerName"]), 80)
        self.assertLessEqual(len(ui["defaultPrompt"]), 3)
        for prompt in ui["defaultPrompt"]:
            self.assertLessEqual(len(prompt), 128, prompt)
        for url in (ui["websiteURL"], ui["privacyPolicyURL"]):
            self.assertTrue(url.startswith("https://"), url)

    def test_action_yml_references_existing_script(self):
        text = (ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertIn("plugins/permiscope/skills/permiscope/scripts/permiscope.py", text)
        self.assertTrue((ROOT / "plugins/permiscope/skills/permiscope/scripts/permiscope.py").is_file())

    def test_pyproject_version_matches(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.M)
        self.assertIsNotNone(m)
        self.assertEqual(__version__, m.group(1))

    def test_skill_and_site_versions_match(self):
        skill = (ROOT / "plugins" / "permiscope" / "skills" / "permiscope" / "SKILL.md").read_text(encoding="utf-8")
        m = re.search(r'^\s+version:\s*"([^"]+)"', skill, re.M)
        self.assertIsNotNone(m)
        self.assertEqual(__version__, m.group(1), "SKILL.md metadata.version")
        site = json.loads((ROOT / "site" / "package.json").read_text(encoding="utf-8"))
        self.assertEqual(__version__, site["version"], "site/package.json")

    def test_every_recorded_version_and_doc_pin_matches(self):
        set_version = _load_set_version()
        for rel, pattern in set_version.FIELDS:
            with self.subTest(path=rel):
                m = re.search(pattern.format(v=set_version.VERSION), (ROOT / rel).read_text(encoding="utf-8"), re.M)
                self.assertIsNotNone(m, f"{rel} lost its version line")
                self.assertEqual(__version__, m.group(1))
        lock = json.loads((ROOT / "site" / "package-lock.json").read_text(encoding="utf-8"))
        self.assertEqual(__version__, lock["version"])
        self.assertEqual(__version__, lock["packages"][""]["version"])
        self.assertTrue(set_version.pinned_files(), "no docs pin a release; the PIN pattern may be stale")
        self.assertEqual([], set_version.check(f"v{__version__}"))

    def test_release_check_rejects_a_mismatched_tag_and_notes_read_the_changelog(self):
        set_version = _load_set_version()
        self.assertTrue(any("does not match" in p for p in set_version.check("v0.0.1")))
        self.assertIn("Goldfish", set_version.notes("0.2.0"))
        self.assertIsNone(set_version.notes("0.0.0"))
        self.assertEqual(["0.3.0", "1.12.3", "0.3.1"], set_version.pins(
            "uses: permitio/permiscope@v0.3.0\n    rev: v1.12.3\nrev: 0.4.0 permitio/permiscope@main\n"
            'pipx install "permit-permiscope==0.3.1"\npip install permiscope==9.9.9\n'))

    def test_readme_commands_exist(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        # Extract `permiscope <cmd>` mentions
        cmds = set(re.findall(r"permiscope\s+(scan|discover|graph|rules|explain|report|baseline|diff)\b", readme))
        self.assertTrue(cmds)
        from permiscope.cli import build_parser
        parser = build_parser()
        # subparsers stored on parser
        sub = None
        for action in parser._actions:
            if getattr(action, "dest", None) == "command":
                sub = action
                break
        self.assertIsNotNone(sub)
        registered = set(sub.choices)
        for cmd in cmds:
            self.assertIn(cmd, registered, f"README mentions permiscope {cmd} but CLI has no such subcommand")

    def test_config_schema_matches_loader_and_example_loads(self):
        from permiscope.config import _KNOWN_KEYS, load_config

        assets = ROOT / "plugins" / "permiscope" / "skills" / "permiscope" / "assets"
        schema = json.loads((assets / "permiscope-config.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(_KNOWN_KEYS, set(schema["properties"]))
        example = assets / "permiscope.example.json"
        self.assertTrue(json.loads(example.read_text(encoding="utf-8"))["$schema"].endswith(
            "plugins/permiscope/skills/permiscope/assets/permiscope-config.schema.json"))
        self.assertTrue(load_config(ROOT, example).ignore)

    def test_pre_commit_hook_uses_packaged_console_script(self):
        hooks = (ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
        self.assertIn("language: python", hooks)
        self.assertRegex(hooks, r"entry:\s*permiscope\s+scan\b")
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('permiscope = "permiscope.cli:main"', pyproject)

    def test_engine_makes_no_network_calls(self):
        """Backs the documented privacy guarantee: no network libraries, and git is the only subprocess."""
        engine = ROOT / "plugins" / "permiscope" / "skills" / "permiscope" / "scripts" / "permiscope"
        # urllib.parse only encodes strings; every other urllib module can open connections.
        network = re.compile(r"^\s*(?:import|from)\s+(?:urllib(?!\.parse\b)|http|socket|ssl|ftplib|smtplib|requests|httpx"
                             r"|aiohttp)\b", re.M)
        for path in engine.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertIsNone(network.search(text))
                for call in re.finditer(r"subprocess\.(?:run|Popen|check_output|call)\(\s*\[\s*([^,\]]+)", text):
                    self.assertIn(call.group(1).strip(), ('"git"', "git"))


class DocumentedWorkflows(unittest.TestCase):
    def test_every_workflow_that_uploads_sarif_can_do_it_in_a_private_repository(self):
        uploads = re.compile(r"uses: (?:permitio/permiscope|github/codeql-action/upload-sarif)@")
        skill = PLUGIN / "skills" / "permiscope"
        pages = [ROOT / "README.md", ROOT / "docs" / "ci.md", skill / "references" / "ci-cd.md", skill / "assets" / "github-workflow.yml",
                 ROOT / "site" / "src" / "pages" / "index.astro", ROOT / "site" / "src" / "content" / "docs" / "docs" / "guides" / "ci-cd.md"]
        for path in pages:
            text = re.sub(r"<[^<>]*>", "", path.read_text(encoding="utf-8"))
            blocks = re.findall(r"```yaml\n(.*?)```", text, re.S) if path.suffix == ".md" else [text]
            uploading = [b for b in blocks if uploads.search(b)]
            self.assertTrue(uploading, path)
            for block in uploading:
                with self.subTest(path=str(path.relative_to(ROOT)), block=block[:60]):
                    for permission in ("contents: read", "security-events: write", "actions: read"):
                        self.assertIn(permission, block)


class RepositoryLinks(unittest.TestCase):
    def test_relative_links_in_the_docs_folder_resolve(self):
        for path in [ROOT / "README.md", ROOT / "CONTRIBUTING.md", *sorted((ROOT / "docs").rglob("*.md"))]:
            for target in re.findall(r"\]\((?!https?:|mailto:|#)([^)#\s]+)", path.read_text(encoding="utf-8")):
                with self.subTest(path=str(path.relative_to(ROOT)), target=target):
                    self.assertTrue((path.parent / target).exists())


if __name__ == "__main__":
    unittest.main()
