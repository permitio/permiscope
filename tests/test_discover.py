import pathlib
import shutil
import tempfile
import unittest

from tests.helpers import hits, scan_files, temp_dir, write_tree

from permiscope import catalog
from permiscope.config import Config
from permiscope.discover import discover
from permiscope.files import FileSet


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="psc-disc-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def inventory(self, files):
        write_tree(self.tmp, files)
        return discover(FileSet.from_directory(self.tmp, Config()))


class Manifests(_Tmp):
    def test_package_json_and_lockfile_versions(self):
        inv = self.inventory(
            {
                "package.json": '{"dependencies": {"jsonwebtoken": "^8.5.0", "express": "^4.18.2"},'
                ' "devDependencies": {"jest": "^29.0.0"}}',
                "package-lock.json": '{"packages": {"node_modules/jsonwebtoken": {"version": "8.5.1"}}}',
            }
        )
        self.assertEqual("8.5.1", inv.library("jsonwebtoken").version)
        self.assertEqual("4.18.2", inv.library("express").version)
        self.assertEqual("jwt", inv.library("jsonwebtoken").category)
        self.assertIn("package.json", inv.manifests)

    def versions(self, files, name):
        tmp = write_tree(temp_dir("psc-lock-"), files)
        return [lib.version for lib in discover(FileSet.from_directory(tmp, Config())).libraries if lib.name == name]

    def test_npm_lockfiles(self):
        manifest = '{"dependencies": {"next": "^14.2.0"}}'
        locks = {
            "package-lock.json": '{"packages": {"node_modules/next": {"version": "14.2.33"}, "node_modules/a/node_modules/next": {"version": "9.0.0"}}}',
            "npm-shrinkwrap.json": '{"dependencies": {"next": {"version": "14.2.33"}}}',
            "pnpm-lock.yaml": "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      next:\n        specifier: ^14.2.0\n        version: 14.2.33(react@18.2.0)\n"
                              "  apps/web:\n    dependencies:\n      next:\n        specifier: ^13\n        version: 13.0.0\n\npackages:\n\n  next@9.0.0:\n    resolution: {integrity: x}\n",
            "yarn.lock": '# yarn lockfile v1\n\n\n"@scope/next@^1.0.0":\n  version "1.0.0"\n\nnext@^13.0.0:\n  version "13.0.0"\n\nnext@^14.1.0, next@^14.2.0:\n  version "14.2.33"\n  dependencies:\n    a "1"\n',
            "bun.lock": '{\n  "lockfileVersion": 1,\n  "packages": {\n    "next": ["next@14.2.33", "", { "dependencies": { "a": "1" } }, "sha512-x"],\n    "a/next": ["next@9.0.0", "", {}, "sha512-y"],\n  },\n}\n',
        }
        berry = '__metadata:\n  version: 8\n\n"next@npm:^14.1.0, next@npm:^14.2.0":\n  version: 14.2.33\n  resolution: "next@npm:14.2.33"\n'
        old_pnpm = "lockfileVersion: 5.4\n\nspecifiers:\n  next: ^14.2.0\n\ndependencies:\n  next: 14.2.33_react@18.2.0\n\npackages:\n\n  /next/9.0.0:\n    resolution: {integrity: x}\n"
        for name, text in [*locks.items(), ("yarn.lock", berry), ("pnpm-lock.yaml", old_pnpm)]:
            with self.subTest(lock=name):
                self.assertEqual(["14.2.33"], self.versions({"package.json": manifest, name: text}, "next"))
        workspace = {"package.json": '{"workspaces": ["apps/*"]}', "apps/web/package.json": manifest}
        for name, text, want in (("package-lock.json", locks["package-lock.json"], "14.2.33"), ("yarn.lock", locks["yarn.lock"], "14.2.33"), ("pnpm-lock.yaml", locks["pnpm-lock.yaml"], "13.0.0"),
                                 ("package-lock.json", '{"packages": {"node_modules/next": {"version": "14.2.33"}, "apps/web/node_modules/next": {"version": "14.2.1"}}}', "14.2.1")):
            with self.subTest(workspace=name, want=want):
                self.assertEqual([want], self.versions({**workspace, name: text}, "next"))

    def test_python_lockfiles(self):
        package = '[[package]]\nname = "{}"\nversion = "{}"\n\n'
        toml = package.format("cryptography", "1.0.0") + package.format("PyJWT", "2.9.0")
        for manifest, text in (("pyproject.toml", '[tool.poetry.dependencies]\npython = "^3.11"\npyjwt = "^2.3.0"\n'), ("pyproject.toml", '[project]\ndependencies = ["pyjwt~=2.3"]\n'),
                               ("Pipfile", '[packages]\npyjwt = "*"\n')):
            for lock, body in (("poetry.lock", toml), ("uv.lock", toml), ("pdm.lock", toml), ("Pipfile.lock", '{"default": {"pyjwt": {"version": "==2.9.0"}}, "develop": {}}')):
                with self.subTest(manifest=manifest, lock=lock):
                    self.assertEqual(["2.9.0"], self.versions({manifest: text, lock: body}, "pyjwt"))
        self.assertEqual(["2.9.0"], self.versions({"svc/pyproject.toml": '[project]\ndependencies = ["pyjwt~=2.3"]\n', "uv.lock": toml}, "pyjwt"))
        self.assertEqual(["2.3.0"], self.versions({"requirements.txt": "pyjwt==2.3.0\n", "uv.lock": toml}, "pyjwt"), "requirements files are installed as they are")
        forked = package.format("pyjwt", "2.10.0") + package.format("pyjwt", "2.9.0")
        self.assertEqual(["2.9.0"], self.versions({"pyproject.toml": '[project]\ndependencies = ["pyjwt"]\n', "uv.lock": forked}, "pyjwt"), "the lowest of several")

    def test_lockfiles_that_cannot_be_read_leave_the_declared_range(self):
        for name, text in (("package-lock.json", "[1]"), ("package-lock.json", "{"), ("package-lock.json", '{"packages": [], "dependencies": {"next": 1}}'), ("yarn.lock", "next@"), ("yarn.lock", "x" * 5000),
                           ("pnpm-lock.yaml", "importers:\n  .: 5\n"), ("pnpm-lock.yaml", ":\n" * 500), ("bun.lock", '{"packages": {"next": ["next"]}}'), ("Pipfile.lock", "[]"), ("uv.lock", "[[package]]\n")):
            with self.subTest(name=name, text=text[:30]):
                self.assertEqual(["14.2.0"], self.versions({"package.json": '{"dependencies": {"next": "^14.2.0"}}', name: text}, "next"))
        self.assertEqual([], self.versions({"package.json": '{"dependencies": ["next"], "devDependencies": {"next": {"a": 1}}, "x": 1}'.replace('{"a": 1}', "null")}, "nothing"))

    def test_a_locked_version_says_so(self):
        for lock, want in (({}, False), ({"yarn.lock": 'next@^14.2.0:\n  version "14.2.0"\n'}, True)):
            tmp = write_tree(temp_dir("psc-lock-"), {"package.json": '{"dependencies": {"next": "^14.2.0"}}', **lock})
            lib = discover(FileSet.from_directory(tmp, Config())).library("next")
            self.assertEqual(("14.2.0", want), (lib.version, lib.locked))

    def test_pyproject_arrays_with_extras_and_groups(self):
        def versions(text):
            result = scan_files({"pyproject.toml": text})
            self.addCleanup(shutil.rmtree, result.root, True)
            return {lib.name: lib.version for lib in result.inventory.libraries}, result

        found, result = versions(
            '[project]\nname = "x"\ndependencies = [\n  "fastapi[standard]>=0.115",  # the [standard] extra\n  \'pyjwt==2.3.0\',\n'
            '  "python-jose[cryptography]==3.3.0",\n  "sqlalchemy",\n]\n')
        self.assertEqual(("0.115", "2.3.0", "3.3.0"), (found.get("fastapi"), found.get("pyjwt"), found.get("python-jose")))
        self.assertIn("sqlalchemy", found)
        self.assertTrue(hits(result, "PSC-AUTHN-020"))
        for table in ('[dependency-groups]\ndev = ["ruff[x]>=1", {include-group = "test"}, "pyjwt==2.3.0"]\n', '[tool.uv]\ndev-dependencies = [\n  "a[b]",\n  "pyjwt==2.3.0",\n]\n',
                      '[project.optional-dependencies]\nauth = ["authlib[x]", "pyjwt==2.3.0"]\n', '[project]\ndependencies = ["fastapi[standard]"]\noptional-dependencies.auth = ["pyjwt==2.3.0"]\n'):
            with self.subTest(table=table):
                self.assertEqual("2.3.0", versions(table)[0].get("pyjwt"))
        self.assertEqual({}, versions('[tool.ruff]\nselect = ["pyjwt==2.3.0"]\n[project]\ndependencies = ["never closed\n')[0])

    def test_requirements_and_pyproject_parsed(self):
        inv = self.inventory(
            {
                "requirements.txt": "fastapi==0.110.0\npython-jose[cryptography]==3.3.0  # jwt\n-e .\n",
                "pyproject.toml": '[project]\nname = "x"\ndependencies = [\n  "Django>=4.2",\n  "djangorestframework",\n]\n'
                "[tool.poetry.dependencies]\npython = \"^3.11\"\nauthlib = \"^1.3\"\n",
            }
        )
        self.assertEqual("3.3.0", inv.library("python-jose").version)
        self.assertEqual("0.110.0", inv.library("fastapi").version)
        self.assertEqual("4.2", inv.library("django").version)
        self.assertTrue(inv.has("djangorestframework"))
        self.assertTrue(inv.has("authlib"))
        self.assertFalse(inv.has("python"))

    def test_requirements_directory(self):
        pins = "Flask==0.12\nPyJWT==1.5.0\npython-jose==3.3.0\n"
        for path in ("requirements/base.txt", "api/requirements/production.txt"):
            with self.subTest(path=path):
                result = scan_files({path: pins, "app.py": "x = 1\n"})
                self.assertEqual(2, len(hits(result, "PSC-AUTHN-020")))
                self.assertEqual([path], result.inventory.manifests)
        self.assertEqual([], scan_files({"notes/base.txt": pins, "my-requirements/base.txt": pins}).inventory.libraries)

    def test_unsupported_languages_counted(self):
        inv = self.inventory({"main.go": "package main\n", "a/b.go": "package b\n", "X.java": "class X {}\n"})
        self.assertEqual({"go": 2, "java": 1}, inv.unsupported_languages)

    def test_frameworks_labels(self):
        inv = self.inventory(
            {
                "web/package.json": '{"dependencies": {"express": "4.19.0"}}',
                "api/requirements.txt": "fastapi\n",
            }
        )
        self.assertEqual(["Express", "FastAPI"], inv.frameworks)

    def test_languages_counted(self):
        inv = self.inventory({"a.py": "x\n", "b.ts": "y\n", "c.tsx": "z\n"})
        self.assertEqual({"python": 1, "typescript": 2}, inv.languages)

    def test_broken_manifest_is_not_fatal(self):
        inv = self.inventory({"package.json": "{broken", "requirements.txt": "flask\n"})
        self.assertTrue(inv.has("flask"))


class Versions(unittest.TestCase):
    def test_version_matches_ranges(self):
        self.assertTrue(catalog.version_matches("8.5.1", "<9.0.0"))
        self.assertFalse(catalog.version_matches("9.0.2", "<9.0.0"))
        self.assertTrue(catalog.version_matches("3.5.0", "<=3.5.0"))
        self.assertTrue(catalog.version_matches("14.1.0", ">=14.0.0,<14.2.25"))
        self.assertFalse(catalog.version_matches("14.2.25", ">=14.0.0,<14.2.25"))
        self.assertFalse(catalog.version_matches(None, "<9.0.0"))

    def test_advisories_for_inventory(self):
        hits = catalog.advisories_for("npm", "jsonwebtoken", "8.5.1")
        self.assertTrue(any("CVE-2022-23540" in a.ids for a in hits))
        self.assertEqual([], catalog.advisories_for("npm", "jsonwebtoken", "9.0.2"))
        self.assertTrue(catalog.advisories_for("pypi", "python-jose", "3.3.0"))


if __name__ == "__main__":
    unittest.main()
