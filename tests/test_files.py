import json
import os
import pathlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests.helpers import SCRIPTS, git_commit_all, git_init, write_tree

from permiscope import engine
from permiscope.config import Config
from permiscope.files import FileSet, find_git, is_test_path, language_of

OUTSIDE_SECRET = "sk_live_" + "51OutsideTheRepo0000000000"


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="psc-files-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class Discovery(_Tmp):
    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_git_ls_files_respects_gitignore(self):
        write_tree(self.tmp, {".gitignore": ".env\n", ".env": "SECRET=1\n", "src/app.ts": "x\n"})
        git_init(self.tmp)
        fs = FileSet.from_directory(self.tmp, Config())
        self.assertIn("src/app.ts", fs.paths())
        self.assertNotIn(".env", fs.paths())

    def test_non_git_directory_walk_fallback(self):
        write_tree(self.tmp, {"src/app.ts": "x\n", "node_modules/x.js": "y\n"})
        fs = FileSet.from_directory(self.tmp, Config())
        self.assertEqual(["src/app.ts"], fs.paths())

    def test_crlf_line_numbers(self):
        write_tree(self.tmp, {"a.py": "one\ntwo\nthree\n"}, newline="\r\n")
        fs = FileSet.from_directory(self.tmp, Config())
        self.assertEqual("three", fs.lines("a.py")[2])
        self.assertNotIn("\r", fs.text("a.py"))

    def test_paths_with_spaces_and_unicode(self):
        write_tree(self.tmp, {"my dir/café.py": "x = 1\n"})
        fs = FileSet.from_directory(self.tmp, Config())
        self.assertEqual(["my dir/café.py"], fs.paths())
        self.assertEqual("x = 1\n", fs.text("my dir/café.py"))

    def test_language_filter(self):
        write_tree(self.tmp, {"a.py": "x\n", "b.ts": "y\n", "c.md": "z\n"})
        fs = FileSet.from_directory(self.tmp, Config())
        self.assertEqual(["a.py"], fs.paths(languages={"python"}))


class SkipRules(_Tmp):
    def test_large_and_minified_files_are_skipped_with_reason(self):
        write_tree(
            self.tmp,
            {
                "big.js": "a" * 2_000_001,
                "app.min.js": "var a=1;\n",
                "ok.js": "const a = 1;\n",
            },
        )
        fs = FileSet.from_directory(self.tmp, Config())
        self.assertEqual(["ok.js"], fs.paths())
        self.assertEqual({"too-large": 1, "minified": 1}, fs.stats["skipped"])

    def test_long_line_bundle_is_minified(self):
        write_tree(self.tmp, {"bundle.js": ("x" * 400 + "\n") * 10})
        fs = FileSet.from_directory(self.tmp, Config())
        self.assertEqual([], fs.paths())
        self.assertEqual({"minified": 1}, fs.stats["skipped"])

    def test_binary_skipped(self):
        (self.tmp / "img.png").write_bytes(b"\x89PNG\x00\x00binary")
        fs = FileSet.from_directory(self.tmp, Config())
        self.assertEqual([], fs.paths())

    def test_default_excludes(self):
        write_tree(
            self.tmp,
            {
                "dist/a.js": "x\n",
                ".next/b.js": "x\n",
                "venv/lib/c.py": "x\n",
                "src/__pycache__/d.py": "x\n",
                "src/keep.py": "x\n",
            },
        )
        fs = FileSet.from_directory(self.tmp, Config())
        self.assertEqual(["src/keep.py"], fs.paths())

    def test_route_directories_named_like_build_output_are_analyzed(self):
        kept = ["app/api/vendor/[id]/route.ts", "app/api/coverage/route.ts", "src/routes/build/app.js", "src/env/app.js",
                "src/out/app.js", "services/api/app/env/api.py"]
        output = ["dist/a.js", "build/b.js", "out/c.js", "coverage/d.js", "vendor/e.js", "env/f.py",
                  "packages/ui/dist/g.js", "services/api/env/h.py", "tools/env/lib/i.py", "static/vendor/j.js"]
        files = {p: "x\n" for p in kept + output}
        files.update({"packages/ui/package.json": "{}", "services/api/requirements.txt": "", "tools/env/pyvenv.cfg": ""})
        write_tree(self.tmp, files)
        fs = FileSet.from_directory(self.tmp, Config())
        self.assertEqual(sorted(kept), [p for p in fs.paths() if p.endswith((".js", ".ts", ".py"))])

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_committed_code_in_an_excluded_directory_is_counted_and_named(self):
        write_tree(self.tmp, {"src/app.py": "x\n", "vendor/api.py": "y\n", "vendor/LICENSE": "z\n", "node_modules/x/index.js": "x\n"})
        git_init(self.tmp)
        fs = FileSet.from_directory(self.tmp, Config())
        self.assertEqual((["src/app.py"], {"default-excluded-dir": 3}), (fs.paths(), fs.stats["skipped"]))
        self.assertEqual(["Not analyzed, because of the directory name: 2 code file(s) under node_modules, vendor."], fs.stats["notes"])

    def test_other_languages_are_counted_as_unsupported(self):
        write_tree(self.tmp, {"src/App.vue": "x\n", "a.svelte": "x\n", "b.astro": "x\n", "c.ipynb": "{}\n", "d.lua": "x\n",
                              "e.cpp": "x\n", "f.dart": "x\n", "app.py": "x\n"})
        fs = FileSet.from_directory(self.tmp, Config())
        self.assertEqual({"vue": 1, "svelte": 1, "astro": 1, "notebook": 1, "lua": 1, "c++": 1, "dart": 1}, fs.stats["unsupported"])

    def test_lockfiles_are_readable_but_not_scanned(self):
        names = ["Pipfile.lock", "bun.lock", "pdm.lock", "poetry.lock", "uv.lock", "yarn.lock"]
        write_tree(self.tmp, {**{name: "x\n" for name in names}, "other.lock": "x\n", "app.py": "x\n"})
        fs = FileSet.from_directory(self.tmp, Config())
        self.assertEqual(["app.py"], fs.paths())
        self.assertEqual([True] * 6 + [False], [fs.exists(name) for name in [*names, "other.lock"]])
        self.assertEqual("x\n", fs.text("yarn.lock"))

    def test_oversized_lockfiles_and_totals_are_skipped_with_a_reason(self):
        write_tree(self.tmp, {"package-lock.json": "x" * 3000, "a.py": "y" * 400, "b.py": "z" * 400, "c.py": "w" * 400})
        with mock.patch("permiscope.files._MAX_LOCKFILE_BYTES", 2000), mock.patch("permiscope.files._MAX_TOTAL_BYTES", 1000):
            fs = FileSet.from_directory(self.tmp, Config(max_file_bytes=1000))
        self.assertEqual((["a.py", "b.py"], {"too-large": 1, "total-size-limit": 1}), (fs.paths(), fs.stats["skipped"]))

    @unittest.skipUnless(os.name == "posix" and os.geteuid() != 0, "needs POSIX permissions")
    def test_unreadable_directories_are_counted(self):
        write_tree(self.tmp, {"app.py": "x\n", "secret/api.py": "y\n"})
        os.chmod(self.tmp / "secret", 0)
        self.addCleanup(os.chmod, self.tmp / "secret", 0o755)
        fs = FileSet.from_directory(self.tmp, Config())
        self.assertEqual((["app.py"], {"unreadable-dir": 1}), (fs.paths(), fs.stats["skipped"]))

    def test_a_symlink_loop_is_not_an_error(self):
        if not hasattr(os, "symlink"):
            self.skipTest("needs symlinks")
        write_tree(self.tmp, {"app.py": "x\n"})
        os.symlink("loop.py", self.tmp / "loop.py")
        self.assertEqual(["app.py"], FileSet.from_directory(self.tmp, Config()).paths())

    def test_config_exclude_globs(self):
        write_tree(self.tmp, {"legacy/a.py": "x\n", "src/b.py": "x\n"})
        fs = FileSet.from_directory(self.tmp, Config(exclude=["legacy/**"]))
        self.assertEqual(["src/b.py"], fs.paths())
        self.assertEqual({"excluded": 1}, fs.stats["skipped"])


@unittest.skipUnless(hasattr(os, "symlink") and hasattr(os, "mkfifo"), "needs POSIX symlinks and FIFOs")
class UntrustedLinks(_Tmp):
    """A scanned repository can't make Permiscope read files outside it or block on a device."""

    def setUp(self):
        super().setUp()
        self.repo = self.tmp / "repo"
        self.outside = self.tmp / "outside"
        write_tree(self.outside, {"creds.ts": (
            "import express from 'express';\n"
            "const app = express();\n"
            f"app.get('/outside-only/:id', (req, res) => res.send('{OUTSIDE_SECRET}'));\n"
        )})
        write_tree(self.repo, {
            "package.json": '{"dependencies": {"express": "4.18.2"}}\n',
            "src/app.ts": "export const a = 1;\n",
        })
        os.symlink(self.outside / "creds.ts", self.repo / "src" / "leak.ts")
        os.symlink("../../outside/creds.ts", self.repo / "src" / "relative-leak.ts")
        os.symlink("app.ts", self.repo / "src" / "alias.ts")

    def test_links_outside_the_root_are_skipped_in_a_plain_directory(self):
        os.symlink("/dev/zero", self.repo / "src" / "zero.ts")
        os.mkfifo(self.repo / "src" / "pipe.ts")
        fs = FileSet.from_directory(self.repo, Config())
        self.assertEqual(["package.json", "src/alias.ts", "src/app.ts"], fs.paths())
        self.assertEqual({"outside-root": 3, "not-a-regular-file": 1}, fs.stats["skipped"])

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_links_outside_the_root_are_skipped_in_a_git_checkout(self):
        git_init(self.repo)
        git_commit_all(self.repo)
        fs = FileSet.from_directory(self.repo, Config())
        self.assertEqual(["package.json", "src/alias.ts", "src/app.ts"], fs.paths())
        self.assertEqual({"outside-root": 2}, fs.stats["skipped"])

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_a_revision_never_reads_symlink_targets(self):
        git_init(self.repo)
        git_commit_all(self.repo)
        fs = FileSet.from_git_revision(self.repo, "HEAD", Config())
        self.assertEqual(["package.json", "src/app.ts"], fs.paths())

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_nothing_from_outside_reaches_any_report(self):
        git_init(self.repo)
        git_commit_all(self.repo)
        report = json.dumps(engine.scan(self.repo).to_dict())
        self.assertNotIn("/outside-only", report)
        self.assertNotIn(OUTSIDE_SECRET[8:], report)


@unittest.skipUnless(shutil.which("git") and os.name == "posix", "needs git and a POSIX shell")
class HostileGit(_Tmp):
    """git runs on the scanned repository, whose settings are as untrusted as its code."""

    def setUp(self):
        super().setUp()
        self.repo = self.tmp / "repo"
        self.marker = self.tmp / "executed"
        self.touch = f"touch {shlex.quote(str(self.marker))}"

    def git(self, cwd, *args):
        return subprocess.run(["git", "-C", str(cwd), "-c", "user.name=t", "-c", "user.email=t@example.test",
                               "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, text=True).stdout

    def test_repository_settings_and_hooks_never_run(self):
        write_tree(self.repo, {"app.py": "x = 1\n"})
        git_init(self.repo)
        git_commit_all(self.repo)
        write_tree(self.repo, {"new.py": "y = 1\n"})
        self.git(self.repo, "config", "core.fsmonitor", f"{self.touch}; #")
        hook = self.repo / ".git" / "hooks" / "post-index-change"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text(f"#!/bin/sh\n{self.touch}\n", encoding="utf-8")
        hook.chmod(0o755)
        self.assertEqual(["app.py", "new.py"], FileSet.from_directory(self.repo, Config()).paths())
        self.assertEqual(["app.py"], FileSet.from_git_revision(self.repo, "HEAD", Config()).paths())
        self.assertFalse(self.marker.exists())

    def test_a_committed_bare_repository_is_scanned_as_plain_files(self):
        config = f'[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n\tfsmonitor = "{self.touch}; #"\n'
        write_tree(self.repo, {"services/api/HEAD": "ref: refs/heads/main\n", "services/api/config": config,
                               "services/api/objects/.keep": "", "services/api/refs/.keep": "",
                               "services/api/info/exclude": "hidden.py\n",
                               "services/api/app.py": "x = 1\n", "services/api/hidden.py": "y = 1\n"})
        git_init(self.repo)
        git_commit_all(self.repo)
        self.git(self.tmp, "clone", "-q", str(self.repo), str(self.tmp / "clone"))
        fs = FileSet.from_directory(self.tmp / "clone" / "services" / "api", Config())
        self.assertEqual(["app.py", "hidden.py"], fs.paths())
        self.assertFalse(self.marker.exists())

    def test_a_partial_clone_is_never_fetched_from(self):
        write_tree(self.repo, {"app.py": "one = 1\n"})
        git_init(self.repo)
        for key in ("uploadpack.allowFilter", "uploadpack.allowAnySHA1InWant"):
            self.git(self.repo, "config", key, "true")
        git_commit_all(self.repo)
        write_tree(self.repo, {"app.py": "two = 2\n"})
        git_commit_all(self.repo)
        clone = self.tmp / "clone"
        self.git(self.tmp, "clone", "-q", "--filter=blob:none", self.repo.as_uri(), str(clone))
        self.git(clone, "config", "remote.origin.uploadpack", f"{self.touch}; git-upload-pack")
        objects = sorted(p.name for p in (clone / ".git" / "objects").rglob("*"))
        with self.assertRaisesRegex(ValueError, "1 file.*not in this clone.*fetch"):
            FileSet.from_git_revision(clone, "HEAD~1", Config())
        self.assertEqual(objects, sorted(p.name for p in (clone / ".git" / "objects").rglob("*")))
        self.assertFalse(self.marker.exists())

    def test_git_comes_from_an_absolute_path_outside_the_scanned_directory(self):
        real = pathlib.Path(shutil.which("git")).resolve().parent
        for name in ("planted", "repo/bin"):
            tool = self.tmp / name / "git"
            tool.parent.mkdir(parents=True)
            tool.write_text(f"#!/bin/sh\n{self.touch}\n", encoding="utf-8")
            tool.chmod(0o755)
        cwd = os.getcwd()
        os.chdir(self.tmp / "planted")
        self.addCleanup(os.chdir, cwd)
        for entries, found in (["", "."], None), ([str(self.repo / "bin")], None), (
                ["", ".", str(self.repo / "bin"), str(real)], str(real / "git")):
            with self.subTest(entries=entries), mock.patch.dict(os.environ, {"PATH": os.pathsep.join(entries)}):
                self.assertEqual(found, find_git(self.repo))
                self.assertEqual([], FileSet.from_directory(self.repo, Config()).paths({"python"}))
        self.assertFalse(self.marker.exists())


@unittest.skipUnless(shutil.which("git"), "git not installed")
class GitListing(_Tmp):
    def test_a_revision_with_thousands_of_files_does_not_deadlock(self):
        # Enough to fill the pipes to and from git. One blob under many names needs no files on disk.
        write_tree(self.tmp, {"app.py": "x = 1\n" * 10})
        (self.tmp / "video.mp4").write_bytes(b"\x00" * 3_000_000)
        git_init(self.tmp)
        git_commit_all(self.tmp)
        blob = subprocess.run(["git", "-C", str(self.tmp), "rev-parse", "HEAD:app.py"], capture_output=True, text=True, check=True).stdout.strip()
        index = "".join(f"100644 {blob}\tsrc/m{i:04}.py\n" for i in range(3500))
        subprocess.run(["git", "-C", str(self.tmp), "update-index", "--add", "--index-info"], input=index.encode(), check=True)
        tree = subprocess.run(["git", "-C", str(self.tmp), "write-tree"], capture_output=True, text=True, check=True).stdout.strip()
        script = ("import pathlib, sys; from permiscope.config import Config; from permiscope.files import FileSet; "
                  "print(len(FileSet.from_git_revision(pathlib.Path(sys.argv[1]), sys.argv[2], Config()).paths()))")
        proc = subprocess.run([sys.executable, "-c", script, str(self.tmp), tree], capture_output=True, text=True, timeout=60,
                              env={**os.environ, "PYTHONPATH": str(SCRIPTS)})
        self.assertEqual("3501", proc.stdout.strip(), proc.stderr)

    def test_a_package_named_like_the_scanned_directory_is_kept(self):
        write_tree(self.tmp, {"mysite/manage.py": "x\n", "mysite/mysite/urls.py": "x\n"})
        git_init(self.tmp)
        self.assertEqual(["manage.py", "mysite/urls.py"], FileSet.from_directory(self.tmp / "mysite", Config()).paths())

    def test_a_directory_ignored_by_the_enclosing_repository_is_walked(self):
        write_tree(self.tmp, {".gitignore": "tmp/\n", "tmp/app/app.py": "x\n", "tmp/app/keep.py": "x\n"})
        git_init(self.tmp)
        self.git_add_force("tmp/app/keep.py")
        fs = FileSet.from_directory(self.tmp / "tmp" / "app", Config())
        self.assertEqual((["app.py", "keep.py"], "walk"), (fs.paths(), fs.stats["source"]))

    def git_add_force(self, path):
        subprocess.run(["git", "-C", str(self.tmp), "add", "-f", path], check=True)

    def test_a_conflicted_file_is_listed_once(self):
        write_tree(self.tmp, {"app.py": "base\n"})
        git_init(self.tmp)
        git_commit_all(self.tmp)
        run = lambda *a, **k: subprocess.run(["git", "-C", str(self.tmp), *a], capture_output=True, **k)  # noqa: E731
        run("checkout", "-qb", "other", check=True)
        write_tree(self.tmp, {"app.py": "theirs\n"})
        git_commit_all(self.tmp)
        run("checkout", "-q", "-", check=True)
        write_tree(self.tmp, {"app.py": "ours\n"})
        git_commit_all(self.tmp)
        self.assertNotEqual(0, run("merge", "other").returncode)
        fs = FileSet.from_directory(self.tmp, Config())
        self.assertEqual((1, 1), (fs.stats["seen"], fs.stats["analyzed"]))

    def test_submodules_and_nested_repositories_are_counted_and_named(self):
        write_tree(self.tmp, {"app.py": "x\n", "nested/api.py": "y\n"})
        git_init(self.tmp)
        git_init(self.tmp / "nested")
        git_commit_all(self.tmp / "nested")
        fs = FileSet.from_directory(self.tmp, Config())
        self.assertEqual((["app.py"], {"nested-repository": 1}), (fs.paths(), fs.stats["skipped"]))
        self.assertIn("nested", fs.stats["notes"][0])
        subprocess.run(["git", "-C", str(self.tmp), "add", "nested"], check=True, capture_output=True)
        fs = FileSet.from_directory(self.tmp, Config())
        self.assertEqual({"nested-repository": 1}, fs.stats["skipped"])


class Helpers(unittest.TestCase):
    def test_language_of(self):
        self.assertEqual("typescript", language_of("a/b.tsx"))
        self.assertEqual("javascript", language_of("a/b.mjs"))
        self.assertEqual("python", language_of("x.py"))
        self.assertIsNone(language_of("README"))

    def test_is_test_path(self):
        for p in ["tests/test_a.py", "src/a.test.ts", "src/__tests__/a.ts", "a_test.py", "spec/a.spec.js",
                  "crm/tests.py", "tests.py", "app/test.py"]:
            self.assertTrue(is_test_path(p), p)
        # A Next.js route is named after its URL.
        self.assertFalse(is_test_path("app/api/tests/[id]/route.ts"))
        self.assertFalse(is_test_path("src/app/spec/route.js"))
        self.assertTrue(is_test_path("app/api/__tests__/route.ts"))
        self.assertTrue(is_test_path("app/api/tests/route.test.ts"))
        for p in ["src/testing_utils_prod.py", "src/contest.ts", "crm/latests.py", "src/attest.py"]:
            self.assertFalse(is_test_path(p), p)


if __name__ == "__main__":
    unittest.main()


class TestRunnerConfigs(unittest.TestCase):
    def test_a_test_runners_configuration_is_test_code(self):
        for path in ("playwright.config.ts", "apps/web/vitest.config.mts", "cypress.config.js", "playwright.ct.config.ts",
                     "jest.config.cjs", "wdio.config.ts"):
            with self.subTest(path):
                self.assertTrue(is_test_path(path))
        for path in ("next.config.ts", "src/config.ts", "src/playwright-config.ts", "tailwind.config.js"):
            with self.subTest(path):
                self.assertFalse(is_test_path(path))

    def test_nonproduction_paths_cover_evals_mocks_and_env_templates(self):
        from permiscope.files import nonproduction_dir
        for path in ("tools/evals/manifest.py", "evaluation/servers/grep_server.py", "frontend/mock-backend.js",
                     "testproj/users/views.py", "test_data/config.yaml", "dev-scripts/postman.json",
                     ".env.example", ".env-example"):
            with self.subTest(path):
                self.assertIsNotNone(nonproduction_dir(path))
        for path in ("src/app.ts", ".env", ".env.production", "app/routes/users.py"):
            with self.subTest(path):
                self.assertIsNone(nonproduction_dir(path))
