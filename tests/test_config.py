import json
import os
import pathlib
import shutil
import tempfile
import unittest

from tests.helpers import ROOT, schema_errors, write_tree

from permiscope.config import Config, ConfigError, load_config


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="psc-cfg-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_missing_config_defaults(self):
        cfg = load_config(self.tmp)
        self.assertEqual(Config(), cfg)

    def test_invalid_json_raises_configerror_with_path(self):
        write_tree(self.tmp, {".permiscope.json": "{nope"})
        with self.assertRaises(ConfigError) as ctx:
            load_config(self.tmp)
        self.assertIn(".permiscope.json", str(ctx.exception))

    def test_unknown_key_rejected(self):
        write_tree(self.tmp, {".permiscope.json": '{"exclud": []}'})
        with self.assertRaises(ConfigError) as ctx:
            load_config(self.tmp)
        self.assertIn("exclud", str(ctx.exception))

    def test_ignore_entries_parsed(self):
        write_tree(
            self.tmp,
            {
                ".permiscope.json": """{
                  "exclude": ["legacy/**"],
                  "ignore": [{"rule": "PSC-AUTHZ-001", "path": "src/public/**", "reason": "public catalog"}],
                  "public_paths": ["/catalog"],
                  "auth_middleware": ["gatekeeper"],
                  "authz_functions": ["assertTenantAccess"]
                }"""
            },
        )
        cfg = load_config(self.tmp)
        self.assertEqual(["legacy/**"], cfg.exclude)
        self.assertEqual("PSC-AUTHZ-001", cfg.ignore[0].rule)
        self.assertEqual("public catalog", cfg.ignore[0].reason)
        self.assertEqual(["gatekeeper"], cfg.auth_middleware)
        self.assertEqual(["assertTenantAccess"], cfg.authz_functions)

    def test_ignore_requires_reason(self):
        write_tree(self.tmp, {".permiscope.json": '{"ignore": [{"rule": "PSC-AUTHZ-001"}]}'})
        with self.assertRaises(ConfigError):
            load_config(self.tmp)

    def test_explicit_path(self):
        write_tree(self.tmp, {"conf/p.json": '{"max_file_bytes": 10}'})
        cfg = load_config(self.tmp, self.tmp / "conf/p.json")
        self.assertEqual(10, cfg.max_file_bytes)

    def test_explicit_path_must_exist(self):
        with self.assertRaisesRegex(ConfigError, "config file not found"):
            load_config(self.tmp, self.tmp / "nope.json")

    def test_unreadable_config(self):
        (self.tmp / ".permiscope.json").write_bytes(b'{"exclude": ["\xff"]}')
        with self.assertRaisesRegex(ConfigError, "cannot read config"):
            load_config(self.tmp)
        (self.tmp / ".permiscope.json").unlink()
        (self.tmp / ".permiscope.json").mkdir()
        with self.assertRaisesRegex(ConfigError, "must be a regular file"):
            load_config(self.tmp)

    @unittest.skipUnless(os.path.exists("/dev/zero"), "needs /dev/zero")
    def test_config_linked_to_a_device_is_rejected_without_reading_it(self):
        os.symlink("/dev/zero", self.tmp / ".permiscope.json")
        with self.assertRaisesRegex(ConfigError, "must be a regular file"):
            load_config(self.tmp)

    @unittest.skipUnless(hasattr(os, "symlink"), "needs symlinks")
    def test_a_discovered_config_linked_to_another_file_is_rejected_without_showing_it(self):
        write_tree(self.tmp, {"creds.json": '{"auths-token-abc123": 1}', "out/app.py": "x\n",
                              "in/app.py": "x\n", "in/conf.json": '{"max_file_bytes": 10}'})
        os.symlink(os.path.join("..", "creds.json"), self.tmp / "out" / ".permiscope.json")
        with self.assertRaisesRegex(ConfigError, "outside the scanned directory") as ctx:
            load_config(self.tmp / "out")
        self.assertNotIn("abc123", str(ctx.exception))
        os.symlink("conf.json", self.tmp / "in" / ".permiscope.json")
        self.assertEqual(10, load_config(self.tmp / "in").max_file_bytes)

    def test_oversized_config_is_rejected(self):
        (self.tmp / ".permiscope.json").write_text('{"exclude": []}' + " " * 1_000_001, encoding="utf-8")
        with self.assertRaisesRegex(ConfigError, "larger than 1000 KB"):
            load_config(self.tmp)

    def test_invalid_values_name_the_problem(self):
        for data, message in INVALID:
            with self.subTest(data=data):
                write_tree(self.tmp, {".permiscope.json": json.dumps(data)})
                with self.assertRaises(ConfigError) as ctx:
                    load_config(self.tmp)
                self.assertIn(message, str(ctx.exception))
                self.assertIn(".permiscope.json", str(ctx.exception))

    def test_valid_configs_load(self):
        for data in VALID:
            with self.subTest(data=data):
                write_tree(self.tmp, {".permiscope.json": json.dumps(data)})
                load_config(self.tmp)

    def test_rule_globs_are_accepted(self):
        write_tree(self.tmp, {".permiscope.json": json.dumps(
            {"ignore": [{"rule": "PSC-AUTHN-*", "reason": "legacy"}, {"rule": "psc-authz-00?", "reason": "x"}]})})
        self.assertEqual(["PSC-AUTHN-*", "psc-authz-00?"], [e.rule for e in load_config(self.tmp).ignore])


VALID = [
    {},
    {"$schema": "./node_modules/x.json", "exclude": ["a/**"], "public_paths": ["/health"], "max_file_bytes": 1},
    {"ignore": [{"rule": "PSC-AUTHZ-001", "reason": "reviewed"}]},
    {"ignore": [{"path": "src/legacy/**", "reason": "reviewed"}]},
    {"ignore": [{"rule": "PSC-*", "path": "vendor/**", "reason": "third-party"}]},
    {"auth_middleware": [], "authz_functions": ["assertTenant"]},
    {"max_file_bytes": 1.0},
]

INVALID = [
    ([], "top level must be a JSON object"),
    ({"exclude": "src/**"}, "'exclude' must be a list of strings"),
    ({"public_paths": [1]}, "'public_paths' must be a list of strings"),
    ({"auth_middleware": None}, "'auth_middleware' must be a list of strings"),
    ({"authz_functions": [["x"]]}, "'authz_functions' must be a list of strings"),
    ({"ignore": {"rule": "PSC-AUTHZ-001"}}, "'ignore' must be a list"),
    ({"ignore": ["PSC-AUTHZ-001"]}, "ignore[0] must be an object"),
    ({"ignore": [{"rule": "PSC-AUTHZ-001", "reason": "   "}]}, "needs a non-empty 'reason'"),
    ({"ignore": [{"reason": "why"}]}, "needs 'rule', 'path', or both"),
    ({"ignore": [{"rule": "PSC-AUTHZ-001", "paht": "src/public/**", "reason": "typo"}]}, "unknown key(s) paht"),
    ({"ignore": [{"rule": 1, "reason": "why"}]}, "ignore[0].rule must be a non-empty string"),
    ({"ignore": [{"path": "", "reason": "why"}]}, "ignore[0].path must be a non-empty string"),
    ({"ignore": [{"rule": "AUTHZ-001", "reason": "why"}]}, "is not a rule ID or glob"),
    ({"max_file_bytes": 0}, "'max_file_bytes' must be a positive integer"),
    ({"max_file_bytes": "10"}, "'max_file_bytes' must be a positive integer"),
    ({"max_file_bytes": True}, "'max_file_bytes' must be a positive integer"),
    ({"max_file_bytes": 1.5}, "'max_file_bytes' must be a positive integer"),
    ({"$schema": 5}, "'$schema' must be a string"),
    ({"exclude": [], "max_files": 10}, "unknown key(s) max_files"),
]


class Schema(unittest.TestCase):
    """The published JSON Schema (for editors) and the loader accept and reject the same configs."""

    SCHEMA = json.loads((ROOT / "plugins" / "permiscope" / "skills" / "permiscope" / "assets" / "permiscope-config.schema.json")
                        .read_text(encoding="utf-8"))

    def test_schema_agrees_with_the_loader(self):
        for data in VALID:
            with self.subTest(valid=data):
                self.assertEqual([], schema_errors(data, self.SCHEMA))
        for data, _ in INVALID:
            with self.subTest(invalid=data):
                self.assertTrue(schema_errors(data, self.SCHEMA), "the schema accepts what the loader rejects")

    def test_bundled_example_config_is_valid(self):
        example = ROOT / "plugins" / "permiscope" / "skills" / "permiscope" / "assets" / "permiscope.example.json"
        data = json.loads(example.read_text(encoding="utf-8"))
        self.assertEqual([], schema_errors(data, self.SCHEMA))
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="psc-cfg-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        load_config(tmp, example)

    def test_every_example_app_config_is_valid(self):
        for path in sorted((ROOT / "examples").glob("*/.permiscope.json")):
            with self.subTest(path.parent.name):
                self.assertEqual([], schema_errors(json.loads(path.read_text(encoding="utf-8")), self.SCHEMA))
                load_config(path.parent)


if __name__ == "__main__":
    unittest.main()
