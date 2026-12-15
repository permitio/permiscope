import json
import re
import unittest
from pathlib import Path

from tests.eval_examples import MIN_PRECISION, MIN_RECALL, evaluate, secure_findings, unexplained
from tests.helpers import scan_files

from permiscope.rules import REGISTRY  # noqa: E402  (eval_examples puts the engine on sys.path)

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
VULNERABLE = sorted(p.parent for p in EXAMPLES.glob("vulnerable-*/expected.json"))
SECURE = sorted(p for p in EXAMPLES.glob("secure-*") if p.is_dir())
# Words that would tell a reviewer where the bugs are.
GIVEAWAYS = re.compile(r"(?i)\b(?:vulnerab\w*|planted|permiscope|PSC-[A-Z]+-\d{3})\b")
SOURCE_SUFFIXES = {".py", ".ts", ".tsx", ".js", ".mjs", ".rego", ".prisma", ".md", ".toml", ".ini", ".txt"}


def labels(app: Path) -> dict:
    return json.loads((app / "expected.json").read_text(encoding="utf-8"))


def source_files(app: Path):
    for path in sorted(app.rglob("*")):
        if path.is_file() and path.suffix in SOURCE_SUFFIXES and "node_modules" not in path.parts:
            yield path


class Examples(unittest.TestCase):
    def test_the_readme_counts_the_planted_bugs_of_its_example(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        labels = json.loads((EXAMPLES / "vulnerable-express-api" / "expected.json").read_text(encoding="utf-8"))["expected"]
        self.assertIn(f"labels {len(labels)} planted bugs", readme)

    def test_vulnerable_apps_meet_minimum_recall(self):
        for app in VULNERABLE:
            with self.subTest(app=app.name):
                ev = evaluate(app)
                self.assertGreaterEqual(
                    ev.recall, MIN_RECALL,
                    f"{ev.app} recall {ev.recall:.2%} (fn={ev.fn}):\n" + "\n".join(
                        d for d in ev.details if d.startswith("FN")
                    ),
                )

    def test_vulnerable_apps_meet_minimum_precision(self):
        for app in VULNERABLE:
            with self.subTest(app=app.name):
                ev = evaluate(app)
                self.assertGreaterEqual(
                    ev.precision, MIN_PRECISION,
                    f"{ev.app} precision {ev.precision:.2%} (fp={ev.fp}):\n" + "\n".join(
                        d for d in ev.details if d.startswith("FP")
                    )[:2000],
                )

    def test_secure_apps_have_no_findings(self):
        for secure in SECURE:
            with self.subTest(app=secure.name):
                found = secure_findings(secure)
                self.assertEqual([], [f"{f.rule_id} {f.location.path}:{f.location.line} {f.title}" for f in found])


    def test_every_finding_in_a_vulnerable_app_is_labelled_or_allowed(self):
        """Low-confidence findings too: an allowance names one finding, so dropping or adding any other shows here."""
        for app in VULNERABLE:
            with self.subTest(app=app.name):
                extra, stale = unexplained(app)
                self.assertEqual([], [f"{f.rule_id} {f.location.path}:{f.location.line} {f.location.snippet}" for f in extra])
                self.assertEqual([], stale, "an allowance that no finding uses")


ORDINARY = {
    "express": {
        "package.json": '{"dependencies":{"express":"^4.21.0","jsonwebtoken":"^9.0.2","mongoose":"^8.0.0"}}',
        "src/middleware/auth.js": (
            "const jwt = require('jsonwebtoken');\n"
            "exports.requireAuth = (req, res, next) => {\n"
            "  const token = (req.headers.authorization || '').replace('Bearer ', '');\n"
            "  try {\n"
            "    req.user = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'], audience: 'api', issuer: 'acme' });\n"
            "    next();\n"
            "  } catch (err) {\n"
            "    res.status(401).json({ error: 'unauthorized' });\n"
            "  }\n"
            "};\n"
            "exports.requireRole = (role) => (req, res, next) => (req.user.role === role ? next() : res.sendStatus(403));\n"
            "exports.isSessionExpired = (s) => { try { return s.exp < Date.now(); } catch { return true; } };\n"),
        "src/routes/posts.js": (
            "const { Router } = require('express');\nconst router = Router();\n"
            "const { requireAuth, requireRole } = require('../middleware/auth');\n"
            "const Post = require('../models/Post');\n"
            "router.post('/posts', requireAuth, async (req, res) => {\n"
            "  if (!req.body.title) return res.status(400).json({ error: 'title is required' });\n"
            "  const post = await Post.create({ title: req.body.title, body: req.body.body, author: req.user.sub });\n"
            "  res.status(201).json({ id: post.id });\n"
            "});\n"
            "router.get('/me', requireAuth, async (req, res) => {\n"
            "  const user = await User.findById(req.user.sub).select('-password');\n"
            "  res.json(user);\n"
            "});\n"
            "router.put('/users/:id/role', requireAuth, requireRole('admin'), async (req, res) => {\n"
            "  if (!['user', 'editor'].includes(req.body.role)) return res.status(400).end();\n"
            "  await User.findByIdAndUpdate(req.params.id, { role: req.body.role });\n"
            "  res.sendStatus(204);\n"
            "});\n"
            "router.get('/orgs/:orgId/projects', requireAuth, async (req, res) => {\n"
            "  const member = await Membership.findOne({ org: req.params.orgId, user: req.user.sub });\n"
            "  if (!member) return res.sendStatus(404);\n"
            "  res.json(await Project.find({ orgId: req.params.orgId }).limit(50));\n"
            "});\n"
            "module.exports = router;\n"),
        "src/app.js": (
            "const express = require('express');\n"
            "const app = express();\n"
            "app.use(require('./routes/posts'));\n"
            "app.use((req, res, next) => {\n"
            "  const origin = req.headers.origin;\n"
            "  if (ALLOWED_ORIGINS.includes(origin)) {\n"
            "    res.setHeader('Access-Control-Allow-Origin', origin);\n"
            "    res.setHeader('Access-Control-Allow-Credentials', 'true');\n"
            "  }\n"
            "  next();\n"
            "});\n"),
        "src/i18n/en.js": "module.exports = { secret: 'Secret', clientSecret: 'Client secret', password: 'Password must contain 8 chars' };\n",
        "web/prefs.js": "localStorage.setItem('accessibility-mode', 'on');\nif (r.nextToken === nextToken) stop();\n",
    },
    "fastapi": {
        "requirements.txt": "fastapi==0.115.0\npyjwt>=2.8.0\n",
        "app/main.py": (
            "import jwt\n"
            "import requests\n"
            "from fastapi import Depends, FastAPI, Header, HTTPException\n"
            "app = FastAPI()\n"
            "def current_user(authorization: str = Header()):\n"
            "    try:\n"
            "        return jwt.decode(authorization, settings.key, algorithms=['RS256'], audience='api', issuer='acme')\n"
            "    except jwt.PyJWTError as exc:\n"
            "        raise HTTPException(status_code=401) from exc\n"
            "@app.get('/notes')\n"
            "def notes(user=Depends(current_user), db=Depends(get_db)):\n"
            "    return db.query(Note).filter(Note.owner_id == user['sub']).limit(50).all()\n"
            "def load(img, verify=False):\n"
            "    return img.load(verify=False)\n"
            "def is_token_revoked(token):\n"
            "    try:\n"
            "        return store.check(token)\n"
            "    except Exception:\n"
            "        return True\n"),
    },
}


class OrdinaryCode(unittest.TestCase):
    """Idioms the tutorials teach and the secure twins happen not to use. None of them is a weakness."""

    def test_ordinary_apps_have_nothing_to_triage(self):
        for name, files in ORDINARY.items():
            with self.subTest(name):
                found = [f"{f.rule_id} {f.severity}/{f.confidence} {f.location.path}:{f.location.line}"
                         for f in scan_files(files).open_findings()
                         if f.confidence != "low" and f.kind == "vulnerability"]
                self.assertEqual([], found)


class ExampleLabels(unittest.TestCase):
    """`expected.json` files stay accurate as the apps and the rule set change."""

    def test_label_files_are_well_formed(self):
        for app in VULNERABLE:
            data = labels(app)
            with self.subTest(app=app.name):
                self.assertEqual(app.name, data["app"])
                self.assertIsInstance(data["expected"], list)
                self.assertIsInstance(data.get("allowed_extra", []), list)
                self.assertTrue(data["expected"], "an example with no labels measures nothing")
            for i, label in enumerate(data["expected"] + data.get("allowed_extra", [])):
                with self.subTest(app=app.name, label=i, rule=label.get("rule")):
                    self.assertLessEqual({"rule", "file", "note"}, set(label), "every label needs rule, file and note")
                    self.assertTrue(label["note"].strip(), "the note says what the planted bug is, or why the extra is fine")
                    if label["file"] != "*":
                        self.assertTrue(label.get("contains"), "file-level labels need a `contains` anchor")

    def test_labels_name_real_rules(self):
        for app in VULNERABLE:
            data = labels(app)
            for label in data["expected"] + data.get("allowed_extra", []):
                with self.subTest(app=app.name, rule=label["rule"]):
                    self.assertIn(label["rule"], REGISTRY)

    def test_label_anchors_exist_in_their_files(self):
        for app in VULNERABLE:
            data = labels(app)
            for label in data["expected"] + data.get("allowed_extra", []):
                if label["file"] == "*":
                    continue
                with self.subTest(app=app.name, file=label["file"], contains=label["contains"]):
                    path = app / label["file"]
                    self.assertTrue(path.is_file(), f"{path} does not exist")
                    self.assertIn(label["contains"], path.read_text(encoding="utf-8"))

    def test_labels_are_not_duplicated(self):
        for app in VULNERABLE:
            with self.subTest(app=app.name):
                keys = [(lab["rule"], lab["file"], lab.get("contains", "")) for lab in labels(app)["expected"]]
                self.assertEqual(sorted(set(keys)), sorted(keys))

    def test_every_rule_is_planted_in_some_example(self):
        planted = {label["rule"] for app in VULNERABLE for label in labels(app)["expected"]}
        missing = sorted(set(REGISTRY) - planted)
        self.assertEqual([], missing, "plant each rule in a vulnerable example and label it in expected.json")

    def test_vulnerable_apps_exclude_their_own_labels(self):
        for app in VULNERABLE:
            with self.subTest(app=app.name):
                config = json.loads((app / ".permiscope.json").read_text(encoding="utf-8"))
                self.assertIn("expected.json", config.get("exclude", []))


class ExamplePairs(unittest.TestCase):
    def test_every_vulnerable_app_has_a_secure_twin(self):
        for app in VULNERABLE:
            with self.subTest(app=app.name):
                twin = EXAMPLES / app.name.replace("vulnerable-", "secure-", 1)
                self.assertTrue(twin.is_dir(), f"{twin.name} is missing")

    def test_every_secure_twin_has_a_vulnerable_app(self):
        for twin in SECURE:
            with self.subTest(app=twin.name):
                self.assertIn(EXAMPLES / twin.name.replace("secure-", "vulnerable-", 1), VULNERABLE)

    def test_secure_twins_carry_no_labels_or_suppressions(self):
        for twin in SECURE:
            with self.subTest(app=twin.name):
                self.assertFalse((twin / "expected.json").exists())
                self.assertFalse((twin / ".permiscope.json").exists(), "a secure twin must be clean without help")
                suppressed = [
                    f"{p.relative_to(twin)}:{n}"
                    for p in source_files(twin)
                    for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1)
                    if "permiscope-ignore" in line
                ]
                self.assertEqual([], suppressed)


class ExampleDocs(unittest.TestCase):
    def test_every_app_has_a_readme(self):
        for app in VULNERABLE + SECURE:
            with self.subTest(app=app.name):
                self.assertTrue((app / "README.md").is_file())

    def test_secure_twins_describe_their_access_model(self):
        for twin in SECURE:
            with self.subTest(app=twin.name):
                self.assertIn("## Access model", (twin / "README.md").read_text(encoding="utf-8"))

    def test_apps_do_not_give_their_bugs_away(self):
        for app in VULNERABLE + SECURE:
            for path in source_files(app):
                text = path.read_text(encoding="utf-8")
                with self.subTest(file=str(path.relative_to(EXAMPLES))):
                    self.assertIsNone(GIVEAWAYS.search(text), "examples read as products; labels belong in expected.json")

    def test_index_lists_every_pair_with_its_label_count(self):
        index = (EXAMPLES / "README.md").read_text(encoding="utf-8")
        for app in VULNERABLE:
            with self.subTest(app=app.name):
                twin = app.name.replace("vulnerable-", "secure-", 1)
                row = next((line for line in index.splitlines() if f"[`{app.name}`]" in line), None)
                self.assertIsNotNone(row, f"examples/README.md has no row for {app.name}")
                self.assertIn(f"[`{twin}`]", row)
                cells = [c.strip() for c in row.strip().strip("|").split("|")]
                self.assertEqual(str(len(labels(app)["expected"])), cells[-1])


class NodeExampleInstalls(unittest.TestCase):
    """``npm install`` and the documented database step work from a fresh checkout."""

    def test_lockfiles_are_complete_or_absent(self):
        for manifest in sorted(EXAMPLES.glob("*/package.json")):
            lock = manifest.with_name("package-lock.json")
            if lock.is_file():
                packages = json.loads(lock.read_text(encoding="utf-8"))["packages"]
                data = json.loads(manifest.read_text(encoding="utf-8"))
                wanted = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
                with self.subTest(app=manifest.parent.name):
                    self.assertEqual([], [name for name in wanted if f"node_modules/{name}" not in packages])

    def test_apps_that_deploy_migrations_ship_them(self):
        for readme in sorted(EXAMPLES.glob("*/README.md")):
            if "prisma migrate deploy" in readme.read_text(encoding="utf-8"):
                with self.subTest(app=readme.parent.name):
                    self.assertTrue(list(readme.parent.glob("prisma/migrations/*/migration.sql")))


if __name__ == "__main__":
    unittest.main()
