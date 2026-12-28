import contextlib
import importlib.util
import io
import math
import random
import re
import unittest

from tests.helpers import ROOT, SCRIPTS, scan_files

from permiscope import calibration, probability
from permiscope.model import Finding, Location
from permiscope.rules import REGISTRY
from permiscope.verdicts import VERDICTS, apply_verdicts, parse_verdicts


def make(rule_id="PSC-AUTHZ-001", kind="vulnerability", confidence="medium", screening=()):
    return Finding(rule_id=rule_id, title="t", category="authorization", kind=kind, severity="high",
                   confidence=confidence, message="m", location=Location(path="a.js", line=1),
                   fingerprint="0123456789abcdef", screening=[{"key": k, "effect": "against", "detail": ""}
                                                              for k in screening])


class Model(unittest.TestCase):
    def test_features(self):
        x = probability.feature_vector("PSC-AUTHZ-001", "vulnerability", "high", ["rls"], cluster=3, files=99)
        self.assertEqual(1.0, x["bias"])
        self.assertEqual(1.0, x["rule-confidence:PSC-AUTHZ-001:high"])
        self.assertEqual(1.0, x["signal:rls"])
        self.assertAlmostEqual(math.log(3), x["cluster"])
        self.assertAlmostEqual(2.0, x["scale"])
        self.assertEqual(0.0, probability.feature_vector("r", "k", "c", [], cluster=1)["cluster"])

    def test_every_rule_scores_strictly_between_zero_and_one(self):
        for rule_id, (meta, _) in sorted(REGISTRY.items()):
            for confidence in ("high", "medium", "low"):
                p = probability.estimate(make(rule_id, meta.kind, confidence), cluster=1, files=100)
                self.assertTrue(0 < p < 1, (rule_id, confidence, p))

    def test_a_screening_signal_never_raises_the_probability(self):
        source = (SCRIPTS / "permiscope" / "screening.py").read_text(encoding="utf-8")
        keys = set(re.findall(r'signal\(\s*"([a-z-]+)"', source))
        self.assertGreaterEqual(len(keys), 20)
        base = probability.estimate(make(), 1, files=100)
        for key in sorted(keys):
            with self.subTest(signal=key):
                f = make(screening=[key])
                self.assertLessEqual(probability.estimate(f, 1, files=100), base)
                self.assertLessEqual(probability.estimate(make(), 1, f.screening, files=100), base)
        self.assertLess(probability.estimate(make(screening=["non-production-path"]), 1, files=100), base)

    def test_prior_ignores_screening(self):
        f = make(screening=["non-production-path"])
        self.assertEqual(probability.prior(f, 1, files=10), probability.prior(make(), 1, files=10))

    def test_annotate_scores_every_finding_and_combines_reviews(self):
        a, b = make(), make("PSC-AUTHN-004", "hardening")
        b.review = {"verdict": "dismissed", "probability": 0.05}
        probability.annotate([a, b], files=50)
        self.assertIsNotNone(a.probability)
        self.assertLess(b.review["combined"], b.probability)
        self.assertEqual(b.review["combined"], probability.effective(b))

    def test_calibration_module_is_consistent(self):
        self.assertTrue(0 < calibration.CUTOFF < 1)
        self.assertEqual(probability.CUTOFF, calibration.CUTOFF)
        self.assertEqual(set(VERDICTS), set(calibration.VERDICT_PROBABILITY))
        families = ("bias", "cluster", "scale", "rule:", "kind:", "confidence:", "rule-confidence:", "signal:")
        for table in (calibration.FULL, calibration.PRIOR):
            self.assertTrue(all(k.startswith(families) for k in table))
        self.assertFalse(any(k.startswith("signal:") for k in calibration.PRIOR))
        self.assertTrue({"intercept", "engine", "reviewer"} <= set(calibration.REVIEW))


class Reviews(unittest.TestCase):
    def test_combine(self):
        self.assertGreater(probability.combine(0.3, 0.9), probability.combine(0.3, 0.2))
        self.assertNotEqual(probability.combine(0.3, 0.5), probability.combine(None, 0.5), "a reviewed finding is refitted")
        for key in ("engine", "reviewer", "verdict"):
            self.assertGreaterEqual(calibration.REVIEW.get(key, 0.0), 0.0, key)
        self.assertGreater(calibration.REVIEW["reviewer"], 0.0)
        self.assertLess(probability.combine(0.5, None, "dismissed"), 0.5)
        self.assertGreater(probability.combine(0.5, None, "confirmed"), 0.5)
        self.assertEqual(0.42, probability.combine(None, 0.42))
        for p in (0.0, 1.0):
            self.assertTrue(0 <= probability.combine(p, p) <= 1)

    def test_a_reviewer_number_replaces_the_engine_number_while_the_engine_weight_is_zero(self):
        """The documentation says so; a refit that gives the engine a weight must change the documentation too."""
        self.assertEqual(0.0, calibration.REVIEW["engine"])
        self.assertEqual(probability.combine(0.01, 0.7), probability.combine(0.99, 0.7))

    def test_a_verdict_that_contradicts_its_probability_is_rejected(self):
        for verdict, p in (("dismissed", 0.9), ("intended", 0.51), ("confirmed", 0.1), ("likely", 0.49)):
            with self.subTest(verdict=verdict, p=p), self.assertRaisesRegex(ValueError, f"{verdict}.*probability {p}"):
                parse_verdicts({"verdicts": [{"fingerprint": "a" * 16, "verdict": verdict, "probability": p}]})
        for verdict, p in (("dismissed", 0.5), ("confirmed", 0.5), ("needs-runtime", 0.9), ("needs-runtime", 0.1)):
            with self.subTest(verdict=verdict, p=p):
                self.assertEqual(1, len(parse_verdicts({"verdicts": [{"fingerprint": "a" * 16, "verdict": verdict, "probability": p}]})))

    def test_combined_probability_stays_off_certainty(self):
        low, high = probability.REVIEW_BOUNDS
        for engine in (None, 0.0, 0.5, 1.0):
            self.assertEqual(high, probability.combine(engine, 1.0, "confirmed"))
            self.assertEqual(low, probability.combine(engine, 0.0, "dismissed"))

    def test_apply_verdicts(self):
        f = make()
        f.probability = 0.4
        verdicts = parse_verdicts({"verdicts": [
            {"fingerprint": f.fingerprint, "verdict": "intended", "probability": 0.1, "reviewer": "goldfish"},
            {"fingerprint": "f" * 16, "verdict": "confirmed"}]})
        self.assertEqual(1, apply_verdicts([f], verdicts))
        self.assertEqual("intended", f.review["verdict"])
        self.assertEqual(0.1, f.review["probability"])
        self.assertEqual(probability.combine(0.4, 0.1, "intended"), f.review["combined"])
        self.assertFalse(probability.meets(f, probability.CUTOFF))

    def test_verdict_probability_must_be_a_number_from_0_to_1(self):
        for bad in (1.5, -0.1, "0.4", True):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "number from 0 to 1"):
                parse_verdicts({"verdicts": [{"fingerprint": "a" * 16, "verdict": "likely", "probability": bad}]})


class Thresholds(unittest.TestCase):
    def test_parse_minimum(self):
        self.assertEqual(probability.CUTOFF, probability.parse_minimum("balanced"))
        self.assertEqual(0.4, probability.parse_minimum("0.4"))
        self.assertEqual(0.4, probability.parse_minimum("40%"))
        for bad in ("most", "140%", "-1"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                probability.parse_minimum(bad)

    def test_meets_and_label(self):
        f = make()
        self.assertTrue(probability.meets(f, 0.9), "unscored findings from old scan JSON always pass")
        f.probability = 0.5
        self.assertTrue(probability.meets(f, None))
        self.assertFalse(probability.meets(f, 0.6))
        self.assertEqual("likely noise", probability.label(probability.CUTOFF - 0.01))
        self.assertEqual("worth a look", probability.label(probability.CUTOFF))
        self.assertEqual("likely real", probability.label(0.9))
        self.assertEqual("—", probability.percent(None))


class BalancedFloor(unittest.TestCase):
    """The scale term lowers every probability in a large repository, so the balanced cutoff alone must not hide a
    high-confidence critical or high vulnerability that nothing argues against."""

    def finding(self, **kwargs):
        f = make(confidence=kwargs.pop("confidence", "high"), kind=kwargs.pop("kind", "vulnerability"),
                 screening=kwargs.pop("screening", ()))
        f.severity = kwargs.pop("severity", "critical")
        f.probability = 0.05
        f.review = kwargs.pop("review", None)
        return f

    def test_stays_above_the_balanced_cutoff(self):
        for severity in ("critical", "high"):
            self.assertTrue(probability.meets(self.finding(severity=severity), probability.CUTOFF))
        for hints in (["project-authz", "policy-files"], ["single-user-mcp"], ["local-cli-app"], ["no-cookie-auth"]):
            with self.subTest(hints=hints):
                self.assertTrue(probability.meets(self.finding(screening=hints), probability.CUTOFF),
                                "project-wide hints say nothing about this finding")

    def test_everything_else_is_filtered(self):
        for name, f in {
            "medium severity": self.finding(severity="medium"), "medium confidence": self.finding(confidence="medium"),
            "hardening": self.finding(kind="hardening"), "counter-evidence": self.finding(screening=["owner-compare-nearby"]),
            "reviewed": self.finding(review={"verdict": "dismissed", "combined": 0.05}),
        }.items():
            with self.subTest(name):
                self.assertFalse(probability.meets(f, probability.CUTOFF))
        self.assertFalse(probability.meets(self.finding(), 0.5), "a number the user chose is applied as given")

    def test_a_large_repository_cannot_hide_a_forged_token(self):
        app = {"package.json": '{"dependencies":{"express":"4.18.2","jsonwebtoken":"9.0.2"}}',
               "src/app.js": ("const jwt = require('jsonwebtoken');\n"
                              "function auth(req, res, next) {\n  req.user = jwt.decode(req.headers.authorization);\n  next();\n}\n")}
        app.update({f"src/lib/f{i}.js": f"exports.x{i} = {i};\n" for i in range(300)})
        f = next(f for f in scan_files(app).findings if f.rule_id == "PSC-AUTHN-001")
        self.assertLess(f.probability, probability.CUTOFF)
        self.assertTrue(probability.meets(f, probability.CUTOFF))

    def test_a_large_repository_cannot_hide_an_open_mcp_server(self):
        app = {"requirements.txt": "mcp==1.12.0\n",
               "server.py": ("import subprocess\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP('ops', host='10.0.0.5')\n"
                             "@mcp.tool()\ndef run(command: str) -> str:\n    return subprocess.check_output(command, shell=True)\n"
                             "mcp.run(transport='streamable-http')\n")}
        app.update({f"lib/f{i}.py": f"X{i} = {i}\n" for i in range(500)})
        f = next(f for f in scan_files(app).findings if f.rule_id == "PSC-MCP-001")
        self.assertEqual([], f.screening)
        self.assertLess(f.probability, probability.CUTOFF)
        self.assertTrue(probability.meets(f, probability.CUTOFF))


class Scan(unittest.TestCase):
    def test_scan_scores_findings_and_records_the_model(self):
        result = scan_files({
            "package.json": '{"dependencies":{"express":"4.18.2"}}',
            "src/app.js": ("const app = require('express')();\n"
                           "app.get('/invoices/:id', async (req,res) => {\n"
                           "  res.json(await prisma.invoice.findUnique({ where: { id: req.params.id } }));\n"
                           "});\n"),
        })
        self.assertTrue(result.findings)
        self.assertTrue(all(0 < f.probability < 1 for f in result.findings))
        self.assertEqual({"cutoff": calibration.CUTOFF, "fitted": calibration.FITTED}, result.calibration)
        self.assertEqual(result.calibration, type(result).from_dict(result.to_dict()).calibration)


def _calibrate():
    spec = importlib.util.spec_from_file_location("calibrate", ROOT / "scripts" / "calibrate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CalibrateScript(unittest.TestCase):
    """The fitting code on synthetic data; the real judged findings stay private."""

    @classmethod
    def setUpClass(cls):
        cls.cal = _calibrate()

    def test_solve(self):
        x = self.cal._solve([[2.0, 1.0], [1.0, 3.0]], [3.0, 5.0])
        self.assertAlmostEqual(0.8, x[0])
        self.assertAlmostEqual(1.4, x[1])

    def test_fit_recovers_a_separating_signal(self):
        rng = random.Random(3)
        rows = []
        for _ in range(400):
            real = rng.random() < 0.3
            noisy = rng.random() < (0.15 if real else 0.7)
            rows.append(({"bias": 1.0, "signal:noise": 1.0 if noisy else 0.0}, int(real), 1.0))
        coef = self.cal.fit(rows, lambda k: 0.0 if k == "bias" else 1.0)
        self.assertLess(coef["signal:noise"], -1.0)
        scored = [(self.cal.predict(x, coef), y, w) for x, y, w in rows]
        self.assertGreater(self.cal.auc(scored), 0.7)
        cutoff = self.cal.best_cutoff([scored], "f1")
        self.assertIn(cutoff, self.cal.CUTOFF_GRID)
        self.assertGreater(self.cal.confusion(scored, cutoff)["f1"], self.cal.confusion(scored, 0.99)["f1"])

    def test_weights_count_as_repeated_rows(self):
        one = [({"bias": 1.0}, 1, 3.0), ({"bias": 1.0}, 0, 1.0)]
        many = [({"bias": 1.0}, 1, 1.0)] * 3 + [({"bias": 1.0}, 0, 1.0)]
        no_penalty = lambda k: 0.0  # noqa: E731
        self.assertAlmostEqual(self.cal.fit(one, no_penalty)["bias"], self.cal.fit(many, no_penalty)["bias"], places=4)
        self.assertAlmostEqual(0.75, self.cal.predict({"bias": 1.0}, self.cal.fit(one, no_penalty)), places=3)

    def test_fit_reviews_trusts_an_informative_reviewer(self):
        rng = random.Random(5)
        reviews = []
        for i in range(120):
            real = int(rng.random() < 0.4)
            reviewer = min(0.95, max(0.05, (0.8 if real else 0.2) + rng.uniform(-0.15, 0.15)))
            verdict = ("confirmed" if reviewer > 0.6 else "dismissed")
            reviews.append({"repo": f"r{i % 6}", "fingerprint": f"{i:016x}", "label": real, "weight": 1.0,
                            "engine": 0.3, "reviewer": reviewer, "verdict": verdict})
        review, verdicts, metrics = self.cal.fit_reviews(reviews, 0.3)
        self.assertGreater(review["reviewer"] + review["verdict"], 0.5)
        self.assertGreater(metrics["auc_combined"], 0.9)
        self.assertGreater(verdicts["confirmed"], verdicts["dismissed"])
        self.assertEqual(set(self.cal.DEFAULT_VERDICTS), set(verdicts))

    def test_signal_weights_never_go_positive(self):
        rng = random.Random(11)
        rows = []
        for _ in range(400):
            real = rng.random() < 0.4
            x = {"bias": 1.0, "signal:up": float(rng.random() < (0.8 if real else 0.2)),
                 "signal:down": float(rng.random() < (0.2 if real else 0.8)), "kind:k": float(rng.random() < (0.9 if real else 0.3))}
            rows.append((x, int(real), 1.0))
        free = self.cal.fit(rows, lambda k: 0.0 if k == "bias" else 1.0)
        self.assertGreater(free["signal:up"], 0.5)
        coef = self.cal.fit_model(rows, lambda k: 0.0 if k == "bias" else 1.0)
        self.assertEqual(0.0, coef.get("signal:up", 0.0))
        self.assertLess(coef["signal:down"], -0.5)
        self.assertGreater(coef["kind:k"], 0.5, "only screening signals are constrained")

    def test_nested_cutoff_does_not_flatter_noise(self):
        rng = random.Random(13)
        scored = [(rng.random(), int(rng.random() < 0.25), 1.0, "real-world", (f"r{i % 8}", f"{i}")) for i in range(160)]
        picked = self.cal.confusion([s[:3] for s in scored], self.cal.best_cutoff([[s[:3] for s in scored]], "f1"))
        nested = self.cal.nested_confusion(scored, "f1")
        keep_all = self.cal.confusion([s[:3] for s in scored], 0.0)
        self.assertGreater(picked["f1"], keep_all["f1"], "choosing the cutoff on the same data flatters noise")
        self.assertLessEqual(nested["f1"], keep_all["f1"] + 1e-9)

    def test_review_weights_never_go_negative(self):
        rng = random.Random(7)
        rows = []
        for _ in range(300):
            real = int(rng.random() < 0.4)
            reviewer = (0.8 if real else 0.2) + rng.uniform(-0.1, 0.1)
            engine = (0.3 if real else 0.6) + rng.uniform(-0.1, 0.1)
            rows.append(({"bias": 1.0, "engine": self.cal.logit(engine), "reviewer": self.cal.logit(reviewer)},
                         real, 1.0))
        free = self.cal.fit(rows, lambda k: 0.0 if k == "bias" else 0.1)
        self.assertLess(free["engine"], 0.0)
        constrained = self.cal.fit_review_weights(rows)
        self.assertEqual(0.0, constrained["engine"])
        self.assertGreater(constrained["reviewer"], 0.0)


class CalibrateArguments(unittest.TestCase):
    def test_writing_without_reviews_is_refused(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as stop:
            _calibrate().main(["--dataset", "does-not-exist.json", "--write"])
        self.assertEqual(2, stop.exception.code)
        self.assertIn("--write needs --reviews", err.getvalue())
        with self.assertRaises(FileNotFoundError):  # a fit that writes nothing may leave the reviews out
            _calibrate().main(["--dataset", "does-not-exist.json"])


if __name__ == "__main__":
    unittest.main()
