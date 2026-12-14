import unittest

from tests.helpers import scan_files

from permiscope.compliance import STATUS_GAP, STATUS_SUPPORTED, STATUS_UNVERIFIABLE, assess
from permiscope.model import Entrypoint, Finding, Location, ProjectSignals


def _finding(rule_id="PSC-AUTHZ-001", topics=("access-control",), status="open", kind="vulnerability",
             severity="high"):
    return Finding(
        rule_id=rule_id,
        title="t",
        category="authorization",
        kind=kind,
        severity=severity,
        confidence="high",
        message="m",
        location=Location(path="a.ts", line=1, snippet="x"),
        topics=list(topics),
        fingerprint="abc",
        status=status,
    )


class Compliance(unittest.TestCase):
    def test_potential_gap_from_finding_topic(self):
        rows = assess([_finding()], ProjectSignals(), [])
        bola = [r for r in rows if r.framework == "SOC 2" and r.control == "CC6.3"]
        self.assertTrue(bola)
        self.assertEqual(STATUS_GAP, bola[0].status)
        self.assertIn("PSC-AUTHZ-001", bola[0].findings)

    def test_a_suppressed_finding_is_not_a_gap(self):
        rows = assess([_finding(status="suppressed")], ProjectSignals(), [])
        self.assertFalse([r for r in rows if r.status == STATUS_GAP or "PSC-AUTHZ-001" in r.findings])

    def test_design_notice_is_listed_but_not_a_gap(self):
        notice = _finding("PSC-POLICY-001", kind="architectural-risk", severity="low")
        rows = assess([notice], ProjectSignals(), [])
        cc63 = next(r for r in rows if r.framework == "SOC 2" and r.control == "CC6.3")
        self.assertNotEqual(STATUS_GAP, cc63.status)
        self.assertIn("PSC-POLICY-001", cc63.findings)
        self.assertIn("Design notices to review", cc63.rationale)

    def test_a_low_vulnerability_is_a_gap_and_not_a_notice(self):
        rows = assess([_finding(severity="low")], ProjectSignals(), [])
        self.assertEqual(STATUS_GAP, next(r for r in rows if r.framework == "SOC 2" and r.control == "CC6.3").status)

    def test_raised_notice_counts_as_a_gap(self):
        warning = _finding("PSC-TOKEN-002", kind="hardening", severity="medium")
        rows = assess([warning], ProjectSignals(), [])
        cc63 = next(r for r in rows if r.framework == "SOC 2" and r.control == "CC6.3")
        self.assertEqual(STATUS_GAP, cc63.status)

    def test_supported_requires_positive_signal(self):
        signals = ProjectSignals(
            identity_mechanisms=["JWT"],
            authz_mechanisms=["resource-level checks on 2 entrypoints"],
            audit_logging=["src/audit.ts:10"],
            negative_authz_tests=3,
        )
        eps = [Entrypoint(
            id="GET /x", kind="http", method="GET", path="/x", framework="express",
            file="a.ts", line=1, end_line=2, authn="enforced", authz="resource",
        )]
        rows = assess([], signals, eps)
        auth = [r for r in rows if r.framework == "SOC 2" and r.control == "CC6.1"]
        self.assertTrue(auth)
        self.assertEqual(STATUS_SUPPORTED, auth[0].status)
        self.assertIn("code-level", auth[0].rationale.lower())

    def test_a_public_route_supports_no_control(self):
        health = Entrypoint(id="GET /health", kind="http", method="GET", path="/health", framework="express",
                            file="a.ts", line=1, end_line=2, authn="public", authz="none")
        admin = Entrypoint(id="DELETE /admin/users", kind="http", method="DELETE", path="/admin/users", framework="express",
                           file="a.ts", line=4, end_line=5, authn="none", authz="none", tags=["admin"])
        for eps in ([health], [health, admin]):
            rows = assess([], ProjectSignals(rate_limiting=["src/app.ts:3"]), eps)
            self.assertEqual([], [(r.framework, r.control) for r in rows if r.status == STATUS_SUPPORTED])

    def test_each_supported_status_needs_a_signal_about_that_control(self):
        eps = [Entrypoint(id="GET /x", kind="http", method="GET", path="/x", framework="express",
                          file="a.ts", line=1, end_line=2, authn="enforced", authz="role", tags=["admin"])]
        rows = {(r.framework, r.control): r.status
                for r in assess([], ProjectSignals(identity_mechanisms=["JWT"], rate_limiting=["x"]), eps)}
        self.assertEqual(STATUS_SUPPORTED, rows[("ISO/IEC 27001:2022", "8.5")], "an authenticated route exists")
        self.assertEqual(STATUS_SUPPORTED, rows[("ISO/IEC 27001:2022", "8.2")], "an admin route checks a role")
        eps[0].tags = []
        plain = {(r.framework, r.control): r.status for r in assess([], ProjectSignals(), eps)}
        self.assertEqual(STATUS_UNVERIFIABLE, plain[("ISO/IEC 27001:2022", "8.2")], "no admin route was seen")
        for control in (("HIPAA", "164.312(e)(1)"), ("PCI DSS v4.0.1", "Req-10"), ("PCI DSS v4.0.1", "4.2.1"),
                        ("NIST CSF 2.0", "PR.PS-04"), ("ISO/IEC 27001:2022", "8.16"), ("NIST SP 800-53", "SC-7"),
                        ("NIST SP 800-63B", "AAL2"), ("NIST CSF 2.0", "PR.AA-02")):
            self.assertEqual(STATUS_UNVERIFIABLE, rows[control], control)

    def test_topics_map_to_the_controls_that_cover_them(self):
        def gaps(topic):
            return {(r.framework, r.control) for r in assess([_finding(topics=(topic,))], ProjectSignals(), [])
                    if r.status == STATUS_GAP}
        self.assertIn(("PCI DSS v4.0.1", "4.2.1"), gaps("transmission"))
        self.assertNotIn(("PCI DSS v4.0.1", "8.3.1"), gaps("transmission"))
        self.assertNotIn(("PCI DSS v4.0.1", "Req-10"), gaps("external-boundary"))
        self.assertEqual({"PR.AA-05"}, {c for fw, c in gaps("access-control") if fw == "NIST CSF 2.0"})
        self.assertEqual(set(), gaps("performance"), "slow authorization is not a logging or monitoring gap")
        titles = {r.control: r.title for r in assess([], ProjectSignals(), []) if r.framework == "NIST CSF 2.0"}
        self.assertEqual("Identities proofed and bound to credentials", titles["PR.AA-02"])
        self.assertEqual("Users, services, and hardware authenticated", titles["PR.AA-03"])

    def test_gaps_reach_privacy_and_healthcare_controls_in_context(self):
        def gaps(topic, path="/x"):
            ep = Entrypoint(id=f"GET {path}", kind="http", method="GET", path=path, framework="express",
                            file="a.ts", line=1, end_line=2)
            return {(r.framework, r.control) for r in assess([_finding(topics=(topic,))], ProjectSignals(), [ep])
                    if r.status == STATUS_GAP}
        self.assertIn(("GDPR", "Art. 5(1)(c)"), gaps("access-control"))
        self.assertIn(("GDPR", "Art. 32"), gaps("data-minimisation"))
        self.assertNotIn(("GDPR", "Art. 5(1)(c)"), gaps("session"))
        # (topic, a HIPAA control that only the healthcare context adds to it)
        for topic, control in (("access-control", "164.312(d)"), ("data-minimisation", "164.312(d)"),
                               ("logging", "164.312(a)(1)"), ("authentication", "164.312(a)(1)")):
            with self.subTest(topic):
                self.assertIn(("HIPAA", control), gaps(topic, "/patients/:id"))
                self.assertNotIn(("HIPAA", control), gaps(topic))
        self.assertNotIn(("HIPAA", "164.312(a)(1)"), gaps("transmission", "/patients/:id"))

    def test_the_rationale_names_the_signals_that_support_the_control(self):
        one = {
            "identity mechanisms: JWT via jose": {"identity_mechanisms": ["JWT via jose"]},
            "authorization: role checks on 2 entrypoints": {"authz_mechanisms": ["role checks on 2 entrypoints"]},
            "session or token revocation at 2 site(s)": {"revocation": ["a.ts:1", "b.ts:2"]},
            "audit logging at 1 site(s)": {"audit_logging": ["a.ts:1"]},
            "4 negative authorization assertion(s)": {"negative_authz_tests": 4},
            "approvals on 1 tool(s)": {"approvals": ["refund"]},
            "agent/delegation identity markers observed": {"agent_identity": ["act_as"]},
        }
        for text, signals in one.items():
            with self.subTest(text):
                rows = assess([], ProjectSignals(**signals), [])
                self.assertIn(STATUS_SUPPORTED, {r.status for r in rows if text in r.rationale})
                said = " ".join(r.rationale for r in rows).replace(text, "")
                for word in ("identity mechanisms:", "authorization:", "revocation at", "audit logging at",
                             "negative authorization assertion", "approvals on", "agent/delegation identity"):
                    self.assertNotIn(word, said)
        rows = {(r.framework, r.control): r.rationale for r in assess(
            [], ProjectSignals(**{k: v for s in one.values() for k, v in s.items()}), [])}
        for control, text in ((("ISO/IEC 27001:2022", "8.15"), "audit logging at 1 site(s)"),
                              (("NIST SP 800-53", "SA-11"), "4 negative authorization assertion(s)"),
                              (("NIST SP 800-53", "IA-8"), "identity mechanisms: JWT via jose")):
            self.assertEqual([text], [t for t in one if t in rows[control]], control)

    def test_healthcare_words_are_matched_as_words(self):
        def is_healthcare(path, file="src/app.ts"):
            ep = Entrypoint(id=f"GET {path}", kind="http", method="GET", path=path, framework="express",
                            file=file, line=1, end_line=2)
            return "PSC-AUTHZ-001" in next(r for r in assess([_finding(topics=("logging",))], ProjectSignals(), [ep])
                                           if (r.framework, r.control) == ("HIPAA", "164.312(a)(1)")).findings
        for path in ("/patients/:id", "/api/patientRecords", "/phi/export", "/fhir/Patient", "/mrn/:mrn", "/x-phi-y"):
            self.assertTrue(is_healthcare(path), path)
        for path in ("/graphics/:id", "/philosophy", "/suicidal-words", "/npix", "/users/josephine", "/delphi"):
            self.assertFalse(is_healthcare(path), path)
        self.assertFalse(is_healthcare("/x", "src/graphics/canvas.ts"))

    def test_scope_notes_hipaa_pci_aiact(self):
        rows = assess([], ProjectSignals(), [])
        hipaa = next(r for r in rows if r.framework == "HIPAA")
        pci = next(r for r in rows if r.framework.startswith("PCI"))
        ai = next(r for r in rows if r.framework == "EU AI Act")
        self.assertTrue(hipaa.scope_note)
        self.assertTrue(pci.scope_note)
        self.assertIn("2027", ai.scope_note)

    def test_never_says_compliant(self):
        signals = ProjectSignals(identity_mechanisms=["JWT"], authz_mechanisms=["role checks"])
        rows = assess([_finding()], signals, [])
        blob = " ".join(r.rationale.lower() + " " + r.status.lower() for r in rows)
        self.assertNotIn("compliant", blob)
        self.assertNotIn("certif", blob)

    def test_unverifiable_default(self):
        rows = assess([], ProjectSignals(), [])
        # A control with no mapped open findings and no signals
        sample = next(r for r in rows if r.framework == "NIST CSF 2.0" and r.control == "PR.PS-04")
        self.assertEqual(STATUS_UNVERIFIABLE, sample.status)


class ComplianceViaScan(unittest.TestCase):
    def test_scan_includes_compliance(self):
        result = scan_files({
            "package.json": '{"dependencies":{"express":"4.18.2"}}',
            "src/app.js": (
                "const app = require('express')();\n"
                "app.delete('/admin/users/:id', (req,res) => res.sendStatus(200));\n"
            ),
        })
        self.assertGreater(len(result.compliance), 10)
        self.assertTrue(any(c.status == STATUS_GAP for c in result.compliance))


if __name__ == "__main__":
    unittest.main()
