import unittest

from evicf.agents import gate
from evicf.agents.models import AnalystOutput, Citation, CounterfactualOutput
from evicf.agents.verifier import VerifierReport, verify
from evicf.cells import cell_state, conflicting_fields, usable_int


def _ev(i, **kw):
    base = {"event_id": f"e{i}", "timestamp": "+00:00:00", "src_ip": "host-A", "src_port": 4000, "dst_ip": "host-B", "dst_port": 22,
            "protocol": "TCP", "duration_us": 100, "fwd_pkts": 3, "bwd_pkts": 2, "fwd_bytes": 10, "bwd_bytes": 20, "notes": []}
    base.update(kw)
    return base


VIEW = {"scenario_id": "s", "events": [_ev(0), _ev(1, dst_port="well-known (<1024)"), _ev(2, dst_port=None), _ev(3, notes=["sensor-B reports dst_port=51234"])],
        "context": {"approved_changes": [], "access_policy": [{"rule_id": "POL-1", "ports": [22]}], "record_types_available": ["approved_changes"]}}


def cite(kind, **kw):
    return Citation(kind=kind, **kw)


class TestCells(unittest.TestCase):
    def test_states(self):
        self.assertEqual(cell_state("dst_port", 22), "ok")
        self.assertEqual(cell_state("dst_port", None), "missing")
        self.assertEqual(cell_state("dst_port", "well-known (<1024)"), "blurred")
        self.assertEqual(cell_state("dst_ip", "10.0.0.x"), "blurred")
        self.assertEqual(cell_state("dst_ip", "unknown-host"), "blurred")
        self.assertEqual(cell_state("dst_ip", "host-B"), "ok")
        self.assertEqual(cell_state("fwd_pkts", "~10^2"), "blurred")
        self.assertEqual(cell_state("timestamp", "+00:03:20"), "ok")
        self.assertEqual(cell_state("timestamp", "~+5 min"), "blurred")
        self.assertEqual(cell_state("dst_port", 22, ["sensor-B reports dst_port=1"]), "conflict")
        self.assertEqual(cell_state("src_port", 22, ["sensor-B reports dst_port=1"]), "ok")

    def test_helpers(self):
        self.assertEqual(conflicting_fields(["sensor-B reports fwd_pkts=9", "other"]), {"fwd_pkts"})
        self.assertEqual((usable_int(5), usable_int("5"), usable_int("~10^2"), usable_int(None), usable_int(True)), (5, 5, None, None, None))


class TestVerifier(unittest.TestCase):
    def test_exact_claims_pass(self):
        r = verify(VIEW, [cite("event", event_id="e0", field="dst_port", value=22), cite("context", key="approved_changes", value=[]),
                          cite("context", key="access_policy", value="POL-1")], ["e0"])
        self.assertTrue(r.ok, r.unsupported_claims)
        self.assertEqual(r.claims_checked, 4)

    def test_unknown_event_field_and_context_key(self):
        r = verify(VIEW, [cite("event", event_id="e9", field="dst_port", value=1), cite("event", event_id="e0", field="colour", value=1),
                          cite("context", key="scheduled_jobs", value=[])], ["e7"])
        self.assertEqual([d["reason"] for d in r.details], ["unknown_event", "unknown_field", "unknown_context_key", "unknown_event"])
        self.assertFalse(r.ok)

    def test_a_precise_value_for_a_missing_or_blurred_cell_is_unsupported(self):
        r = verify(VIEW, [cite("event", event_id="e2", field="dst_port", value=22), cite("event", event_id="e1", field="dst_port", value=22)])
        self.assertEqual([d["reason"] for d in r.details], ["field_missing", "field_blurred"])
        self.assertTrue(r.fixable_by_evidence())

    def test_quoting_the_blurred_text_or_stating_absence_is_fine(self):
        r = verify(VIEW, [cite("event", event_id="e1", field="dst_port", value="well-known (<1024)"), cite("event", event_id="e2", field="dst_port", value=None),
                          cite("event", event_id="e2", field="dst_port", value="missing")])
        self.assertTrue(r.ok, r.unsupported_claims)

    def test_value_mismatch_is_flagged_and_not_fixable_by_evidence(self):
        r = verify(VIEW, [cite("event", event_id="e0", field="dst_port", value=80)])
        self.assertEqual(r.details[0]["reason"], "value_mismatch")
        self.assertFalse(r.fixable_by_evidence())

    def test_numbers_compare_as_numbers(self):
        self.assertTrue(verify(VIEW, [cite("event", event_id="e0", field="dst_port", value="22")]).ok)

    def test_a_withheld_record_cannot_be_cited(self):
        r = verify(VIEW, [cite("context", key="device_roles", value="backup server")])  # not in the visible context
        self.assertEqual(r.details[0]["reason"], "unknown_context_key")

    def test_quoting_part_of_a_record_faithfully_is_accepted(self):
        # DECISIONS D30: the model quoted 2 of the 4 real device_roles entries; a text search wrongly flagged it
        view = {"scenario_id": "s", "events": [_ev(0)], "context": {"device_roles": {
            "src_host": {"device_role": "scanner", "role_description": "scans"}, "dst_host": {"device_role": "web server", "role_description": "serves"},
            "other_host_1": {"device_role": "mail relay", "role_description": "mail"}, "other_host_2": {"device_role": "DNS", "role_description": "names"}},
            "approved_changes": [{"ticket": "CHG-1", "status": "approved", "ports": [22, 443], "window": {"start": "-00:10:00", "end": "+00:30:00"}}]}}
        ok = {"src_host": {"device_role": "scanner", "role_description": "scans"}, "dst_host": {"device_role": "web server", "role_description": "serves"}}
        self.assertTrue(verify(view, [cite("context", key="device_roles", value=ok)]).ok)
        self.assertTrue(verify(view, [cite("context", key="device_roles", value={"src_host": {"device_role": "scanner"}})]).ok)  # a smaller quote
        self.assertTrue(verify(view, [cite("context", key="approved_changes", value=[{"ticket": "CHG-1", "status": "approved"}])]).ok)
        self.assertTrue(verify(view, [cite("context", key="approved_changes", value=[{"window": {"end": "+00:30:00"}}])]).ok)

    def test_an_altered_or_invented_entry_is_still_flagged(self):
        view = {"scenario_id": "s", "events": [_ev(0)], "context": {"device_roles": {"src_host": {"device_role": "scanner"}, "dst_host": {"device_role": "web server"}},
                                                                "approved_changes": [{"ticket": "CHG-1", "ports": [22, 443]}]}}
        for bad in ({"src_host": {"device_role": "backup server"}},  # changed value
                    {"src_host": {"device_role": "scanner"}, "other_host_9": {"device_role": "x"}},  # invented key
                    {"src_host": {"device_role": "scanner", "owner": "team-1"}},  # invented field
                    "scanner and also a printer"):
            self.assertFalse(verify(view, [cite("context", key="device_roles", value=bad)]).ok, bad)
        self.assertFalse(verify(view, [cite("context", key="approved_changes", value=[{"ticket": "CHG-1", "ports": [22, 8080]}])]).ok)  # a port that is not there
        self.assertFalse(verify(view, [cite("context", key="approved_changes", value=[{"ticket": "CHG-2"}])]).ok)

    def test_context_value_mismatch(self):
        r = verify(VIEW, [cite("context", key="approved_changes", value="CHG-1")])
        self.assertEqual(r.details[0]["reason"], "context_value_mismatch")


def _analyst(verdict="ALERT", gaps=None, cites=True):
    return AnalystOutput.model_validate({"verdict": verdict, "gaps": gaps or [],
                                         "citations": [{"kind": "event", "event_id": "e0", "field": "dst_port", "value": 22}] if cites else []})


GOOD = VerifierReport(ok=True, claims_checked=1)
BAD_FIXABLE = VerifierReport(ok=False, claims_checked=1, unsupported_claims=["x"], details=[{"claim": "x", "reason": "field_blurred"}])
BAD_FIXED_NOT = VerifierReport(ok=False, claims_checked=1, unsupported_claims=["x"], details=[{"claim": "x", "reason": "value_mismatch"}])


def _cf(cfs=(), perts=()):
    return CounterfactualOutput.model_validate({"counterfactuals": [{"factor": "f", "changed_to": "c", "verdict": v, "plausible": p} for v, p in cfs],
                                                "perturbations": [{"detail": "d", "verdict": v} for v in perts]})


class TestGate(unittest.TestCase):
    def test_all_checks_pass_keeps_the_analysts_verdict(self):
        for v in ("ALERT", "BENIGN"):
            d = gate.decide(_analyst(v), _cf([("BENIGN" if v == "ALERT" else "ALERT", False)], [v, v, v]), GOOD)
            self.assertEqual((d.verdict, d.needs_evidence), (v, False))

    def test_irrelevant_perturbation_flip_abstains_and_evidence_cannot_help(self):
        d = gate.decide(_analyst("ALERT"), _cf(perts=["ALERT", "BENIGN", "ALERT"]), GOOD)
        self.assertEqual((d.verdict, d.needs_evidence), ("ABSTAIN", False))
        self.assertTrue(d.reasons[0].startswith("R1"))

    def test_unsupported_claim_abstains_and_asks_only_when_a_request_could_fix_it(self):
        self.assertEqual(gate.decide(_analyst(), _cf(perts=["ALERT"]), BAD_FIXABLE).needs_evidence, True)
        self.assertEqual(gate.decide(_analyst(), _cf(perts=["ALERT"]), BAD_FIXED_NOT).needs_evidence, False)
        self.assertEqual(gate.decide(_analyst(), _cf(perts=["ALERT"]), BAD_FIXED_NOT).verdict, "ABSTAIN")

    def test_blocking_gap_or_analyst_abstain_needs_evidence(self):
        gap = [{"kind": "context", "name": "approved_changes", "blocking": True}]
        d = gate.decide(_analyst("ABSTAIN", gap), None, GOOD)
        self.assertEqual((d.verdict, d.needs_evidence), ("ABSTAIN", True))
        d2 = gate.decide(_analyst("ALERT", gap), _cf(perts=["ALERT"]), GOOD)
        self.assertEqual((d2.verdict, d2.needs_evidence), ("ABSTAIN", True))

    def test_a_non_blocking_gap_does_not_stop_a_verdict(self):
        gap = [{"kind": "field", "name": "src_port", "blocking": False}]
        self.assertEqual(gate.decide(_analyst("ALERT", gap), _cf(perts=["ALERT"]), GOOD).verdict, "ALERT")

    def test_a_plausible_flip_cannot_override_a_verdict_supported_by_verified_evidence(self):
        # DECISIONS D31 (R4 v2): cited evidence accepted by the Verifier, no blocking gap -> the what-if is noted, not blocking
        d = gate.decide(_analyst("ALERT"), _cf([("BENIGN", True)], ["ALERT"]), GOOD)
        self.assertEqual((d.verdict, d.needs_evidence), ("ALERT", False))
        self.assertTrue(any("noted, not blocking" in r for r in d.reasons))
        self.assertFalse(any(r.startswith("R4") for r in d.reasons))

    def test_a_plausible_flip_still_blocks_a_verdict_that_is_not_supported(self):
        # unsupported claim in the report -> R2 and R4 both apply, and evidence may help
        d = gate.decide(_analyst("ALERT"), _cf([("BENIGN", True)], ["ALERT"]), BAD_FIXABLE)
        self.assertEqual(d.verdict, "ABSTAIN")
        self.assertTrue(d.needs_evidence)
        self.assertTrue(any(r.startswith("R4") for r in d.reasons))
        # a blocking gap also makes the verdict unsupported
        gap = [{"kind": "context", "name": "approved_changes", "blocking": True}]
        d2 = gate.decide(_analyst("BENIGN", gap), _cf([("ALERT", True)], ["BENIGN"]), GOOD)
        self.assertEqual(d2.verdict, "ABSTAIN")
        self.assertTrue(any(r.startswith("R4") for r in d2.reasons))

    def test_an_implausible_flip_never_matters(self):
        self.assertEqual(gate.decide(_analyst("ALERT"), _cf([("BENIGN", False)], ["ALERT"]), GOOD).verdict, "ALERT")

    def test_irrelevant_perturbation_flips_still_override_a_supported_verdict(self):
        self.assertEqual(gate.decide(_analyst("ALERT"), _cf([("BENIGN", True)], ["ALERT", "BENIGN"]), GOOD).verdict, "ABSTAIN")  # R1 is unchanged

    def test_a_decisive_verdict_without_citations_abstains(self):
        d = gate.decide(_analyst("BENIGN", cites=False), _cf(perts=["BENIGN"]), GOOD)
        self.assertEqual(d.verdict, "ABSTAIN")
        self.assertIn("R5", " ".join(d.reasons))

    def test_analyst_abstain_without_a_gap_cannot_be_helped_by_evidence(self):
        d = gate.decide(_analyst("ABSTAIN"), None, GOOD)
        self.assertEqual((d.verdict, d.needs_evidence), ("ABSTAIN", False))


if __name__ == "__main__":
    unittest.main()
