import unittest

from evicf.eval.claim import claim_test, paired_gap


def row(sid, system, level, verdict, truth="ALERT", set_="real", wh=False, claims=1, bad=0, group=None):
    return {"scenario_id": sid, "system": system, "corr": level, "verdict": verdict, "truth": truth, "set": set_, "withheld": wh, "ip_mode": "anon",
            "claims_made": claims, "unsupported": bad, "group": group or sid}


class TestClaim(unittest.TestCase):
    def build(self, evicf_acc, single_acc, n=20, bad_e=0, bad_s=2):
        rows = []
        for lv, (ea, sa) in zip((0.0, 0.3, 0.5), zip(evicf_acc, single_acc)):
            for i in range(n):
                rows.append(row(f"s{i}", "evicf", lv, "ALERT" if i < ea * n else "BENIGN", bad=bad_e if i == 0 else 0))
                rows.append(row(f"s{i}", "baseline_single", lv, "ALERT" if i < sa * n else "BENIGN", bad=bad_s if i == 0 else 0))
        return rows

    def test_a_clear_win_is_yes(self):
        r = claim_test(self.build((0.9, 0.85, 0.8), (0.9, 0.6, 0.3), n=40))["real"]
        self.assertAlmostEqual(r["gap_vs_single"]["gap"], 0.6 - 0.1, places=2)
        self.assertGreater(r["gap_vs_single"]["ci_low"], 0)
        self.assertEqual(r["verdict"], "YES")

    def test_degrading_faster_is_no(self):
        self.assertEqual(claim_test(self.build((0.9, 0.5, 0.2), (0.9, 0.85, 0.8), n=40))["real"]["verdict"], "NO")

    def test_equal_systems_are_unclear(self):
        self.assertEqual(claim_test(self.build((0.8, 0.7, 0.6), (0.8, 0.7, 0.6), n=20, bad_e=1, bad_s=1))["real"]["verdict"], "UNCLEAR")

    def test_incomplete_slice_is_never_called(self):
        res = claim_test(self.build((0.9, 0.85, 0.8), (0.9, 0.6, 0.3), n=10), expected_per_cell={"real": 60, "synthetic": 60, "synthetic_withheld": 60})
        self.assertTrue(res["real"]["incomplete"])
        self.assertEqual(res["real"]["verdict"], "UNCLEAR")

    def test_pairs_are_resampled_together(self):
        base = {0.0: {"a": row("a", "b", 0, "ALERT"), "b": row("b", "b", 0, "ALERT")}, 0.5: {"a": row("a", "b", .5, "BENIGN"), "b": row("b", "b", .5, "BENIGN")}}
        ours = {0.0: {"a": row("a", "e", 0, "ALERT"), "b": row("b", "e", 0, "ALERT")}, 0.5: {"a": row("a", "e", .5, "ALERT"), "b": row("b", "e", .5, "ALERT")}}
        g = paired_gap(base, ours, {"a": "pair1", "b": "pair1"})
        self.assertEqual(g["groups"], 1)
        self.assertEqual(g["gap"], 1.0)


if __name__ == "__main__":
    unittest.main()
