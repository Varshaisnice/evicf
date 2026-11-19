import unittest

from evicf.data.corruption import corrupt_scenario
from evicf.data.loader import build_scenarios, normalise_flows, synthetic_flows
from evicf.schemas import EVENT_FIELDS, to_relative_time


def _scenarios():
    return build_scenarios(normalise_flows(synthetic_flows()), n_scenarios=6, window=8, seed=1)


class TestCorruption(unittest.TestCase):
    def test_level_zero_is_identity(self):
        s = _scenarios()[0]
        out, recs = corrupt_scenario(s, 0.0)
        self.assertEqual(out.to_dict(), to_relative_time(s).to_dict())  # same data, relative time frame
        self.assertEqual(recs, [])

    def test_input_not_mutated(self):
        s = _scenarios()[0]
        before = s.to_dict()
        corrupt_scenario(s, 0.5)
        self.assertEqual(s.to_dict(), before)

    def test_deterministic(self):
        s = _scenarios()[0]
        a, _ = corrupt_scenario(s, 0.3, seed=7)
        b, _ = corrupt_scenario(s, 0.3, seed=7)
        c, _ = corrupt_scenario(s, 0.3, seed=8)
        self.assertEqual(a.to_dict(), b.to_dict())
        self.assertNotEqual(a.to_dict(), c.to_dict())

    def test_nested_levels_and_same_mode(self):
        s = _scenarios()[0]
        by_level = {}
        for lv in (0.1, 0.3, 0.5):
            _, recs = corrupt_scenario(s, lv, seed=3)
            by_level[lv] = {(r.event_id, r.field): r.mode for r in recs}
        for lo, hi in ((0.1, 0.3), (0.3, 0.5)):
            self.assertTrue(by_level[lo].items() <= by_level[hi].items())
        self.assertLess(len(by_level[0.1]), len(by_level[0.5]))

    def test_corruption_fraction(self):
        s = _scenarios()[0]
        cells = sum(getattr(e, f) is not None for e in s.events for f in EVENT_FIELDS)
        _, recs = corrupt_scenario(s, 0.3)
        self.assertEqual(len(recs), round(0.3 * cells))

    def test_records_hold_ground_truth(self):
        s = _scenarios()[0]
        out, recs = corrupt_scenario(s, 0.5, seed=2)
        orig = {e.event_id: e for e in to_relative_time(s).events}  # records are in the relative frame
        new = {e.event_id: e for e in out.events}
        for r in recs:
            self.assertEqual(r.original, getattr(orig[r.event_id], r.field))
            if r.mode == "drop":
                self.assertIsNone(getattr(new[r.event_id], r.field))
            elif r.mode == "conflict":
                self.assertTrue(any(r.field in n for n in new[r.event_id].notes))

    def test_agent_view_hides_labels(self):
        view = _scenarios()[0].agent_view()
        self.assertNotIn("label", view)
        self.assertNotIn("attack_family", view)


if __name__ == "__main__":
    unittest.main()
