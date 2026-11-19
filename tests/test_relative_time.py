import tempfile
import unittest
from pathlib import Path

from evicf.data.corruption import corrupt_scenario
from evicf.data.store import EvidenceStore
from evicf.schemas import Event, Scenario, format_offset, parse_offset, to_relative_time


def _scn(sid="s1", n=6):
    times = ["2017-07-04 09:00:00", "2017-07-04 09:00:05", "2017-07-04 09:03:20",
             "2017-07-04 09:07:00", "2017-07-04 09:07:30", "2017-07-04 09:20:00"][:n]
    ev = [Event(event_id=f"{sid}-e{i}", timestamp=t, src_ip="1.2.3.4", dst_ip="5.6.7.8", src_port=4000 + i,
                dst_port=22, protocol="TCP", duration_us=1000 * (i + 1), fwd_pkts=3, bwd_pkts=4,
                fwd_bytes=300, bwd_bytes=400) for i, t in enumerate(times)]
    return Scenario(scenario_id=sid, events=ev, label="malicious", attack_family="X")


class TestOffsets(unittest.TestCase):
    def test_format_and_parse_roundtrip(self):
        for secs, text in ((0, "+00:00:00"), (200, "+00:03:20"), (-90, "-00:01:30"), (3725, "+01:02:05")):
            self.assertEqual(format_offset(secs), text)
            self.assertEqual(parse_offset(text), secs)

    def test_parse_rejects_non_offsets(self):
        for bad in ("~+5 min", "2017-07-04 09:00:00", None, 5, "+0:3:20"):
            self.assertIsNone(parse_offset(bad))


class TestRelativeTime(unittest.TestCase):
    def test_offsets_from_first_event(self):
        rel = to_relative_time(_scn())
        self.assertEqual([e.timestamp for e in rel.events],
                         ["+00:00:00", "+00:00:05", "+00:03:20", "+00:07:00", "+00:07:30", "+00:20:00"])

    def test_idempotent_and_input_untouched(self):
        s = _scn()
        before = s.to_dict()
        once = to_relative_time(s)
        self.assertEqual(to_relative_time(once).to_dict(), once.to_dict())
        self.assertEqual(s.to_dict(), before)

    def test_refuses_when_reference_event_is_gone(self):
        s = _scn()
        s.events[0].timestamp = None  # corrupted BEFORE converting: no reference left
        with self.assertRaises(ValueError):
            to_relative_time(s)

    def test_agent_view_modes(self):
        s = _scn()
        rel, ab = s.agent_view(), s.agent_view("absolute")
        self.assertEqual(rel["events"][2]["timestamp"], "+00:03:20")
        self.assertEqual(ab["events"][2]["timestamp"], "2017-07-04 09:03:20")
        self.assertNotIn("2017", repr(rel))  # no date at all
        self.assertNotIn("09:0", repr(rel))  # no clock time
        with self.assertRaises(ValueError):
            s.agent_view("whatever")


class TestCorruptionInRelativeFrame(unittest.TestCase):
    def test_timestamp_blur_is_a_five_minute_bucket(self):
        found = set()
        for seed in range(40):
            out, recs = corrupt_scenario(_scn(), 0.9, seed=seed)
            found |= {r.observed for r in recs if r.field == "timestamp" and r.mode == "blur"}
        self.assertTrue(found)
        self.assertTrue(all(v.startswith("~") and v.endswith(" min") for v in found), found)
        self.assertTrue(all(int(v[2:-4]) % 5 == 0 for v in found))

    def test_known_buckets(self):
        from evicf.data.corruption import _blur
        self.assertEqual(_blur("timestamp", "+00:00:05"), "~+0 min")
        self.assertEqual(_blur("timestamp", "+00:03:20"), "~+5 min")
        self.assertEqual(_blur("timestamp", "+00:07:00"), "~+5 min")
        self.assertEqual(_blur("timestamp", "+00:20:00"), "~+20 min")
        self.assertEqual(_blur("timestamp", "-00:10:00"), "~-10 min")

    def test_no_calendar_information_survives_any_level(self):
        for lv in (0.0, 0.1, 0.5, 1.0):
            out, _ = corrupt_scenario(_scn(), lv, seed=1)
            self.assertNotIn("2017", repr(out.to_dict()))

    def test_first_event_corruption_does_not_shift_other_offsets(self):
        base = {e.event_id: e.timestamp for e in to_relative_time(_scn()).events}
        for seed in range(30):
            out, recs = corrupt_scenario(_scn(), 0.6, seed=seed)
            touched = {r.event_id for r in recs if r.field == "timestamp"}
            for e in out.events:
                if e.event_id not in touched:
                    self.assertEqual(e.timestamp, base[e.event_id])

    def test_nesting_holds_for_time_cells(self):
        s = _scn()
        by_level = {}
        for lv in (0.1, 0.3, 0.5):
            _, recs = corrupt_scenario(s, lv, seed=5)
            by_level[lv] = {(r.event_id, r.field, r.mode, r.observed) for r in recs}
        self.assertTrue(by_level[0.1] <= by_level[0.3] <= by_level[0.5])

    def test_record_original_is_what_the_store_returns(self):
        s = _scn()
        out, recs = corrupt_scenario(s, 0.8, seed=2)
        store = EvidenceStore()
        store.add_scenarios([s])
        for r in recs:
            self.assertEqual(store.request_field(s.scenario_id, r.event_id, r.field), r.original)


class TestStoreFrame(unittest.TestCase):
    def test_store_answers_in_the_agents_frame(self):
        s = _scn()
        store = EvidenceStore()
        store.add_scenarios([s])
        for e in s.agent_view()["events"]:
            self.assertEqual(store.request_field("s1", e["event_id"], "timestamp"), e["timestamp"])

    def test_absolute_mode_is_for_debugging(self):
        store = EvidenceStore(time_mode="absolute")
        store.add_scenarios([_scn()])
        self.assertEqual(store.request_field("s1", "s1-e2", "timestamp"), "2017-07-04 09:03:20")

    def test_mode_is_remembered_in_the_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.sqlite"
            EvidenceStore(p, time_mode="relative").close()
            EvidenceStore(p, time_mode="relative").close()  # same mode: fine
            with self.assertRaisesRegex(ValueError, "time_mode"):
                EvidenceStore(p, time_mode="absolute")


if __name__ == "__main__":
    unittest.main()
