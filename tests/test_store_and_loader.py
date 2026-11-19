import tempfile
import unittest
from pathlib import Path

import pandas as pd

from evicf.data.loader import (
    build_scenarios, count_windows, load_flows, load_scenarios, normalise_flows,
    parse_cic_timestamps, save_scenarios, synthetic_flows,
)
from evicf.data.store import EvidenceStore
from evicf.schemas import to_relative_time


def _scns(n=10):
    return build_scenarios(normalise_flows(synthetic_flows()), n_scenarios=n, window=8, seed=1)


class TestLoader(unittest.TestCase):
    def test_scenarios_balanced_and_labelled(self):
        s = _scns(10)
        self.assertEqual(len(s), 10)
        mal = [x for x in s if x.label == "malicious"]
        self.assertTrue(mal and all(x.attack_family == "SSH-Patator" for x in mal))
        self.assertTrue(all(x.attack_family is None for x in s if x.label == "benign"))
        self.assertTrue(all(len(x.events) == 8 for x in s))

    def test_deterministic(self):
        self.assertEqual([x.to_dict() for x in _scns()], [x.to_dict() for x in _scns()])

    def test_jsonl_roundtrip(self):
        s = _scns()
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.jsonl"
            save_scenarios(s, p)
            self.assertEqual([x.to_dict() for x in load_scenarios(p)], [x.to_dict() for x in s])

    def test_csv_with_messy_headers(self):
        df = synthetic_flows()
        df.columns = [" " + c if c != "Source IP" else c for c in df.columns]  # CIC has stray spaces
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "f.csv"
            df.to_csv(p, index=False)
            flows = load_flows([p])
        self.assertIn("src_ip", flows.columns)
        self.assertEqual(flows["protocol"].iloc[0], "TCP")


def _ts(*raw):
    ts, stats = parse_cic_timestamps(pd.Series(list(raw)))
    return [None if pd.isna(t) else t.strftime("%Y-%m-%d %H:%M:%S") for t in ts], stats


class TestTimestamps(unittest.TestCase):
    def test_not_zero_padded_and_minute_only(self):
        got, _ = _ts("4/7/2017 8:54", "03/07/2017 08:55:58")
        self.assertEqual(got, ["2017-07-04 08:54:00", "2017-07-03 08:55:58"])

    def test_picks_the_reading_inside_the_capture_week(self):
        # month-first would be April 7th / March 7th, outside 3-7 July -> day-first is chosen
        got, stats = _ts("7/4/2017 9:00:00", "07/03/2017 9:00:00", "4/7/2017 9:00:00")
        # 7/4 -> day=7 month=4 (April) is out of week; month-first = 4 July is in week
        self.assertEqual(got, ["2017-07-04 09:00:00", "2017-07-03 09:00:00", "2017-07-04 09:00:00"])
        self.assertEqual(stats["monthfirst"], 2)
        self.assertEqual(stats["dayfirst"], 1)

    def test_ambiguous_both_in_week_prefers_day_first(self):
        got, _ = _ts("7/7/2017 10:00:00")
        self.assertEqual(got, ["2017-07-07 10:00:00"])

    def test_twelve_hour_clock_without_am_pm(self):
        got, stats = _ts("3/7/2017 1:43:08", "3/7/2017 5:10:00", "3/7/2017 8:30:00", "3/7/2017 12:15:00")
        self.assertEqual(
            got,
            ["2017-07-03 13:43:08", "2017-07-03 17:10:00", "2017-07-03 08:30:00", "2017-07-03 12:15:00"],
        )
        self.assertEqual(stats["pm_inferred"], 2)

    def test_explicit_am_pm_is_respected(self):
        got, stats = _ts("3/7/2017 1:00:00 PM", "3/7/2017 9:00:00 AM", "3/7/2017 12:30:00 AM", "3/7/2017 12:30:00 PM")
        self.assertEqual(
            got,
            ["2017-07-03 13:00:00", "2017-07-03 09:00:00", "2017-07-03 00:30:00", "2017-07-03 12:30:00"],
        )
        self.assertEqual(stats["pm_inferred"], 0)

    def test_garbage_and_out_of_week_become_nat(self):
        got, stats = _ts("not a date", "3/7/2018 9:00:00", "31/12/2017 9:00:00", "")
        self.assertEqual(got, [None, None, None, None])
        self.assertEqual(stats["unparseable"], 2)
        self.assertEqual(stats["out_of_week"], 2)

    def test_normalise_sorts_by_corrected_time(self):
        # the file lists 1:00 (=13:00) before 9:00; after correction 9:00 must come first
        df = synthetic_flows().iloc[:2].copy()
        df["Timestamp"] = ["3/7/2017 1:00:00", "3/7/2017 9:00:00"]
        out = normalise_flows(df)
        self.assertEqual(list(out["timestamp"]), ["2017-07-03 09:00:00", "2017-07-03 13:00:00"])
        self.assertEqual(out.attrs["timestamp_stats"]["pm_inferred"], 1)

    def test_label_dash_is_cleaned(self):
        df = synthetic_flows().iloc[:1].copy()
        df["Label"] = "Web Attack \x96 Brute Force"
        self.assertEqual(normalise_flows(df)["label"].iloc[0], "Web Attack - Brute Force")


class TestUsecolsAndCounts(unittest.TestCase):
    def test_load_flows_reads_only_needed_columns_with_latin1(self):
        df = synthetic_flows()
        df["Fwd IAT Mean"] = 1.5  # a column we must not need
        df["Flow ID"] = "x"
        df.columns = [" " + c for c in df.columns]  # stray leading spaces like the real files
        df.loc[0, " Label"] = "Web Attack \x96 Brute Force"
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "f.csv"
            df.to_csv(p, index=False, encoding="latin-1")
            flows = load_flows([p])
        self.assertEqual(
            set(flows.columns),
            {"src_ip", "src_port", "dst_ip", "dst_port", "protocol", "timestamp", "duration_us",
             "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes", "label"},
        )
        self.assertIn("Web Attack - Brute Force", set(flows["label"]))

    def test_count_windows_matches_what_build_scenarios_can_build(self):
        flows = normalise_flows(synthetic_flows())
        c = count_windows(flows, window=8)
        # 12 hosts x 24 flows = 3 windows each. 4 hosts are attackers whose flows 12..23 are attacks:
        # their windows are [0-7] benign, [8-15] mixed, [16-23] malicious -> 8 malicious (4 mixed).
        self.assertEqual((c["benign"], c["malicious"], c["malicious_mixed"]), (28, 8, 4))
        self.assertEqual(c["families"], {"SSH-Patator": 8})
        s = build_scenarios(flows, n_scenarios=1000, window=8, seed=1)
        self.assertEqual(sum(x.label == "benign" for x in s), c["benign"])
        self.assertEqual(sum(x.label == "malicious" for x in s), c["malicious"])

    def test_count_windows_mixed_and_tail(self):
        flows = normalise_flows(synthetic_flows(n_hosts=1, flows_per_host=24))  # host 0 is an attacker
        c = count_windows(flows, window=10)  # 24 flows -> 2 full windows, the 4 left over are dropped
        # flows 0..9 are all benign; flows 10..19 straddle the benign/attack boundary at flow 12
        self.assertEqual((c["benign"], c["malicious"], c["malicious_mixed"]), (1, 1, 1))


class TestStore(unittest.TestCase):
    def setUp(self):
        self.s = _scns()
        self.store = EvidenceStore()
        self.store.add_scenarios(self.s)

    def test_request_returns_ground_truth_and_logs(self):
        sc = self.s[0]
        ev = sc.events[2]
        self.assertEqual(self.store.request_field(sc.scenario_id, ev.event_id, "dst_port", 1), ev.dst_port)
        self.assertEqual(self.store.requests_used(sc.scenario_id), 1)
        log = self.store.requests_for(sc.scenario_id)[0]
        self.assertEqual((log["kind"], log["name"], log["round_no"], log["found"]), ("field", "dst_port", 1, True))

    def test_errors(self):
        with self.assertRaises(KeyError):
            self.store.request_field(self.s[0].scenario_id, "nope", "dst_port")
        with self.assertRaises(ValueError):
            self.store.request_field(self.s[0].scenario_id, self.s[0].events[0].event_id, "label")
        with self.assertRaises(KeyError):
            self.store.get_scenario("missing")

    def test_context_request(self):
        sid = self.s[0].scenario_id
        self.assertEqual(self.store.request_context(sid, "source_dataset"), "CIC-IDS2017")
        self.assertIsNone(self.store.request_context(sid, "device_role"))
        self.assertEqual(self.store.requests_used(sid), 2)

    def test_persists(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.sqlite"
            first = EvidenceStore(p)
            first.add_scenarios(self.s)
            first.close()
            again = EvidenceStore(p)
            self.assertEqual(again.scenario_ids(), sorted(x.scenario_id for x in self.s))
            # the store answers in the relative time frame the agents see
            self.assertEqual(again.get_scenario(self.s[0].scenario_id).to_dict(), to_relative_time(self.s[0]).to_dict())
            again.close()


if __name__ == "__main__":
    unittest.main()
