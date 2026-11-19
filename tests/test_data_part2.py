import tempfile
import unittest
from pathlib import Path
from unittest import mock

import numpy as np
import pandas as pd

from evicf.data import loader
from evicf.data.audit import family_audit
from evicf.data.loader import (
    _clean_label, load_all_flows, make_windows, normalise_flows, synthetic_flows,
)


def _flows():
    return normalise_flows(synthetic_flows())


class TestLabels(unittest.TestCase):
    def test_garbled_thursday_labels_are_standardised(self):
        # "\x96" is how latin-1 shows the en-dash in the real Thursday file
        self.assertEqual(_clean_label("Web Attack \x96 Brute Force"), "Web Attack - Brute Force")
        self.assertEqual(_clean_label("Web Attack \x96 XSS"), "Web Attack - XSS")
        self.assertEqual(_clean_label("Web Attack \x96 Sql Injection"), "Web Attack - SQL Injection")

    def test_case_variants_collapse_to_one_name(self):
        self.assertEqual(_clean_label("dos slowloris"), "DoS slowloris")
        self.assertEqual(_clean_label("DoS slowhttptest"), "DoS Slowhttptest")
        self.assertEqual(_clean_label(" ddos "), "DDoS")
        self.assertEqual(_clean_label("benign"), "BENIGN")

    def test_unknown_label_passes_through(self):
        self.assertEqual(_clean_label("Brand New Attack"), "Brand New Attack")


class TestBlankRows(unittest.TestCase):
    def test_all_empty_rows_are_counted_separately(self):
        df = synthetic_flows().iloc[:4]
        blanks = pd.DataFrame([{c: None for c in df.columns}] * 3)
        out = normalise_flows(pd.concat([df, blanks], ignore_index=True))
        stats = out.attrs["timestamp_stats"]
        self.assertEqual(len(out), 4)
        self.assertEqual((stats["blank_rows"], stats["unparseable"]), (3, 0))


class TestWindows(unittest.TestCase):
    def setUp(self):
        self.flows = _flows()
        self.w = make_windows(self.flows, 8)

    def test_each_window_is_one_host_in_time_order(self):
        self.assertEqual(self.w.rows.shape, (36, 8))
        src = self.flows["src_ip"].to_numpy()
        ts = self.flows["timestamp"].to_numpy()
        for r in self.w.rows:
            self.assertEqual(len(set(src[r])), 1)
            self.assertEqual(list(ts[r]), sorted(ts[r]))

    def test_windows_do_not_overlap(self):
        self.assertEqual(len(set(self.w.rows.ravel().tolist())), self.w.rows.size)

    def test_malicious_mixed_and_family(self):
        self.assertEqual(int(self.w.malicious.sum()), 8)
        self.assertEqual(int(self.w.mixed.sum()), 4)
        self.assertTrue(all(f == "SSH-Patator" for f in self.w.family[self.w.malicious]))
        self.assertTrue(all(f is None for f in self.w.family[~self.w.malicious]))

    def test_family_tie_breaks_alphabetically(self):
        f = pd.DataFrame(
            {
                "src_ip": ["a"] * 8,
                "label": ["Zeta", "Zeta", "Zeta", "Zeta", "Alpha", "Alpha", "Alpha", "Alpha"],
            }
        )
        self.assertEqual(make_windows(f, 8).family[0], "Alpha")

    def test_host_with_fewer_flows_than_window_gives_nothing(self):
        f = pd.DataFrame({"src_ip": ["a"] * 7, "label": ["BENIGN"] * 7})
        self.assertEqual(make_windows(f, 8).rows.shape, (0, 8))


class TestLoadAllAndCache(unittest.TestCase):
    def _write_csvs(self, d: Path):
        a = synthetic_flows(n_hosts=3, flows_per_host=8, seed=1)
        b = synthetic_flows(n_hosts=3, flows_per_host=8, seed=2)
        b["Timestamp"] = "8/7/2017 9:00"  # 8 July is outside the capture week -> a parse failure
        b.loc[0, "Timestamp"] = "5/7/2017 9:00"
        for name, df in (("a.csv", a), ("b.csv", b)):
            df.columns = [" " + c for c in df.columns]
            df.to_csv(d / name, index=False, encoding="latin-1")
        return sorted(d.glob("*.csv"))

    def test_per_file_report_and_merge(self):
        with tempfile.TemporaryDirectory() as t:
            paths = self._write_csvs(Path(t))
            flows, reports = load_all_flows(paths)
        self.assertEqual([r["file"] for r in reports], ["a.csv", "b.csv"])
        self.assertEqual(reports[0]["rows_kept"], 24)
        self.assertEqual(reports[1]["parse_failures"], 23)  # everything except the one 5 July row
        self.assertEqual(reports[1]["rows_kept"], 1)
        self.assertEqual(len(flows), 25)
        self.assertEqual(flows["timestamp"].tolist(), sorted(flows["timestamp"]))  # merged and time-sorted
        self.assertEqual(flows["src_ip"].dtype.name, "category")  # compact storage

    def test_cache_is_reused_and_invalidated(self):
        with tempfile.TemporaryDirectory() as t:
            paths = self._write_csvs(Path(t))
            cache = Path(t) / "flows.pkl"
            first, _ = load_all_flows(paths, cache_path=cache)
            self.assertTrue(cache.exists())
            with mock.patch.object(loader, "normalise_flows", side_effect=AssertionError("cache not used")):
                second, _ = load_all_flows(paths, cache_path=cache)
            pd.testing.assert_frame_equal(first, second)
            paths[0].write_text(paths[0].read_text(encoding="latin-1")[:-40], encoding="latin-1")  # file changed
            with self.assertRaises(AssertionError):  # cache rejected -> it tries to re-read
                with mock.patch.object(loader, "normalise_flows", side_effect=AssertionError("re-read")):
                    load_all_flows(paths, cache_path=cache)


class TestFamilyAudit(unittest.TestCase):
    def test_audit_reports_shares_and_flags(self):
        flows = _flows()
        fam = family_audit(flows, make_windows(flows, 8))
        self.assertEqual([f["family"] for f in fam], ["SSH-Patator"])
        f = fam[0]
        self.assertEqual((f["windows"], f["mixed_windows"]), (8, 4))
        self.assertFalse(f["single_source"])  # 4 different attacker hosts
        self.assertTrue(f["too_few_windows"])  # only 8 windows
        self.assertIn(f["top_dst_port_share_of_attack_flows"][0][0], {"22", "23"})
        # 4 attacker hosts with 2 windows each -> each holds 25% of the windows; only the top 3 are listed
        self.assertEqual([s for _, s in f["top_src_ip_share_of_windows"]], [0.25, 0.25, 0.25])

    def test_single_source_flag_when_one_attacker(self):
        flows = pd.DataFrame(
            {
                "src_ip": ["1.1.1.1"] * 16,
                "dst_ip": ["9.9.9.9"] * 16,
                "dst_port": [22] * 16,
                "label": ["SSH-Patator"] * 16,
            }
        )
        f = family_audit(flows, make_windows(flows, 8))[0]
        self.assertTrue(f["single_source"] and f["single_victim"])
        self.assertEqual(f["top_dst_ip_share_of_attack_flows"], [("9.9.9.9", 1.0)])


if __name__ == "__main__":
    unittest.main()
