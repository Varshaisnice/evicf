import random
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

from evicf.data.anonymise import alias_name, anonymise_all, anonymise_scenario
from evicf.data.loader import make_windows, normalise_flows
from evicf.data.protocol import Protocol, allocate, build_dataset, week1_real_subset
from evicf.data.shortcuts import RULES, ValueSetRule, ThresholdRule, prf, run_audit, scenario_features
from evicf.data.store import EvidenceStore
from evicf.schemas import Event, Scenario

ATT = "172.16.0.1"


def _row(src, dst, port, label, t, pkts=5):
    return {
        "Source IP": src, "Source Port": 40000, "Destination IP": dst, "Destination Port": port,
        "Protocol": 6, "Timestamp": t, "Flow Duration": 1000, "Total Fwd Packets": pkts,
        "Total Backward Packets": pkts, "Total Length of Fwd Packets": 100 * pkts,
        "Total Length of Bwd Packets": 100 * pkts, "Label": label,
    }


def _synthetic_world() -> pd.DataFrame:
    """Hand-built flows so every expected count is known.

    40 benign hosts x 3 pure benign windows; attacker host = 10 benign windows, then 30 pure FamA,
    35 pure FamB, 5 pure FamC (rare), 10 mixed FamM (4 attack + 4 benign flows) windows;
    one slow host whose single window spans 10 hours (must be dropped by the span rule).
    """
    rows = []

    def ts(i):  # all inside one hour of 9 am
        return f"7/7/2017 9:{(i // 60) % 60:02d}:{i % 60:02d}"

    for h in range(40):
        for i in range(24):
            rows.append(_row(f"192.168.10.{h + 10}", "192.168.10.3", 53, "BENIGN", ts(i)))
    seq = ["BENIGN"] * 80 + ["FamA"] * 240 + ["FamB"] * 280 + ["FamC"] * 40 + (["FamM"] * 4 + ["BENIGN"] * 4) * 10
    for i, lab in enumerate(seq):
        rows.append(_row(ATT, "192.168.10.50", 22 if lab != "BENIGN" else 80, lab, ts(i)))
    for i, t in enumerate(["8:00", "9:30", "11:00", "12:30", "2:00", "3:30", "5:00", "6:30"]):
        rows.append(_row("10.9.9.9", "192.168.10.3", 80, "BENIGN", f"7/7/2017 {t}"))
    return normalise_flows(pd.DataFrame(rows))


PARAMS = Protocol(
    malicious_total=60, benign_random=30, benign_attacker_ip=5, min_pure_windows_for_headline=10,
    ambiguous_per_family_cap=4, benign_host_cap=3,
)


class TestWeek1RealSubset(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        flows = _synthetic_world()
        wins = make_windows(flows, 8)
        _, cls.man, _ = build_dataset(flows, wins, PARAMS)
        cls.p = Protocol(**{**PARAMS.to_dict(), "week1_real_malicious": 4, "week1_real_benign_random": 3,
                            "week1_real_benign_attacker_ip": 2})

    def test_only_test_split_and_right_strata_counts(self):
        ids, info = week1_real_subset(self.man, self.p)
        sub = self.man[self.man["scenario_id"].isin(ids)]
        self.assertEqual(set(sub["split"]), {"test"})  # dev and ambiguous are never used
        self.assertEqual(len(ids), 9)
        self.assertEqual(info["by_stratum"], {"benign_attacker_ip": 2, "benign_random": 3,
                                              "malicious:FamA": 2, "malicious:FamB": 2})
        self.assertEqual((info["malicious"], info["benign"]), (4, 5))

    def test_deterministic_and_seed_dependent(self):
        a, _ = week1_real_subset(self.man, self.p)
        b, _ = week1_real_subset(self.man, self.p)
        c, _ = week1_real_subset(self.man, Protocol(**{**self.p.to_dict(), "seed": 7}))
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_too_small_a_pool_raises(self):
        big = Protocol(**{**self.p.to_dict(), "week1_real_benign_attacker_ip": 99})
        with self.assertRaisesRegex(ValueError, "week-1 real subset"):
            week1_real_subset(self.man, big)

    def test_defaults_are_60_scenarios_with_an_oversampled_attacker_stratum(self):
        d = Protocol()
        self.assertEqual(d.week1_real_malicious + d.week1_real_benign_random + d.week1_real_benign_attacker_ip, 60)
        self.assertEqual(d.week1_real_benign_attacker_ip, 10)


class TestAllocate(unittest.TestCase):
    def test_equal_split_with_small_groups_taking_all(self):
        a = allocate({"a": 2, "b": 100, "c": 100}, 50, random.Random(0))
        self.assertEqual(a["a"], 2)
        self.assertEqual(sum(a.values()), 50)
        self.assertEqual(sorted((a["b"], a["c"])), [24, 24])

    def test_remainder_goes_to_groups_with_room(self):
        a = allocate({"a": 100, "b": 100, "c": 100}, 10, random.Random(0))
        self.assertEqual(sorted(a.values()), [3, 3, 4])

    def test_never_exceeds_availability_even_when_total_too_big(self):
        a = allocate({"a": 3, "b": 4}, 100, random.Random(0))
        self.assertEqual(a, {"a": 3, "b": 4})


class TestProtocol(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.flows = _synthetic_world()
        cls.wins = make_windows(cls.flows, 8)
        cls.scn, cls.man, cls.info = build_dataset(cls.flows, cls.wins, PARAMS)

    def test_span_rule_drops_the_slow_host(self):
        self.assertEqual(self.info["windows_dropped_by_span"], {"benign": 1, "malicious": 0})
        self.assertNotIn("10.9.9.9", set(self.man["host"]))

    def test_family_status_and_allocation(self):
        fam = self.info["families"]
        self.assertEqual(fam["FamA"]["pure_windows"], 30)
        self.assertEqual(fam["FamM"], {"pure_windows": 0, "mixed_windows": 10, "status": "case_study", "allocated": 0})
        self.assertEqual(fam["FamC"]["status"], "case_study")
        self.assertEqual((fam["FamA"]["allocated"], fam["FamB"]["allocated"]), (30, 30))

    def test_headline_malicious_is_pure_and_balanced(self):
        main = self.man[self.man["split"] != "ambiguous"]
        mal = main[main["label"] == "malicious"]
        self.assertEqual(len(mal), 60)
        self.assertTrue((mal["n_attack_flows"] == 8).all())
        self.assertEqual(mal["family"].value_counts().to_dict(), {"FamA": 30, "FamB": 30})

    def test_benign_cap_and_attacker_stratum(self):
        ben = self.man[(self.man["label"] == "benign")]
        rnd = ben[ben["stratum"] == "benign_random"]
        att = ben[ben["stratum"] == "benign_attacker_ip"]
        self.assertEqual((len(rnd), len(att)), (30, 5))
        self.assertLessEqual(rnd["host"].value_counts().max(), 3)
        self.assertNotIn(ATT, set(rnd["host"]))
        self.assertEqual(set(att["host"]), {ATT})
        self.assertTrue((ben["n_attack_flows"] == 0).all())

    def test_ambiguous_set_holds_mixed_and_rare_but_no_benign(self):
        amb = self.man[self.man["split"] == "ambiguous"]
        self.assertEqual(set(amb["label"]), {"malicious"})
        self.assertEqual(amb[amb["family"] == "FamM"]["reason"].tolist(), ["mixed"] * 4)
        self.assertEqual(amb[amb["family"] == "FamC"]["reason"].tolist(), ["rare_family"] * 4)
        self.assertTrue(((amb["reason"] != "mixed") | (amb["n_attack_flows"] < 8)).all())

    def test_dev_test_split_is_30_70_per_stratum_and_disjoint(self):
        main = self.man[self.man["split"] != "ambiguous"]
        a = main[main["stratum"] == "malicious:FamA"]["split"].value_counts().to_dict()
        self.assertEqual(a, {"test": 21, "dev": 9})
        self.assertEqual(self.man["window_id"].nunique(), len(self.man))  # no window used twice
        self.assertEqual(self.man["scenario_id"].nunique(), len(self.man))

    def test_deterministic_and_seed_matters(self):
        _, man2, info2 = build_dataset(self.flows, self.wins, PARAMS)
        self.assertEqual(info2["manifest_sha256"], self.info["manifest_sha256"])
        other = Protocol(**{**PARAMS.to_dict(), "seed": 7})
        _, _, info3 = build_dataset(self.flows, self.wins, other)
        self.assertNotEqual(info3["manifest_sha256"], self.info["manifest_sha256"])

    def test_scenario_ids_carry_no_class_information(self):
        order = self.man.sort_values("scenario_id")
        self.assertEqual(order["scenario_id"].tolist(), [f"scn-{i:04d}" for i in range(len(order))])
        self.assertFalse(order["label"].is_monotonic_increasing)  # classes are shuffled, not grouped

    def test_agent_view_never_contains_ground_truth(self):
        for s in self.scn:
            view = repr(s.agent_view())
            self.assertNotIn("malicious", view)
            self.assertNotIn("label", view)
            self.assertNotIn("FamA", view)
            self.assertNotIn("attack_family", view)

    def test_too_few_benign_hosts_raises_clearly(self):
        big = Protocol(**{**PARAMS.to_dict(), "benign_random": 1000})
        with self.assertRaisesRegex(ValueError, "fit under the per-host cap"):
            build_dataset(self.flows, self.wins, big)


def _scn(sid, label, ips, ports=(80,)):
    ev = [
        Event(event_id=f"{sid}-e{i}", timestamp=f"2017-07-07 09:00:{i:02d}", src_ip=ips[i % len(ips)][0],
              dst_ip=ips[i % len(ips)][1], dst_port=ports[i % len(ports)], src_port=1234, protocol="TCP",
              duration_us=10, fwd_pkts=2, bwd_pkts=3, fwd_bytes=100, bwd_bytes=200)
        for i in range(4)
    ]
    return Scenario(scenario_id=sid, events=ev, label=label, attack_family="X" if label == "malicious" else None)


class TestAnonymise(unittest.TestCase):
    def setUp(self):
        self.s = _scn("s1", "malicious", [("172.16.0.1", "192.168.10.50"), ("192.168.10.50", "172.16.0.1")])

    def test_alias_names(self):
        self.assertEqual([alias_name(i) for i in (0, 1, 25, 26, 27, 51, 52)],
                         ["host-A", "host-B", "host-Z", "host-AA", "host-AB", "host-AZ", "host-BA"])

    def test_consistent_inside_scenario_and_by_first_appearance(self):
        a = anonymise_scenario(self.s)
        self.assertEqual([(e.src_ip, e.dst_ip) for e in a.events],
                         [("host-A", "host-B"), ("host-B", "host-A")] * 2)
        self.assertNotIn("172.16.0.1", repr(a.to_dict()))
        self.assertNotIn("192.168.10.50", repr(a.to_dict()))

    def test_deterministic_and_input_untouched(self):
        before = self.s.to_dict()
        self.assertEqual(anonymise_scenario(self.s).to_dict(), anonymise_scenario(self.s).to_dict())
        self.assertEqual(self.s.to_dict(), before)

    def test_everything_but_ips_is_unchanged(self):
        a = anonymise_scenario(self.s)
        for e0, e1 in zip(self.s.events, a.events):
            d0, d1 = e0.to_dict(), e1.to_dict()
            for k in ("src_ip", "dst_ip"):
                d0.pop(k), d1.pop(k)
            self.assertEqual(d0, d1)
        self.assertEqual((a.label, a.attack_family, a.scenario_id), (self.s.label, self.s.attack_family, "s1"))

    def test_aliases_are_not_shared_meaning_across_scenarios(self):
        other = _scn("s2", "benign", [("10.0.0.7", "10.0.0.8")])
        self.assertEqual(anonymise_scenario(other).events[0].src_ip, "host-A")  # host-A again, different machine

    def test_ip_quoted_in_a_note_is_aliased_too(self):
        self.s.events[0].notes = ["sensor2 saw 172.16.0.1 -> 8.8.8.8"]
        a = anonymise_scenario(self.s)
        self.assertEqual(a.events[0].notes, ["sensor2 saw host-A -> host-C"])

    def test_agent_view_of_anon_has_no_labels(self):
        view = repr(anonymise_scenario(self.s).agent_view())
        self.assertNotIn("malicious", view)
        self.assertNotIn("attack_family", view)

    def test_store_matches_what_agents_see(self):
        scns = anonymise_all([self.s, _scn("s2", "benign", [("10.0.0.7", "10.0.0.8")])])
        with tempfile.TemporaryDirectory() as d:
            store = EvidenceStore(Path(d) / "anon.sqlite")
            store.add_scenarios(scns)
            for s in scns:
                for ev in s.events:
                    for f in ("src_ip", "dst_ip", "dst_port", "fwd_bytes"):
                        self.assertEqual(store.request_field(s.scenario_id, ev.event_id, f), getattr(ev, f))
            self.assertNotIn("172.16.0.1", repr(store.get_scenario("s1").to_dict()))
            store.close()


class TestShortcuts(unittest.TestCase):
    def setUp(self):
        # malicious scenarios always come from 1.1.1.1; benign from many different hosts
        self.raw, rows = [], []
        for i in range(20):
            self.raw.append(_scn(f"m{i}", "malicious", [("1.1.1.1", "9.9.9.9")], ports=(22,)))
            self.raw.append(_scn(f"b{i}", "benign", [(f"10.0.{i}.1", f"10.1.{i}.1")], ports=(80,)))
        for s in self.raw:
            rows.append({"scenario_id": s.scenario_id, "split": "dev" if int(s.scenario_id[1:]) < 6 else "test",
                         "stratum": "x"})
        self.man = pd.DataFrame(rows)
        self.anon = anonymise_all(self.raw)

    def test_prf(self):
        m = prf(np.array([1, 1, 0, 0]), np.array([1, 0, 1, 0]))
        self.assertEqual((m["precision"], m["recall"], m["f1"], m["fpr"]), (0.5, 0.5, 0.5, 0.5))
        self.assertEqual(prf(np.array([0, 0]), np.array([0, 0]))["f1"], 0.0)

    def test_ip_rule_is_perfect_on_raw_and_collapses_on_anon(self):
        res = run_audit(self.raw, self.anon, self.man)["with_attacker_stratum"]
        self.assertEqual(res["raw"]["a. src IP, any-malicious"]["test"]["f1"], 1.0)
        anon = res["anon"]["a. src IP, any-malicious"]["test"]
        self.assertEqual(anon["recall"], 1.0)
        self.assertEqual(anon["precision"], 0.5)  # flags everything -> precision = malicious share
        self.assertEqual(anon["fpr"], 1.0)

    def test_value_rule_modes(self):
        f = scenario_features(self.raw)
        dev = f[f["scenario_id"].isin([f"{p}{i}" for p in "mb" for i in range(6)])]
        self.assertEqual(ValueSetRule("src_ip", "any").fit(dev).known, {"1.1.1.1"} )
        mostly = ValueSetRule("dst_port", "mostly").fit(dev)
        self.assertEqual(mostly.known, {22})

    def test_threshold_rule_picks_direction_and_cut_on_dev(self):
        df = pd.DataFrame({"y": [1, 1, 1, 0, 0, 0], "span_min": [0, 0, 1, 50, 70, 90]})
        r = ThresholdRule("span_min").fit(df)
        self.assertEqual((r.direction, r.cut), ("<=", 1.0))
        self.assertEqual(r.predict(df).tolist(), [1, 1, 1, 0, 0, 0])

    def test_all_rules_run_and_report_on_both_conditions(self):
        res = run_audit(self.raw, self.anon, self.man)
        self.assertEqual(set(res), {"with_attacker_stratum", "without_attacker_stratum"})
        for cond in res.values():
            self.assertEqual(set(cond["raw"]), set(RULES))
            self.assertEqual(set(cond["anon"]), set(RULES))

    def test_stratum_is_dropped_in_the_without_condition(self):
        man = self.man.copy()
        man.loc[man["scenario_id"].isin([f"b{i}" for i in range(10, 20)]), "stratum"] = "benign_attacker_ip"
        res = run_audit(self.raw, self.anon, man)
        n_with = res["with_attacker_stratum"]["raw"]["always malicious (floor)"]["test"]["n"]
        n_without = res["without_attacker_stratum"]["raw"]["always malicious (floor)"]["test"]["n"]
        self.assertEqual((n_with, n_without), (28, 28 - 10 + 0))  # b10..b19 are all in test


if __name__ == "__main__":
    unittest.main()
