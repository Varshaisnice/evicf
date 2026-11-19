"""Twin pairs: truth waits for the reveal; the numbers on screen match the data file."""
from __future__ import annotations

from conftest import page_text, view_script
from streamlit.testing.v1 import AppTest

from services import data_loader as dl


def test_truth_is_hidden_until_the_reveal():
    at = AppTest.from_string(view_script("twins"), default_timeout=60).run()
    assert not at.exception, [e.value for e in at.exception]
    before = page_text(at)
    assert "identical" in before
    assert "Expected decision" not in before
    a, _ = dl.twin_pairs()[0]["members"]
    assert a["ground_truth"]["twin_id"] not in before
    at.toggle(key="twin_reveal").set_value(True).run()
    after = page_text(at)
    assert "Expected decision" in after and "The one record that differs" in after


def test_every_saved_pair_has_identical_events_and_one_differing_record():
    from views.twins import _changed_key, _same_events

    pairs = dl.twin_pairs()
    assert pairs
    for pair in pairs:
        a, b = pair["members"]
        assert _same_events(a, b)
        assert _changed_key(a, b)
        assert a["ground_truth"]["expected_decision"] != b["ground_truth"]["expected_decision"]


def test_port_rule_constant_matches_a_real_row():
    rows = [r for r in dl.rule_rows() if r["system"] == dl.PORT_RULE and r["set"] == "real" and r["subset"] == "week1" and r["ip_mode"] == "anon"]
    assert len(rows) == 3
