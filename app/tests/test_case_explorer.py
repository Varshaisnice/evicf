"""The main screen: runs, what stays hidden, and the banners (AC-1, 2, 5, 6, 9, 10, 11)."""
from __future__ import annotations

import json
import re

import pytest
from conftest import page_text, view_script
from streamlit.testing.v1 import AppTest

from services import data_loader as dl
from services import pipeline_adapter as pa
from settings import REPLAY_FINAL


def open_screen() -> AppTest:
    at = AppTest.from_string(view_script("case_explorer"), default_timeout=60).run()
    assert not at.exception, [e.value for e in at.exception]
    return at


def press(at: AppTest, label: str) -> AppTest:
    next(b for b in at.button if label in b.label).click()
    at.run()
    assert not at.exception, [e.value for e in at.exception]
    return at


def test_opens_on_a_demo_case_with_no_verdict_yet():
    at = open_screen()
    text = page_text(at)
    assert "No verdict yet" in text
    assert "Context card" in text
    assert at.session_state["ce_result"] is None


def test_play_shows_the_verdict_and_the_trace():
    at = press(open_screen(), "Play step by step")
    text = page_text(at)
    assert "ALERT" in text and "Analyst" in text and "Verifier" in text
    assert "REPLAY" in text and "gemini-3.5-flash-lite" in text  # data-source badge read from meta
    assert "model-reported what-ifs, not re-run on edited cases" in text
    assert "no accuracy benefit from them was shown" in text
    assert "estimated; prices unverified" in text


def test_ground_truth_is_hidden_until_the_reveal():
    case = dl.demo_cases()["a"]
    saved = json.loads((REPLAY_FINAL / pa.Condition(case["scenario_id"], case["system"], case["ip_mode"], case["level"], case["withheld"]).filename()).read_text(encoding="utf-8"))
    secret = saved["ground_truth"]
    at = press(open_screen(), "Show result now")
    before = page_text(at)
    for value in (secret["template"], secret["family"], secret["differs_in"], secret["twin_id"]):
        assert value not in before, value
    assert "Expected decision" not in before
    at.toggle(key="ce_reveal").set_value(True).run()
    after = page_text(at)
    assert "Expected decision" in after and "Honest takeaway" in after


def test_changing_a_control_clears_the_result_and_the_reveal():
    at = press(open_screen(), "Show result now")
    at.toggle(key="ce_reveal").set_value(True).run()
    at.radio(key="ce_level").set_value(0.3).run()
    assert not at.exception
    assert at.session_state["ce_result"] is None
    assert at.session_state["ce_reveal"] is False
    assert "No verdict yet" in page_text(at)


def test_replay_is_deterministic():
    cond = pa.Condition("syn-0002", "evicf", "anon", 0.0, True)
    assert pa.run(cond) == pa.run(cond)


def test_trace_is_delivered_one_event_at_a_time_and_matches_the_usage_total():
    cond = pa.Condition("syn-0101", "evicf", "anon", 0.3, True)
    seen: list[dict] = []
    result = pa.run(cond, seen.append)
    assert seen == result["trace"] and len(seen) > 5
    calls = [e for e in seen if e["type"] == "call_finished"]
    assert len(calls) == result["usage"]["calls"]
    assert sum(e["in_tokens"] for e in calls) == result["usage"]["in_tokens"]


def test_missing_replay_shows_a_banner_and_no_crash():
    at = open_screen()
    at.radio(key="ce_ip").set_value("raw")
    at.radio(key="ce_level").set_value(0.5).run()
    assert not at.exception
    assert any("No saved result exists" in w.value for w in at.warning)
    assert next(b for b in at.button if "Play step by step" in b.label).disabled


def test_withheld_control_is_only_offered_on_synthetic_cases():
    at = open_screen()
    assert any(t.key == "ce_withheld" for t in at.toggle)
    at.radio(key="ce_source").set_value("real").run()
    assert not at.exception
    assert not any(t.key == "ce_withheld" for t in at.toggle)


def test_ten_percent_is_hidden_in_replay():
    at = open_screen()
    assert 0.1 not in at.radio(key="ce_level").options and "10%" not in at.radio(key="ce_level").options


def test_mock_run_end_to_end_carries_the_mock_badge():
    at = open_screen()
    at.radio(key="ce_mode").set_value("Mock").run()
    press(at, "Run Mock")
    text = page_text(at)
    assert "MOCK DATA: scripted, not evidence" in text
    assert at.session_state["ce_result"]["meta"]["backend"] == "mock"


def test_live_is_off_on_the_mock_backend_and_says_why():
    at = open_screen()
    at.radio(key="ce_mode").set_value("Live").run()
    assert any("Live is off" in w.value for w in at.warning)
    assert next(b for b in at.button if "Run Live" in b.label).disabled
    assert any("Switch to Replay" in b.label for b in at.button)


def test_live_is_off_without_a_key(monkeypatch):
    monkeypatch.setenv("EVICF_BACKEND", "gemini")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    assert pa.live_block_reason() == "live_off_no_key"
    with pytest.raises(pa.UiFailure) as e:
        pa.run(pa.Condition("syn-0002", "evicf", "anon", 0.0, True), mode="live")
    assert e.value.offer == "replay"


@pytest.mark.parametrize("name,code", [("DailyQuotaExhausted", "quota"), ("CircuitBreakerOpen", "circuit_breaker"), ("CallLimitReached", "call_limit"),
                                       ("SpendCapReached", "billing"), ("BillingError", "billing")])
def test_stop_errors_become_banners_that_offer_replay(monkeypatch, name, code):
    def boom(*_a, **_k):
        raise getattr(pa, name)("stop")

    monkeypatch.setattr(pa, "run_case", boom)
    with pytest.raises(pa.UiFailure) as e:
        pa.run(pa.Condition("syn-0002", "evicf", "anon", 0.0, True), mode="mock")
    assert (e.value.code, e.value.offer) == (code, "replay")


@pytest.mark.parametrize("kind", ["failed_infra", "failed_format", "failed_safety"])
def test_case_run_error_keeps_its_kind(monkeypatch, kind):
    def boom(*_a, **_k):
        raise pa.CaseRunError("no", kind)

    monkeypatch.setattr(pa, "run_case", boom)
    with pytest.raises(pa.UiFailure) as e:
        pa.run(pa.Condition("syn-0002", "evicf", "anon", 0.0, True), mode="mock")
    assert e.value.code == kind


def test_every_failure_code_has_plain_wording():
    errors = dl.content("ui")["errors"]
    for code in ("replay_not_found", "quota", "circuit_breaker", "call_limit", "billing", "failed_infra", "failed_format", "failed_safety", "cache_miss", "withheld_on_real", "unexpected"):
        assert errors[code]
    assert "failed to run" in errors["failed_infra"]


def test_unexpected_error_is_a_banner_not_a_stack_trace(monkeypatch):
    def boom(*_a, **_k):
        raise KeyError("internal detail")

    monkeypatch.setattr(pa, "run_case", boom)
    at = open_screen()
    press(at, "Show result now")
    assert not at.exception
    assert any("Something went wrong" in e.value for e in at.error)
    assert "internal detail" not in page_text(at)


def test_live_cannot_spend_money_without_the_paid_box(monkeypatch):
    """A condition that is not in the cache falls back to the saved result, and the guard blocked the call."""
    monkeypatch.setenv("EVICF_BACKEND", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "test-not-a-real-key")
    monkeypatch.setattr(pa, "make_client", lambda *_a, **_k: pytest.fail("the paid client must not be built"))
    settings = pa.Settings()
    empty_cache = settings.__class__(cache_path=settings.results_dir / "does-not-exist.sqlite")
    monkeypatch.setattr(pa, "Settings", lambda: empty_cache)
    result = pa.run(pa.Condition("syn-0002", "evicf", "anon", 0.0, True), mode="live")
    assert result["cache_miss"] is True
    assert result["meta"]["mode"] == "replay" and result["meta"]["fallback"]


@pytest.mark.parametrize("letter", list("abcde"))
def test_demo_cases_run_from_the_cache_for_free(monkeypatch, letter):
    monkeypatch.setenv("EVICF_BACKEND", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "test-not-a-real-key")
    if not pa.cache_present():
        pytest.skip("cache/llm_cache.sqlite is not on this machine")
    c = dl.demo_cases()[letter]
    cond = pa.Condition(c["scenario_id"], c["system"], c["ip_mode"], c["level"], c["withheld"])
    result = pa.run(cond, mode="live")
    assert result["cache_miss"] is False and result["meta"]["mode"] == "live"
    assert result["usage"]["cost_usd"] == 0
    assert result["final"]["verdict"] == pa.run(cond)["final"]["verdict"]


def test_anonymised_view_shows_no_address_or_date():
    at = press(open_screen(), "Show result now")
    text = page_text(at)
    assert not re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text.split("Reproducibility")[0])
    events = at.session_state["ce_result"]["view"]["events"]
    assert all(str(e["timestamp"]).startswith(("+", "-", "~")) or e["timestamp"] is None for e in events)


def test_untrusted_text_is_escaped():
    from components import events_table

    view = {"events": [{"event_id": "x-e00", "timestamp": "+00:00:00", "src_ip": "<script>x</script>", "src_port": 1, "dst_ip": "h", "dst_port": 2, "protocol": "TCP",
                        "duration_us": 1, "fwd_pkts": 1, "bwd_pkts": 1, "fwd_bytes": 1, "bwd_bytes": 1, "notes": []}], "context": {"a": "<b>"}}
    assert "<script>" not in events_table.events_html(view)
    assert "<b>" not in events_table.context_html(view["context"]).replace("<b>a</b>", "")


def test_empty_list_and_missing_key_read_differently():
    from components import events_table

    html = events_table.context_html({"scheduled_jobs": [], "record_types_available": ["scheduled_jobs", "approved_changes"]})
    assert "on record: nothing authorized" in html
    assert "unknown, can be requested" in html


def test_corrupted_cells_carry_text_not_just_style():
    from components import events_table

    view = pa.preview_view(pa.Condition("syn-0101", "evicf", "anon", 0.3, True))
    html = events_table.events_html(view)
    assert ">missing<" in html and "⚠" in html and "sensor B:" in html


def test_export_leaves_out_the_answer_until_revealed():
    from components.panels import case_report

    result = pa.run(pa.Condition("syn-0002", "evicf", "anon", 0.0, True))
    hidden, shown = json.loads(case_report(result, False)), json.loads(case_report(result, True))
    assert "ground_truth" not in hidden and "correct" not in hidden
    assert "ground_truth" in shown and "correct" in shown
