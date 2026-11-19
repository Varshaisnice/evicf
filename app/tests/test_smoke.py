"""Every screen opens on the mock backend, and the project's rules for the UI hold (spec 10.5, section 11)."""
from __future__ import annotations

import os
import re
from pathlib import Path

import pytest
import yaml
from conftest import APP, page_text, view_script
from streamlit.testing.v1 import AppTest

VIEWS = ["overview", "pipeline", "case_explorer", "twins", "results", "shortcut_audit", "facts_limits"]


def clean(at) -> None:
    assert not at.exception, [e.value for e in at.exception]
    assert not at.error, [e.value for e in at.error]


def test_main_opens():
    at = AppTest.from_file(str(APP / "main.py"), default_timeout=60).run()
    clean(at)
    text = page_text(at)
    assert "Prototype. See Facts and limits" in text
    assert "Mode: Replay" in text


@pytest.mark.parametrize("name", VIEWS)
def test_every_screen_opens(name):
    at = AppTest.from_string(view_script(name), default_timeout=60).run()
    clean(at)


def test_results_shows_required_labels_and_rule_comparison():
    at = AppTest.from_string(view_script("results"), default_timeout=60).run()
    clean(at)
    text = page_text(at)
    assert "UNCLEAR" in text
    assert "post-hoc / exploratory, defined after the main results" in text
    assert "diagnostic; test-set peeking by design; do not cite as performance" in text
    assert "estimated; prices unverified" in text
    assert "Real total from AI Studio: Rs ____" in text
    assert "Destination-port rule" in text
    assert "scored above every LLM system" in text
    assert "Without the attacker-address stratum" in text
    assert "PARTIAL" not in text  # the saved run is complete


def test_partial_label_appears_when_the_run_is_incomplete(monkeypatch):
    from services import data_loader as dl

    monkeypatch.setattr(dl, "is_partial", lambda: True)
    at = AppTest.from_string(view_script("results"), default_timeout=60).run()
    assert "PARTIAL" in page_text(at)


def test_mock_rows_never_reach_charts(monkeypatch):
    from services import data_loader as dl

    data = dict(dl.site_data())
    data["llm"] = [*data["llm"], {**data["llm"][0], "source": "mock", "backend": "mock", "accuracy": 0.99}]
    monkeypatch.setattr(dl, "site_data", lambda: data)
    assert all(r["accuracy"] != 0.99 for r in dl.llm_rows())
    assert dl.mock_rows_present()


def test_facts_screen_uses_required_wording_and_marks_references():
    at = AppTest.from_string(view_script("facts_limits"), default_timeout=60).run()
    clean(at)
    text = page_text(at)
    assert "UNCLEAR in every slice" in text
    assert "UNVERIFIED" in text
    assert "Not built yet" not in text  # the Scope row is out of date now that the app exists


def test_only_the_adapter_imports_the_pipeline():
    offenders = []
    for path in APP.rglob("*.py"):
        if "tests" in path.parts or path.name == "pipeline_adapter.py":
            continue
        if re.search(r"^\s*(from|import)\s+evicf\b", path.read_text(encoding="utf-8"), flags=re.M):
            offenders.append(path.name)
    assert offenders == []


def test_theme_config_matches_tokens():
    from theme.tokens import TOKENS

    config = (APP.parent / ".streamlit" / "config.toml").read_text(encoding="utf-8")
    assert 'base = "dark"' in config
    for key, name in (("primaryColor", "accent"), ("backgroundColor", "page"), ("secondaryBackgroundColor", "surface"), ("textColor", "ink"), ("borderColor", "border")):
        assert f'{key} = "{TOKENS[name]}"' in config


def test_changing_a_token_or_string_changes_the_output(monkeypatch):
    from services import data_loader as dl
    from theme import tokens

    monkeypatch.setitem(tokens.TOKENS, "accent", "#123456")
    assert "--accent: #123456;" in tokens.stylesheet()
    original = dl.content

    def patched(name):
        data = original(name)
        return {**data, "footer": "Edited footer"} if name == "ui" else data

    monkeypatch.setattr(dl, "content", patched)
    at = AppTest.from_file(str(APP / "main.py"), default_timeout=60).run()
    assert "Edited footer" in page_text(at)


def test_theme_toggle_swaps_the_palette_and_restyles_widgets():
    from theme.tokens import PALETTES

    at = AppTest.from_file(str(APP / "main.py"), default_timeout=60).run()
    dark = page_text(at)
    assert f"--page: {PALETTES['dark']['page']};" in dark and "data-baseweb=\\\"select\\\"" not in dark
    at.toggle(key="dark_mode").set_value(False).run()
    clean(at)
    light = page_text(at)
    assert f"--page: {PALETTES['light']['page']};" in light
    assert "Light mode only" in light  # the widget overrides are included
    assert f"--page: {PALETTES['dark']['page']};" not in light


def test_both_palettes_define_the_same_tokens():
    from theme.tokens import PALETTES

    assert set(PALETTES["dark"]) == set(PALETTES["light"])


def test_a_real_edit_to_a_text_file_shows_up_without_a_restart(tmp_path, monkeypatch):
    from services import data_loader as dl

    path = tmp_path / "sample.yaml"
    monkeypatch.setattr(dl, "CONTENT", tmp_path)
    path.write_text("line: before", encoding="utf-8")
    assert dl.content("sample")["line"] == "before"
    path.write_text("line: after", encoding="utf-8")
    os.utime(path, (path.stat().st_atime, path.stat().st_mtime + 5))
    assert dl.content("sample")["line"] == "after"


def _strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from _strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _strings(value)


@pytest.mark.parametrize("path", sorted((APP / "content").glob("*.yaml")), ids=lambda p: p.name)
def test_text_files_avoid_banned_claims(path: Path):
    words = re.compile(r"\b(novel|novelty|first|proves?|proven|more robust|outperforms?)\b", flags=re.I)
    hits = [s for s in _strings(yaml.safe_load(path.read_text(encoding="utf-8"))) if words.search(s) and "no novelty" not in s]
    assert hits == []


def test_no_real_address_in_the_text_files():
    ip = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    for path in (APP / "content").glob("*.yaml"):
        assert not ip.search(path.read_text(encoding="utf-8")), path.name
