"""Test setup: mock backend, the app folder on the path, and helpers that read everything a screen drew."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[1]
os.environ["EVICF_BACKEND"] = "mock"
sys.path.insert(0, str(APP))


def view_script(name: str) -> str:
    return f"import sys\nsys.path.insert(0, {str(APP)!r})\nfrom views import {name}\n{name}.render()\n"


def page_text(at) -> str:
    """Everything a run drew, as one string: every element, including text inside expanders and tabs."""
    parts: list[str] = []

    def walk(node) -> None:
        children = getattr(node, "children", None)
        if children is not None:
            for child in children.values():
                walk(child)
        else:
            parts.append(str(getattr(node, "proto", node)))

    walk(at._tree)
    return "\n".join(parts)


@pytest.fixture(autouse=True)
def no_pauses(monkeypatch):
    import settings

    monkeypatch.setitem(settings.REPLAY_PAUSE_S, "call_started", 0)
    monkeypatch.setitem(settings.REPLAY_PAUSE_S, "call_finished", 0)
    monkeypatch.setitem(settings.REPLAY_PAUSE_S, "default", 0)
