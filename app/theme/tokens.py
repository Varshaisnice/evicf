"""Colour and font tokens for the two themes. Change a colour here and every screen and chart follows.

Dark is the default and is also Streamlit's own base theme in .streamlit/config.toml (a test keeps the two in step).
Light mode swaps these tokens and restyles Streamlit's widgets with light_widgets.css, because Streamlit cannot change its own theme at run time.
Chart colours were checked with the palette validator on each theme's surface (lightness band, chroma, colour-blind separation, contrast).
"""
from __future__ import annotations

from pathlib import Path

import streamlit as st

_HERE = Path(__file__).parent

PALETTES: dict[str, dict[str, str]] = {
    "dark": {
        "page": "#07060D",
        "surface": "#110E1C",
        "surface2": "#1A1530",
        "border": "#2E2650",
        "ink": "#ECE8FA",
        "muted": "#9A93B8",
        "accent": "#B57BFF",  # neon purple: interactive things, links, the EviCF series
        "accent2": "#3DF5A6",  # neon green: headings and highlights
        "accent_tint": "rgba(181, 123, 255, 0.12)",
        "accent2_tint": "rgba(61, 245, 166, 0.10)",
        "on_accent": "#0B0814",
        "alert": "#FF5C86",
        "benign": "#2EE88E",
        "abstain": "#FFB547",
        "alert_tint": "rgba(255, 92, 134, 0.12)",
        "benign_tint": "rgba(46, 232, 142, 0.10)",
        "abstain_tint": "rgba(255, 181, 71, 0.12)",
        "highlight": "rgba(181, 123, 255, 0.16)",
        "glow": "rgba(181, 123, 255, 0.45)",
        "glow2": "rgba(61, 245, 166, 0.35)",
        "grid": "rgba(181, 123, 255, 0.06)",
        "chart_primary": "#9966FF",
        "chart_secondary": "#16A86F",
        "chart_neutral": "#8E87A8",
        "chart_grid": "#241E3D",
    },
    "light": {
        "page": "#F4F2FA",
        "surface": "#FFFFFF",
        "surface2": "#ECE8F7",
        "border": "#D3CCE8",
        "ink": "#16121F",
        "muted": "#5E5775",
        "accent": "#7B2FE0",
        "accent2": "#047857",
        "accent_tint": "rgba(123, 47, 224, 0.09)",
        "accent2_tint": "rgba(4, 120, 87, 0.08)",
        "on_accent": "#FFFFFF",
        "alert": "#C21843",
        "benign": "#0B7A4B",
        "abstain": "#A15C00",
        "alert_tint": "rgba(194, 24, 67, 0.08)",
        "benign_tint": "rgba(11, 122, 75, 0.08)",
        "abstain_tint": "rgba(161, 92, 0, 0.09)",
        "highlight": "rgba(123, 47, 224, 0.10)",
        "glow": "rgba(123, 47, 224, 0.28)",
        "glow2": "rgba(4, 120, 87, 0.22)",
        "grid": "rgba(123, 47, 224, 0.05)",
        "chart_primary": "#7B2FE0",
        "chart_secondary": "#04785A",
        "chart_neutral": "#6B6585",
        "chart_grid": "#E6E1F2",
    },
}
TOKENS = PALETTES["dark"]  # the default theme; .streamlit/config.toml mirrors these

FONTS = {
    "display": "'Chakra Petch', 'Segoe UI', system-ui, sans-serif",
    "body": "'IBM Plex Sans', 'Segoe UI', system-ui, sans-serif",
    "mono": "'JetBrains Mono', Consolas, 'Courier New', monospace",
}
FONT_URL = ("https://fonts.googleapis.com/css2?family=Chakra+Petch:wght@500;600;700"
            "&family=IBM+Plex+Sans:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap")


def theme() -> str:
    """The theme the viewer picked in the sidebar ("dark" unless they switched it off)."""
    return "dark" if st.session_state.get("dark_mode", True) else "light"


def current() -> dict[str, str]:
    return PALETTES[theme()]


def stylesheet(name: str = "dark") -> str:
    """Fonts, the token block for one theme, the shared styles, and (light only) the widget overrides, as one <style> tag."""
    palette = PALETTES[name]
    variables = "\n".join(f"  --{k.replace('_', '-')}: {v};" for k, v in palette.items())
    fonts = "\n".join(f"  --font-{k}: {v};" for k, v in FONTS.items())
    css = (_HERE / "styles.css").read_text(encoding="utf-8")
    if name == "light":
        css += "\n" + (_HERE / "light_widgets.css").read_text(encoding="utf-8")
    return f"<style>\n@import url('{FONT_URL}');\n:root {{\n{variables}\n{fonts}\n}}\n{css}\n</style>"
