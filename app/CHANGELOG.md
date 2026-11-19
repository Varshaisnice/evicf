# UI changelog

One line per change: date, who, type (A copy, B style, C component or screen, D contract, E scientific), what changed, why.

| Date | Who | Type | What changed | Why |
|---|---|---|---|---|
| 2026-11-07 | Claude Code | C | First build of the demo app: seven screens, adapter, data loader, content files, theme, smoke tests. | Spec EVICF-UI-001 v1.2. |
| 2026-11-07 | Claude Code | C | `requirements-ui.txt` pins streamlit 1.67.0, altair 6.3.0, pyyaml 6.0.3. `.gitignore` adds `.venv-ui/`. | Spec 6.1 asks for an exact version; the old `.venv` points at a Python that is not on this laptop. |
| 2026-11-07 | Claude Code | C | Live is cache-only unless "Allow paid API calls" is ticked (guard backend in `pipeline_adapter.py`). | `.env` holds a real key, so a misclick must not spend money (spec 11.2). |
| 2026-11-07 | Claude Code | C | Replay waits for Run (`FEATURES["replay_autoload"] = False`) instead of loading on every control change. | Demo script 1:30 to 2:00: the audience sees the damage, then the trace, then the verdict. Set it to True for the literal spec 5.1 behaviour. |
| 2026-11-07 | Claude Code | B | BENIGN icon is a circle, not a tick. | A tick next to a verdict reads as "correct" before the reveal. |
| 2026-11-07 | Claude Code | A | Post-hoc blocks show the exact FR-14 wording from `ui.yaml`, not `posthoc_twin_cf.label`. | That one data label reads "post-hoc, defined after the main results". |
| 2026-11-07 | Claude Code | A | `docs/ARCHITECTURE.md`: `app/main.py` row PLANNED to BUILT, via `scripts/make_fact_sheet.py`. | Generated block; a project test requires it to match the files. |
| 2026-11-10 | Claude Code | B | Cyberpunk theme: dark by default (neon purple and green on near-black), light/dark toggle in the sidebar, Chakra Petch / IBM Plex Sans / JetBrains Mono, hover glows, trace rows slide in, verdict reveal animation (all off under reduced motion). | Requested by Varsha. Chart colours re-checked with the palette validator for both themes. |
| 2026-11-10 | Claude Code | C | Tables are themed HTML (`components/table.py`) instead of `st.dataframe`; chart legends are clickable to pick out one system; Overview pipeline stages link into the Pipeline explorer. | `st.dataframe` draws on a canvas that cannot follow the light/dark toggle. |
