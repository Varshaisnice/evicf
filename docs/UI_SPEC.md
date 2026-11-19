# UI specification (pointer)

The demo application is specified in **[`EviCF_UI_Demo_Specification.pdf`](EviCF_UI_Demo_Specification.pdf)** (document EVICF-UI-001):
screens, requirements (FR-/NFR-), wireframe, theme, change protocol, acceptance criteria, schedule.

**Current version:** v1.1 (30 October 2026) is [`EviCF_UI_Demo_Specification_v1.1.pdf`](EviCF_UI_Demo_Specification_v1.1.pdf); the file named above is the older v1.0. What has changed since v1.1 (final data, new files, labels, claims the UI must not make) is listed in [`UI_SPEC_DELTA.md`](UI_SPEC_DELTA.md).

Do not duplicate it here. Two related sources of truth:

- **The data contract** (what `run_case` returns, the event types, `site_data.json`): [`INTERFACE_SPEC.md`](INTERFACE_SPEC.md).
  Where the PDF's section 7 and `INTERFACE_SPEC.md` differ, `INTERFACE_SPEC.md` wins (the differences are additive fields, listed at
  the end of the Part 4 summary and in `INTERFACE_SPEC.md`).
- **Decisions and wording rules**: [`DECISIONS.md`](DECISIONS.md). Reading contract C1 (a visible `[]` is evidence of absence; a
  missing key is unknown and can be requested) and the honesty rules apply to every screen.

Setup and the day-by-day plan for the UI owner: [`HANDOFF.md`](HANDOFF.md).
