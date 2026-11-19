# References (ALL UNVERIFIED)

**Status of every entry below: UNVERIFIED.** The details come from what is stored in this repository (`docs/DATA_REPORT.md` section 1 and Limitations item 4, `docs/DECISIONS.md` D11, `CLAUDE.md`).
They were written from memory when the data was prepared and nobody has checked them against the source. This file adds no author names, titles, page numbers or DOIs beyond what is stored;
where a detail is not stored it says so. A person must check each entry before it appears in a report or slide (column "How to check"), then fill in the last column.

| # | As stored in the repo | What we use it for (the claim it supports) | Where it is used | How to check | Verified by / date |
|---|---|---|---|---|---|
| 1 | I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", *Proc. 4th International Conference on Information Systems Security and Privacy (ICISSP)*, 2018. | The source and description of the dataset CIC-IDS2017 (original UNB labelled flows with IP addresses and timestamps, 8 CSV files from 3 to 7 July 2017, Monday without attacks). The only claim made from it is "this is the dataset we used and who published it". | `docs/DATA_REPORT.md` section 1; `docs/FACT_SHEET.md` references; `CLAUDE.md`; `src/evicf/factdocs.py` | Check the exact reference (pages, DOI) on the UNB CIC dataset page and in the ICISSP 2018 proceedings. `CLAUDE.md` already says to verify it on the UNB CIC page. | ____ |
| 2 | "Engelen et al., IEEE S&P Workshops 2021" (stored as a name, a year and a venue only; **no title is stored**). | Support for the statement that published work reports flow-construction and labelling errors in CIC-IDS2017, so that a "pure" window can be wrongly pure and flow labels are used as given. | `docs/DATA_REPORT.md` Limitations item 4; `docs/DECISIONS.md` D11; `docs/FACT_SHEET.md` references | Find the paper, confirm that it reports errors in CIC-IDS2017, and fill in the full authors, title, venue and year. Check that the venue and year stored here are right. | ____ |
| 3 | "Lanvin et al., CRiSIS 2022" (stored as a name, a year and a venue only; **no title is stored**). | Same claim as entry 2 (errors in CIC-IDS2017 flow extraction and labelling). | `docs/DATA_REPORT.md` Limitations item 4; `docs/DECISIONS.md` D11; `docs/FACT_SHEET.md` references | As for entry 2. | ____ |

## Rules for using these references

- Do not cite entries 2 and 3 until a person has found the papers and checked what they say. The repo only claims that the two papers "discuss errors in this dataset".
- Do not add a novelty claim from any reference. No literature search has been done (`CLAUDE.md`: "Do not claim novelty is verified").
- The two project documents that mention the references (`docs/DATA_REPORT.md`, `docs/DECISIONS.md` D11) say the same thing: unverified, from memory.
- Other background (Gemini model name, prices) is also unverified; see `docs/COST_ESTIMATE.md` and `docs/CLAIMS.md`.
