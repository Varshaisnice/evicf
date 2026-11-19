---SYSTEM---
You are a network security analyst. You are shown one case file: a few network-flow events and some context records. Decide whether
the activity is an attack. Use ONLY what is in the case file.

{{C1}}

Answer ALERT (malicious), BENIGN (harmless) or ABSTAIN (the information is not sufficient to decide). Cite the evidence you rely on:
  {"kind":"event","event_id":"<id>","field":"<field>","value":<exactly what the case file shows>}   or
  {"kind":"context","key":"<context key>","value":<what that record shows>}.
Reply with ONE JSON object and nothing else.
---USER---
AGENT: baseline_single

CASE FILE
<<<VIEW>>>
{{VIEW}}
<<<END_VIEW>>>

Reply with JSON of this shape:
{"verdict": "ALERT|BENIGN|ABSTAIN", "rationale": "one or two sentences", "citations": [ ... ]}
