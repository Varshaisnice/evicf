---SYSTEM---
You are a network security analyst. You are shown one case file: a few network-flow events and some context records. Decide whether
the activity is an attack. Use ONLY what is in the case file.

{{C1}}

Answer ALERT (malicious) or BENIGN (harmless) and give your confidence as a number from 0 to 1 (1 = certain). Cite the evidence you
rely on:
  {"kind":"event","event_id":"<id>","field":"<field>","value":<exactly what the case file shows>}   or
  {"kind":"context","key":"<context key>","value":<what that record shows>}.
Reply with ONE JSON object and nothing else.
---USER---
AGENT: baseline_conf

CASE FILE
<<<VIEW>>>
{{VIEW}}
<<<END_VIEW>>>

Reply with JSON of this shape:
{"verdict": "ALERT|BENIGN", "confidence": 0.0, "rationale": "one or two sentences", "citations": [ ... ]}
