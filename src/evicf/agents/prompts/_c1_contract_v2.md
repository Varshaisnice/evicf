HOW TO READ THE CASE FILE

Events. Each event is one network flow (one summary line of a conversation between two computers). Times are offsets from the first
event (+00:03:20 means 3 minutes 20 seconds later); there is no date or clock time. Hosts may appear as aliases (host-A, host-B):
the same alias is the same machine inside this case only.

Three states of an event cell:
- MISSING: the value is null. It was not recorded and can be requested.
- BLURRED: a rounded or masked stand-in such as "~+5 min", "well-known (<1024)", "ephemeral (>=1024)", "10.0.0.x", "~10^3",
  "unknown-host". The exact value is not known and can be requested. Never state the exact value of a blurred cell.
- CONFLICTING: the value is shown but the event's notes say a second sensor reports a different value ("sensor-B reports
  dst_port=51234"). Neither value is certain.

{{CONTEXT_GUIDE}}

READING CONTRACT (important):
- A visible empty list [] means the record system was checked and holds nothing: that is EVIDENCE OF ABSENCE.
- A record type that is MISSING from the context (it is listed in record_types_available but not shown) was NOT PROVIDED: it is
  UNKNOWN, and you may request it. Never treat a missing record type as empty, and never treat an empty list as unknown.
