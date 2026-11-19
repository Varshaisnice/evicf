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

Context. The context holds records about the environment: device_roles, approved_changes, scheduled_jobs, access_policy and some
unrelated notes. Hosts are named by role keys: src_host (the host that originates the events), dst_host (the host that receives
them), other_host_1 / other_host_2 (hosts that do not appear in the events).

READING CONTRACT (important):
- A visible empty list [] means the record system was checked and holds nothing: that is EVIDENCE OF ABSENCE.
- A record type that is MISSING from the context (it is listed in record_types_available but not shown) was NOT PROVIDED: it is
  UNKNOWN, and you may request it. Never treat a missing record type as empty, and never treat an empty list as unknown.
- An authorisation record covers the activity only if ALL of these hold: it names src_host as the actor and dst_host as the target,
  its required role matches the role src_host really has (device_roles), every destination port in the events is in its ports, and
  its time window contains every event time. A record about another host, another role, other ports or another time window does
  not authorise this activity, even if it says "approved" or "authorized".
