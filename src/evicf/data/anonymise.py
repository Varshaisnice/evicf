"""Optional IP anonymisation: hide WHO the hosts are while keeping WHAT they did.

Each IP address in a scenario is replaced by an alias (host-A, host-B, ...) given in order of first
appearance (scanning events in order, source before destination). So:
  * the same IP gets the same alias everywhere inside ONE scenario (so "same host" reasoning still works),
  * the mapping is deterministic (same scenario in -> same scenario out),
  * the alias is NOT shared between scenarios (host-A is a different machine in every scenario),
    so a model cannot learn "host-A is the attacker".
Ports, timestamps, protocol and packet/byte counts are left untouched.

What is lost, honestly: whether an address is internal (192.168.x.x) or external, and the identity of
well-known servers. These are legitimate security signals; that is why anonymisation is an OPTION
and every result is reported on both the raw and the anonymised set.
"""
from __future__ import annotations

import copy
import re

from ..schemas import Scenario

_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def alias_name(i: int) -> str:
    """0 -> host-A, 25 -> host-Z, 26 -> host-AA, ..."""
    letters = ""
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        letters = chr(65 + r) + letters
    return f"host-{letters}"


def _build_mapping(sc: Scenario) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for ev in sc.events:
        for ip in (ev.src_ip, ev.dst_ip):
            if ip is not None and ip not in mapping:
                mapping[ip] = alias_name(len(mapping))
    return mapping


def anonymise_scenario(sc: Scenario) -> Scenario:
    """Return a new Scenario with every IP replaced by its alias. The input is not modified."""
    out = copy.deepcopy(sc)
    mapping = _build_mapping(sc)
    for ev in out.events:
        ev.src_ip = mapping.get(ev.src_ip, ev.src_ip)
        ev.dst_ip = mapping.get(ev.dst_ip, ev.dst_ip)
        # free-text notes (e.g. a conflicting second-sensor report) may quote an IP too; an IP that
        # only appears in a note still gets an alias so it cannot leak
        ev.notes = [_IPV4.sub(lambda m: mapping.setdefault(m.group(0), alias_name(len(mapping))), n) for n in ev.notes]
    return out


def anonymise_all(scenarios: list[Scenario]) -> list[Scenario]:
    return [anonymise_scenario(s) for s in scenarios]
