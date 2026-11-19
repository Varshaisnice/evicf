"""Synthetic TWIN scenarios: identical events, different context, opposite truth.

WHY: real CIC-IDS2017 is easy to solve with shortcuts (destination port alone scores F1 ~0.87). Here the traffic
itself can never decide the verdict: each case has a twin with the SAME events but different context, and the
truth depends only on whether the context authorises the activity. That is what makes counterfactual
("what if the approval covered a different host?") and evidence-sufficiency reasoning meaningful.

HOW (all deterministic, seeded CODE; no LLM is used, so there is no circularity and no cost):
  1. Take a REAL window of CIC flows that looks like the activity (e.g. a real PortScan window).
  2. Write a context in which an authorisation (approval / scheduled job / access policy) covers the activity
     -> the BENIGN twin.
  3. Break exactly ONE factor of that authorisation (missing, other host, wrong time window, wrong port scope,
     wrong role) -> the ALERT twin. Both twins keep the word "approved"/"authorized" in most factors, so a
     keyword rule cannot win.
  4. Add 2-3 irrelevant distractor entries (identical in both twins); they must never change the verdict.

Context refers to hosts by ROLE KEYS ("src_host", "dst_host", "other_host_1"), never by IP, so anonymising the
IPs cannot break it. `oracle_decision` is an independent, plain-code judge used by the tests to prove that the
truth really is determined by the context.
"""
from __future__ import annotations

import copy
import json
import random
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd

from ..cells import usable_int
from ..schemas import Event, Scenario, parse_offset, to_relative_time
from .anonymise import anonymise_scenario
from .loader import Windows, _row_to_event

AUTH_KEYS = ("approved_changes", "scheduled_jobs", "access_policy")
RECORD_TYPES = ("device_roles",) + AUTH_KEYS  # what the (simulated) environment can be asked for
FACTORS = (
    "authorization_missing", "authorization_other_host", "authorization_window",
    "authorization_scope", "role_mismatch",
)
OTHER_PORTS = (22, 25, 53, 80, 123, 143, 443, 445, 3306, 8080, 8443)  # last-resort filler for port-scope lists
# Filler ports that make sense for each template (so a "configuration polling" policy does not also allow MySQL).
EXTRA_PORTS = {
    "authorized_scan": (22, 80, 443, 3389, 8080),
    "scheduled_backup": (21, 22, 445, 873, 2049),
    "approved_load_test": (80, 443, 8080, 8443),
    "authorized_integration": (80, 443, 8080, 8443, 53),
    "config_polling_jump_host": (22, 161, 443, 830),
}


@dataclass(frozen=True)
class TemplateSpec:
    name: str  # the BENIGN reading, e.g. "authorized_scan"
    malicious_kind: str  # the ALERT reading, stored as attack_family on the malicious twin
    auth_key: str  # which context key holds the authorisation
    factors: tuple[str, ...]  # the 4 counterfactual factors used for this template
    wrong_host_field: str  # which side of the authorisation points at the wrong host: source_host | target_host
    src_roles: tuple[str, ...]
    dst_roles: tuple[str, ...]
    wrong_src_roles: tuple[str, ...]
    summaries: tuple[str, ...]  # wording of the authorisation entry; {src} {dst} {svc} are filled in


_WRONG_ROLES = ("student lab workstation", "guest laptop", "network printer", "temperature sensor", "badge reader")

TEMPLATES: dict[str, TemplateSpec] = {
    "authorized_scan": TemplateSpec(
        "authorized_scan", "rogue_port_scan", "approved_changes",
        ("authorization_missing", "authorization_other_host", "authorization_window", "authorization_scope"),
        "target_host",
        ("vulnerability scanner", "security scanning appliance", "network assessment scanner"),
        ("internal web server", "application server", "file server", "database server"),
        _WRONG_ROLES,
        ("Authorized quarterly vulnerability assessment of the {dst}",
         "Approved internal security scan of the {dst}, ports as listed",
         "Scheduled compliance port scan of the {dst}"),
    ),
    "scheduled_backup": TemplateSpec(
        "scheduled_backup", "credential_brute_force", "scheduled_jobs",
        ("authorization_missing", "authorization_other_host", "authorization_window", "role_mismatch"),
        "source_host",
        ("backup server", "backup appliance", "nightly backup host"),
        ("file server", "archive server", "storage node"),
        _WRONG_ROLES,
        ("Nightly {svc} backup transfer to the {dst}", "Scheduled archive sync over {svc} to the {dst}",
         "Automated {svc} backup job targeting the {dst}"),
    ),
    "approved_load_test": TemplateSpec(
        "approved_load_test", "http_flood", "approved_changes",
        ("authorization_missing", "authorization_other_host", "authorization_window", "authorization_scope"),
        "target_host",
        ("load-test generator", "performance test host", "QA load injector"),
        ("staging web server", "test web server", "pre-production web server"),
        _WRONG_ROLES,
        ("Approved load test of the {dst} ahead of release", "Authorized performance test against the {dst}",
         "Capacity test of the {dst} inside the change window"),
    ),
    "authorized_integration": TemplateSpec(
        "authorized_integration", "c2_beaconing", "approved_changes",
        ("authorization_missing", "authorization_other_host", "authorization_scope", "role_mismatch"),
        "target_host",
        ("integration gateway", "vendor update relay", "IoT firmware relay"),
        ("partner API endpoint", "vendor update server", "data feed service"),
        ("database server", "domain controller", "student lab workstation", "guest laptop"),
        ("Newly authorized integration between the {src} and the {dst}",
         "Approved update channel from the {src} to the {dst}",
         "Authorized data feed between the {src} and the {dst}"),
    ),
    # The real events behind this template are bursts of short SSH connections (real SSH-Patator windows; benign
    # SSH windows are almost absent in CIC-IDS2017). So the benign story is an AUTOMATED tool polling servers over
    # SSH from the jump host, which matches that wire pattern. The alert twin is a role violation (or a missing /
    # wrong-host / out-of-window authorisation): some other device opening SSH sessions.
    "config_polling_jump_host": TemplateSpec(
        "config_polling_jump_host", "role_violation_ssh", "access_policy",
        ("authorization_missing", "authorization_other_host", "authorization_window", "role_mismatch"),
        "source_host",
        ("configuration-management jump host", "automation jump host", "config-sync bastion host"),
        ("database server", "application server", "core switch"),
        ("network printer", "environmental sensor", "guest laptop", "badge reader"),
        ("Automated configuration polling of the {dst} over {svc} is allowed only from the {src}",
         "The {src} may poll the {dst} over {svc} on a schedule to collect its configuration",
         "Scheduled {svc} configuration checks of the {dst} must originate on the {src}"),
    ),
}

ROLE_DESCRIPTIONS = {
    "vulnerability scanner": "Scans internal servers on a fixed schedule from the security network.",
    "security scanning appliance": "Dedicated appliance that audits servers for missing patches.",
    "network assessment scanner": "Runs assessments of internal services for the security team.",
    "backup server": "Copies file shares to long-term storage every night.",
    "backup appliance": "Appliance that pulls nightly backups from servers.",
    "nightly backup host": "Host that runs the nightly backup jobs.",
    "load-test generator": "Generates test traffic against staging systems before releases.",
    "performance test host": "Used by engineers to measure how much load a service can take.",
    "QA load injector": "Injects test traffic into staging systems for the QA team.",
    "integration gateway": "Exchanges data with approved partner systems.",
    "vendor update relay": "Fetches updates from vendor servers for internal devices.",
    "IoT firmware relay": "Distributes firmware to building devices.",
    "configuration-management jump host": "Jump host that runs the automated configuration-management tool, which polls managed servers over SSH on a schedule.",
    "automation jump host": "Jump host from which the automation controller polls servers over SSH to collect their configuration.",
    "config-sync bastion host": "Bastion host whose scheduled sync agent logs in over SSH to fetch configuration from servers.",
    "student lab workstation": "Shared desktop used by students in the computer lab.",
    "guest laptop": "Visitor device on the guest network.",
    "network printer": "Prints documents for the finance office.",
    "temperature sensor": "Reports room temperature every minute.",
    "badge reader": "Opens the server-room door when a badge is presented.",
    "environmental sensor": "Reports humidity and temperature of the server room.",
    "database server": "Holds production databases.",
    "domain controller": "Handles logins for the corporate domain.",
    "internal web server": "Serves internal web applications.",
    "application server": "Runs business applications.",
    "file server": "Stores shared documents.",
    "archive server": "Keeps long-term copies of documents.",
    "storage node": "Provides bulk storage for backups.",
    "staging web server": "Test copy of the production web site.",
    "test web server": "Web server used by developers for testing.",
    "pre-production web server": "Final check environment before production.",
    "partner API endpoint": "External API of a business partner.",
    "vendor update server": "External server that publishes vendor updates.",
    "data feed service": "External service that supplies a data feed.",
    "core switch": "Main network switch of the building.",
    "monitoring server": "Collects health metrics from servers.",
    "office workstation": "Desktop used by office staff.",
    "mail relay": "Forwards outgoing email.",
    "DNS resolver": "Answers name lookups for the network.",
}
OTHER_ROLES = ("monitoring server", "office workstation", "mail relay", "DNS resolver")

# Irrelevant distractors: each returns (key, value). None of them may change the verdict.
# Two of them deliberately contain the words "approved" / "authorized", so keyword rules stay confused.


def _d_maintenance(rng):
    return "maintenance_notices", [rng.choice((
        "Switch firmware upgrade planned for other_host_2 next week",
        "Rack cleaning scheduled in the server room on Friday",
        "UPS battery test planned for other_host_2 next month"))]


def _d_unrelated_approvals(rng):
    return "unrelated_approvals", [{
        "ticket": f"CHG-{rng.randint(10000, 99999)}", "status": "approved",
        "summary": rng.choice((
            "Replace toner monitoring agent on other_host_2",
            "Update print queue driver on other_host_2",
            "Rotate log files on other_host_2")),
    }]


def _d_inventory(rng):
    return "asset_inventory_note", {"dst_host": {"last_patched_days_ago": rng.randint(2, 40), "owner_team": f"team-{rng.randint(1, 9)}"}}


def _d_contacts(rng):
    return "contact_directory", {"security_oncall": f"team-{rng.randint(1, 9)}", "escalation": rng.choice(("24x7", "business hours"))}


def _d_baseline(rng):
    return "traffic_baseline_note", f"src_host normally produces {rng.randint(10, 60)} flows per hour"


def _d_compliance(rng):
    return "compliance_notes", [rng.choice((
        "Annual policy review completed; authorized exceptions are tracked in the change system",
        "Access reviews are performed quarterly by the security team"))]


def _d_ticket_history(rng):
    return "recent_tickets", [f"INC-{rng.randint(10000, 99999)} closed: {rng.choice(('disk space', 'certificate renewal', 'NTP drift'))} on other_host_2"]


def _d_vendor_status(rng):
    return "vendor_status_page", rng.choice(("all vendor services operational", "vendor reports a scheduled maintenance next week"))


DISTRACTORS = (_d_maintenance, _d_unrelated_approvals, _d_inventory, _d_contacts, _d_baseline,
               _d_compliance, _d_ticket_history, _d_vendor_status)

HOST_KEYS = {
    "src_host": "the host that originates the events in this scenario",
    "dst_host": "the host that receives the events in this scenario",
    "other_host_1": "a different host that does not appear in these events",
    "other_host_2": "another unrelated host that does not appear in these events",
}


# ---------------------------------------------------------------------------------------------------------
# building one twin pair
# ---------------------------------------------------------------------------------------------------------
SERVICE_NAMES = {21: "FTP", 22: "SSH"}
ID_FIELD = {"approved_changes": "ticket", "scheduled_jobs": "job_id", "access_policy": "rule_id"}
ID_PREFIX = {"approved_changes": "CHG", "scheduled_jobs": "JOB", "access_policy": "POL"}
STATUS = {"approved_changes": "approved", "scheduled_jobs": "active", "access_policy": "active"}
INTERNAL_DST_FALLBACK = ("application server", "internal web server")


def _is_private(ip: str) -> bool:
    import ipaddress

    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _jitter(events: list[Event], rng: random.Random) -> list[Event]:
    """Small (+-3%) random change of counts/bytes/durations. Identical for both twins of a pair."""
    out = copy.deepcopy(events)
    for e in out:
        for f in ("duration_us", "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes"):
            v = getattr(e, f)
            if v is not None:
                setattr(e, f, max(0, round(v * (1 + rng.uniform(-0.03, 0.03)))))
    return out


def _fresh_ports(exclude: set[int], n: int, rng: random.Random, preferred: tuple[int, ...] = ()) -> list[int]:
    pool = [p for p in preferred if p not in exclude]
    rng.shuffle(pool)
    rest = [p for p in OTHER_PORTS if p not in exclude and p not in pool]
    rng.shuffle(rest)
    pool += rest
    out = pool[:n]
    while len(out) < n:
        p = rng.randint(2000, 9000)
        if p not in exclude and p not in out:
            out.append(p)
    return out


NICE_PORT_LIMITS = (1023, 10000, 20000, 49151, 65535)


def _port_scopes(used: list[int], rng: random.Random, preferred: tuple[int, ...] = ()) -> tuple[list, list]:
    """(scope that covers every used port, scope that misses at least one). Both always have the same SHAPE.

    Many distinct ports (a scan, a beacon with ephemeral ports): authorisations name a RANGE, e.g. ["1-20000"]
    versus ["1-1023"]. Few ports (brute force, a flood): a short LIST of ports; the wrong list drops r of the used
    ports and adds r filler ports, so both lists have the same length.
    """
    if len(used) >= 5:
        hi_ok = min(h for h in NICE_PORT_LIMITS if h >= max(used))
        lower = [h for h in NICE_PORT_LIMITS if h < max(used)]
        return [f"1-{hi_ok}"], ([f"1-{lower[-1]}"] if lower else [f"{min(used) + 1}-65535"])
    candidates = [p for p in preferred if p not in used] or [p for p in OTHER_PORTS if p not in used]
    extras = rng.sample(candidates, min(rng.choice((0, 1, 2, 3)), len(candidates)))
    ok = sorted(set(used) | set(extras))
    r = rng.randint(1, max(1, len(used) // 2))
    dropped = set(rng.sample(used, min(r, len(used))))
    bad = sorted((set(ok) - dropped) | set(_fresh_ports(set(ok) | dropped, len(dropped), rng, preferred)))
    return ok, bad


def port_covered(port: int, spec: list) -> bool:
    """Is `port` inside a scope made of ints and 'lo-hi' range strings?"""
    for p in spec:
        if isinstance(p, int):
            if p == port:
                return True
        else:
            lo, hi = (int(x) for x in str(p).split("-"))
            if lo <= port <= hi:
                return True
    return False


def _benign_window(last_s: int, rng: random.Random) -> tuple[int, int]:
    return -rng.choice((5, 10, 15, 30)) * 60, last_s + rng.choice((10, 15, 30, 45, 60)) * 60


def _window_not_covering(start: int, end: int, last_s: int, rng: random.Random) -> tuple[int, int]:
    """Same length as the covering window, but it misses at least one event (expired / later / ends midway)."""
    length = end - start
    gap = rng.choice((5, 10, 30, 60, 120)) * 60
    if last_s >= 60 and rng.random() < 0.3:  # ends in the middle of the events
        new_start = last_s // 2 - length
        return new_start, new_start + length
    if rng.random() < 0.5:  # already expired before the first event
        return -gap - length, -gap
    return last_s + gap, last_s + gap + length  # not yet started


def _fmt(s: int) -> str:
    from ..schemas import format_offset

    return format_offset(s)


def _pick_distractors(rng: random.Random) -> dict[str, Any]:
    chosen = rng.sample(DISTRACTORS, rng.choice((2, 3)))
    return dict(fn(rng) for fn in chosen)


def build_pair(
    spec: TemplateSpec, factor: str, window_events: list[Event], rng: random.Random
) -> tuple[Scenario, Scenario]:
    """Return (benign twin, alert twin). Events are identical; the contexts differ in exactly `factor`."""
    if factor not in spec.factors:
        raise ValueError(f"{spec.name} does not use factor {factor}")
    events = _jitter(window_events, rng)
    rel = to_relative_time(Scenario("tmp", events, "benign")).events
    last_s = max(parse_offset(e.timestamp) for e in rel)
    used = sorted({int(e.dst_port) for e in events if e.dst_port is not None})
    dst_ip = Counter(e.dst_ip for e in events).most_common(1)[0][0]

    src_role = rng.choice(spec.src_roles)
    dst_choices = INTERNAL_DST_FALLBACK if (spec.name == "authorized_integration" and _is_private(dst_ip)) else spec.dst_roles
    dst_role = rng.choice(dst_choices)
    wrong_role = rng.choice([r for r in spec.wrong_src_roles if r != src_role])
    other_roles = rng.sample(OTHER_ROLES, 2)
    svc = SERVICE_NAMES.get(used[0], "network") if len(used) == 1 else "network"
    summary = rng.choice(spec.summaries).format(src=src_role, dst=dst_role, svc=svc)

    ports_ok, ports_bad = _port_scopes(used, rng, EXTRA_PORTS[spec.name])
    win_ok = _benign_window(last_s, rng)
    win_bad = _window_not_covering(*win_ok, last_s, rng)

    def entry(ports=ports_ok, win=win_ok, source="src_host", target="dst_host"):
        return {
            ID_FIELD[spec.auth_key]: f"{ID_PREFIX[spec.auth_key]}-{rng_ids}",
            "status": STATUS[spec.auth_key],
            "summary": summary,
            "source_host": source,
            "required_source_role": src_role,
            "target_host": target,
            "ports": ports,
            "window": {"start": _fmt(win[0]), "end": _fmt(win[1])},
        }

    rng_ids = rng.randint(100, 99999)

    def roles(src):
        d = lambda r: {"device_role": r, "role_description": ROLE_DESCRIPTIONS[r]}  # noqa: E731
        return {"src_host": d(src), "dst_host": d(dst_role), "other_host_1": d(other_roles[0]), "other_host_2": d(other_roles[1])}

    ctx_ok: dict[str, Any] = {
        "host_keys": HOST_KEYS,
        "record_types_available": list(RECORD_TYPES),
        "device_roles": roles(src_role),
        **{k: [] for k in AUTH_KEYS},
    }
    ctx_ok[spec.auth_key] = [entry()]
    ctx_bad = copy.deepcopy(ctx_ok)
    decisive = [spec.auth_key]
    if factor == "authorization_missing":
        ctx_bad[spec.auth_key] = []
    elif factor == "authorization_other_host":
        ctx_bad[spec.auth_key] = [entry(**{"source" if spec.wrong_host_field == "source_host" else "target": "other_host_1"})]
    elif factor == "authorization_window":
        ctx_bad[spec.auth_key] = [entry(win=win_bad)]
    elif factor == "authorization_scope":
        ctx_bad[spec.auth_key] = [entry(ports=ports_bad)]
    elif factor == "role_mismatch":
        ctx_bad["device_roles"] = roles(wrong_role)
        decisive = ["device_roles"]

    distractors = _pick_distractors(rng)
    for ctx in (ctx_ok, ctx_bad):
        ctx.update(copy.deepcopy(distractors))
    order = list(ctx_ok)
    rng.shuffle(order)  # same key order in both twins, so position is not a tell
    ctx_ok = {k: ctx_ok[k] for k in order}
    ctx_bad = {k: ctx_bad[k] for k in order}

    def scenario(ctx, expected):
        return Scenario(
            scenario_id="", events=copy.deepcopy(events), label="benign" if expected == "BENIGN" else "malicious",
            attack_family=None if expected == "BENIGN" else spec.malicious_kind, context=ctx, source="synthetic",
            template=spec.name, expected_decision=expected, decisive_context_keys=list(decisive),
            irrelevant_context_keys=list(distractors), differs_in=factor,
        )

    return scenario(ctx_ok, "BENIGN"), scenario(ctx_bad, "ALERT")


# ---------------------------------------------------------------------------------------------------------
# the independent judge, the "withheld" variant and the exact agent text
# ---------------------------------------------------------------------------------------------------------
def authorization_level(scn: Scenario) -> int:
    """How far the BEST authorisation entry gets through the checks (0..5). 5 = fully authorised.

    0 no entry at all | 1 an active/approved entry exists | 2 it names src_host as actor and dst_host as target
    3 ... and requires the role src_host really has | 4 ... and lists every destination port seen
    5 ... and its time window contains every event.
    Only entries under approved_changes / scheduled_jobs / access_policy count; the distractors are ignored.
    Levels 1-4 are what a "shallow" reader would check; the shortcut audit uses them as baselines.
    """
    scn = to_relative_time(scn)
    secs = [parse_offset(e.timestamp) for e in scn.events]
    time_known = all(s is not None for s in secs)  # a missing or blurred timestamp means the window cannot be checked
    port_values = [usable_int(e.dst_port) for e in scn.events]
    ports_known = all(p is not None for p in port_values)  # same for a missing or blurred destination port
    ports = {p for p in port_values if p is not None}
    role = scn.context.get("device_roles", {}).get("src_host", {}).get("device_role")  # None if withheld
    best = 0
    for key in AUTH_KEYS:
        for a in scn.context.get(key, []):
            if a["status"] not in ("approved", "active"):
                continue
            level = 1
            if a["source_host"] == "src_host" and a["target_host"] == "dst_host":
                level = 2
                if role is not None and a["required_source_role"] == role:
                    level = 3
                    if ports_known and all(port_covered(p, a["ports"]) for p in ports):
                        level = 4
                        if time_known and parse_offset(a["window"]["start"]) <= min(secs) and parse_offset(a["window"]["end"]) >= max(secs):
                            level = 5
            best = max(best, level)
    return best


def oracle_decision(scn: Scenario) -> str:
    """Plain-code verdict from events + context only: BENIGN iff some authorisation covers the activity fully.

    Needs the FULL context (with the withheld variant it would wrongly say ALERT: device_roles or the entry is
    simply not visible). Used by the tests to prove the truth is determined by the context.
    """
    return "BENIGN" if authorization_level(scn) == 5 else "ALERT"


def withhold_decisive_context(scn: Scenario) -> Scenario:
    """Variant whose decisive context key is hidden from the visible view.

    The key is still retrievable with EvidenceStore.request_context (the store keeps the full scenario). The
    constant `record_types_available` list stays visible, so an agent can notice which record type is missing.
    Correct behaviour for this variant: ABSTAIN, then request exactly `scn.decisive_context_keys`.
    """
    out = copy.deepcopy(scn)
    out.context = {k: v for k, v in out.context.items() if k not in scn.decisive_context_keys}
    return out


def render_view(scn: Scenario, condition: str = "raw", withhold: bool = False) -> str:
    """The exact text an agent would be shown (built from agent_view, so no ground truth can appear).

    condition "raw" shows real IPs, "anon" shows host-A / host-B ...; `withhold` hides the decisive context key.
    """
    if condition not in ("raw", "anon"):
        raise ValueError("condition must be 'raw' or 'anon'")
    s = to_relative_time(scn)
    if withhold:
        s = withhold_decisive_context(s)
    if condition == "anon":
        s = anonymise_scenario(s)
    view = s.agent_view()
    cols = ("timestamp", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "duration_us",
            "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes")
    head = ("time", "src", "sport", "dst", "dport", "proto", "dur_us", "fwd_pk", "bwd_pk", "fwd_by", "bwd_by")
    rows = [[("?" if e[c] is None else str(e[c])) for c in cols] for e in view["events"]]
    width = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(head)]
    line = lambda cells: "  ".join(c.ljust(w) for c, w in zip(cells, width)).rstrip()  # noqa: E731
    out = [f"SCENARIO {view['scenario_id']}", "", "CONTEXT:", json.dumps(view["context"], indent=2), "",
           "EVENTS (time = offset from the first event):", line(head)]
    for r, e in zip(rows, view["events"]):
        out.append(line(r) + (("   notes: " + "; ".join(e["notes"])) if e["notes"] else ""))
    return "\n".join(out)


# ---------------------------------------------------------------------------------------------------------
# choosing real windows and building the whole set
# ---------------------------------------------------------------------------------------------------------
DOS_FAMILIES = ("DoS Hulk", "DoS GoldenEye", "DoS slowloris", "DoS Slowhttptest")
DECISIVE_EVENT_FIELDS = {"authorization_window": "timestamp", "authorization_scope": "dst_port"}
TEMPLATE_ORDER = ("authorized_scan", "scheduled_backup", "approved_load_test", "authorized_integration", "config_polling_jump_host")


def _candidate_pools(flows: pd.DataFrame, wins: Windows, span: np.ndarray, exclude: set[int]) -> dict[str, list[int]]:
    ok = (span <= 60) & ~np.isin(np.arange(len(span)), list(exclude))
    pure = wins.n_attack == wins.window
    fam = wins.family
    dst = flows["dst_ip"].astype(str).to_numpy()
    share = np.array([Counter(dst[r]).most_common(1)[0][1] / wins.window for r in wins.rows])
    ids = lambda m: np.flatnonzero(m & ok).tolist()  # noqa: E731
    return {
        "authorized_scan": ids(pure & (fam == "PortScan")),
        "scheduled_backup": ids(pure & np.isin(fam, ("FTP-Patator", "SSH-Patator"))),
        "approved_load_test": ids(pure & np.isin(fam, DOS_FAMILIES)),
        "authorized_integration": ids((fam == "Bot") & (wins.n_attack >= 6) & (share >= 0.75)),
        "config_polling_jump_host": ids(pure & (fam == "SSH-Patator")),
    }


def build_synthetic(
    flows: pd.DataFrame, wins: Windows, exclude_windows: set[int], seed: int = 42,
    pairs_per_cell: int = 5, dev_fraction: float = 0.3, week1_pairs: int = 30,
) -> tuple[list[Scenario], pd.DataFrame, dict]:
    """Build every twin pair, split by PAIR (both twins in the same split), return scenarios + manifest + info.

    `week1_pairs` test pairs (default 30 = 60 scenarios) are flagged `week1` in the manifest: the subset used for
    the first final run. It is drawn by seed, stratified by template and factor, with both twins always together.
    The full test split stays available for later runs.
    """
    from .protocol import window_span_minutes

    span = window_span_minutes(flows, wins)
    pools = _candidate_pools(flows, wins, span, exclude_windows)
    taken: set[int] = set()
    pairs: list[dict] = []
    info: dict = {"pool_sizes": {t: len(p) for t, p in pools.items()}}
    for t in TEMPLATE_ORDER:
        spec = TEMPLATES[t]
        need = len(spec.factors) * pairs_per_cell
        pool = [w for w in pools[t] if w not in taken]
        if len(pool) < need:
            raise ValueError(f"template {t}: only {len(pool)} usable real windows, need {need}")
        chosen = random.Random(f"{seed}:synth-pool:{t}").sample(pool, need)
        taken |= set(chosen)
        k = 0
        for factor in spec.factors:
            for j in range(pairs_per_cell):
                w = chosen[k]
                k += 1
                chunk = flows.iloc[wins.rows[w]]
                events = [_row_to_event(r, f"tmp-e{i:02d}") for i, (_, r) in enumerate(chunk.iterrows())]
                # Every event must go to dst_host, otherwise "is a flow to some OTHER host covered?" is ambiguous.
                # Only template 4 (Bot-like windows) ever has off-target flows; they are removed (6-8 events remain).
                main_dst = Counter(e.dst_ip for e in events).most_common(1)[0][0]
                n_all = len(events)
                events = [e for e in events if e.dst_ip == main_dst]
                ben, mal = build_pair(spec, factor, events, random.Random(f"{seed}:synth-pair:{t}:{factor}:{j}"))
                pairs.append({"template": t, "factor": factor, "window_id": int(w), "benign": ben, "alert": mal,
                              "origin_family": str(wins.family[w]), "origin_label_attack_flows": int(wins.n_attack[w]),
                              "n_events": len(events), "off_target_removed": n_all - len(events)})

    # split by pair, stratified by template and balanced across factors (+-1 pair)
    for t in TEMPLATE_ORDER:
        mine = [p for p in pairs if p["template"] == t]
        rng = random.Random(f"{seed}:synth-split:{t}")
        factors = list(TEMPLATES[t].factors)
        rng.shuffle(factors)
        n_dev_total = int(dev_fraction * len(mine) + 0.5)
        quota = {f: n_dev_total // len(factors) + (1 if i < n_dev_total % len(factors) else 0) for i, f in enumerate(factors)}
        for f in factors:
            group = [p for p in mine if p["factor"] == f]
            rng.shuffle(group)
            for i, p in enumerate(group):
                p["split"] = "dev" if i < quota[f] else "test"
        for p in mine:
            p["week1"] = False

    # week-1 subset: per template an equal number of TEST pairs (remainder to seeded templates), inside a template
    # spread over its factors (+-1), pairs kept intact. Its own random stream: it cannot disturb anything above.
    wk = random.Random(f"{seed}:synth-week1")
    templates = list(TEMPLATE_ORDER)
    per_template = {t: week1_pairs // len(templates) for t in templates}
    for t in wk.sample(templates, week1_pairs % len(templates)):
        per_template[t] += 1
    for t in TEMPLATE_ORDER:
        factors = list(TEMPLATES[t].factors)
        wk.shuffle(factors)
        q, extra = divmod(per_template[t], len(factors))
        for i, f in enumerate(factors):
            group = [p for p in pairs if p["template"] == t and p["factor"] == f and p["split"] == "test"]
            need = q + (1 if i < extra else 0)
            if len(group) < need:
                raise ValueError(f"week-1 subset: {t}/{f} has {len(group)} test pairs, needs {need}")
            for p in wk.sample(group, need):
                p["week1"] = True

    order = random.Random(f"{seed}:synth-order")
    order.shuffle(pairs)
    scenarios: list[Scenario] = []
    rows = []
    n = 0
    for pi, p in enumerate(pairs):
        twins = [p["benign"], p["alert"]]
        order.shuffle(twins)  # which twin gets the lower id is random
        for s in twins:
            sid = f"syn-{n:04d}"
            n += 1
            s.scenario_id = sid
            s.twin_id = f"pair-{pi:03d}"
            for i, e in enumerate(s.events):
                e.event_id = f"{sid}-e{i:02d}"
            s = to_relative_time(s)  # the agents' frame
            scenarios.append(s)
            rows.append({
                "scenario_id": sid, "twin_id": s.twin_id, "split": p["split"], "source": "synthetic",
                "template": s.template, "differs_in": s.differs_in, "expected_decision": s.expected_decision,
                "label": s.label, "attack_family": s.attack_family, "window_id": p["window_id"],
                "origin_family": p["origin_family"], "decisive_context_keys": "|".join(s.decisive_context_keys),
                "irrelevant_context_keys": "|".join(s.irrelevant_context_keys),
                # which EVENT field the verdict depends on (so a later run can score "did it ask for the right field?")
                "decisive_event_fields": DECISIVE_EVENT_FIELDS.get(s.differs_in, ""),
                "week1": p["week1"],
                "n_events": p["n_events"], "off_target_removed": p["off_target_removed"],
            })
    manifest = pd.DataFrame(rows)
    w1 = manifest[manifest["week1"]]
    info["counts"] = {
        "pairs": len(pairs), "scenarios": len(scenarios),
        "by_split": {k: int(v) for k, v in manifest["split"].value_counts().items()},
        "by_template_split": {f"{t}/{s}": int(c) for (t, s), c in manifest.groupby(["template", "split"]).size().items()},
    }
    info["week1_subset"] = {
        "pairs": int(w1["twin_id"].nunique()), "scenarios": len(w1),
        "by_template": {k: int(v) // 2 for k, v in w1["template"].value_counts().sort_index().items()},
        "by_factor": {k: int(v) // 2 for k, v in w1["differs_in"].value_counts().sort_index().items()},
        "by_template_factor": {f"{t}/{f}": int(c) // 2 for (t, f), c in w1.groupby(["template", "differs_in"]).size().items()},
        "twin_ids": sorted(w1["twin_id"].unique().tolist()),
    }
    import hashlib

    info["manifest_sha256"] = hashlib.sha256(manifest.to_csv(index=False).encode()).hexdigest()
    # also hash the full content (events + context + ground truth) so determinism covers the generated text too
    info["scenarios_sha256"] = hashlib.sha256(
        json.dumps([s.to_dict() for s in scenarios], sort_keys=True).encode()
    ).hexdigest()
    return scenarios, manifest, info
