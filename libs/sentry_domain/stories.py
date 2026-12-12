"""Pure story correlation, kill-chain phase ordering, and story scoring (FR-9, FR-10).

Deterministic and idempotent: given the same set of alert candidates and window,
Union-Find entity linkage produces the exact same stories and story_keys.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Iterable


KILL_CHAIN_ORDER = [
    "initial-access",
    "execution",
    "persistence",
    "credential-access",
    "discovery",
    "lateral-movement",
    "command-and-control",
    "exfiltration",
]

TECHNIQUE_PHASE: dict[str, str] = {
    "T1078": "initial-access",
    "T1059": "execution",
    "T1059.001": "execution",
    "T1098": "persistence",
    "T1110": "credential-access",
    "T1110.003": "credential-access",
    "T1003": "credential-access",
    "T1003.001": "credential-access",
    "T1046": "discovery",
    "T1021": "lateral-movement",
    "T1021.002": "lateral-movement",
    "T1071": "command-and-control",
    "T1071.004": "command-and-control",
    "T1041": "exfiltration",
}

RULE_TECHNIQUE: dict[str, str] = {
    "failed_auth_burst": "T1110",
    "target_fail_pileup": "T1110",
    "novel_destination": "T1021",
    "dst_fanout": "T1021",
    "offhours_new_src": "T1078",
}

CRITICALITY_WEIGHT = {"low": 0.85, "medium": 1.0, "high": 1.15, "crown_jewel": 1.3}


@dataclass(frozen=True)
class AlertCandidate:
    event_ref: str
    step: int
    src_user: str
    src_comp: str
    dst_comp: str
    score: float
    rules: tuple[str, ...] = ()
    techniques: tuple[str, ...] = ()


@dataclass(frozen=True)
class Story:
    story_key: str
    title: str
    severity: float
    phase_map: dict[str, list[str]]
    techniques: tuple[str, ...]
    entities: tuple[str, ...]
    alerts: tuple[AlertCandidate, ...]
    window_start: int
    window_end: int


def infer_techniques(alert: AlertCandidate) -> list[str]:
    """Derive ATT&CK techniques from explicit tags or co-firing rules."""
    techs = set(alert.techniques)
    for r in alert.rules:
        if r in RULE_TECHNIQUE:
            techs.add(RULE_TECHNIQUE[r])
    if not techs:
        # Behavioural/sequence-only alert without rule match
        techs.add("T1078")
    return sorted(techs)


def build_phase_map(techniques: Iterable[str]) -> dict[str, list[str]]:
    """Order techniques by MITRE ATT&CK kill-chain phase."""
    grouped: dict[str, list[str]] = {}
    for t in sorted(set(techniques)):
        phase = TECHNIQUE_PHASE.get(t, "initial-access")
        grouped.setdefault(phase, []).append(t)
    ordered: dict[str, list[str]] = {}
    for p in KILL_CHAIN_ORDER:
        if p in grouped:
            ordered[p] = grouped[p]
    for p, ts in grouped.items():
        if p not in ordered:
            ordered[p] = ts
    return ordered


def score_story(alerts: list[AlertCandidate], phase_map: dict[str, list[str]],
                criticality: str = "medium", intel_hits: int = 0) -> float:
    """Compute story severity in [0, 100] from confidence, kill-chain combo, and criticality."""
    max_score = max(a.score for a in alerts)
    base = max_score * 65.0
    phases = set(phase_map.keys())
    phase_bonus = min(20.0, max(0, len(phases) - 1) * 10.0)
    # Credential-access followed by lateral-movement outranks either alone (FR-10)
    if "credential-access" in phases and "lateral-movement" in phases:
        phase_bonus = max(phase_bonus, 18.0)
    corroboration = min(10.0, max(0, len(alerts) - 1) * 1.5)
    intel_bonus = min(10.0, intel_hits * 5.0)
    mult = CRITICALITY_WEIGHT.get(criticality, 1.0)
    return float(round(min(100.0, (base + phase_bonus + corroboration + intel_bonus) * mult), 2))


def correlate_alerts(
    alerts: list[AlertCandidate],
    window_steps: int = 6,
    asset_criticality: dict[str, str] | None = None,
) -> list[Story]:
    """Group alerts into stories via Union-Find on shared entities within window_steps."""
    if not alerts:
        return []
    ordered = sorted(alerts, key=lambda a: (a.step, a.event_ref))
    n = len(ordered)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    # Link alerts sharing src_user, src_comp, or dst_comp within window_steps
    last_seen: dict[str, list[int]] = {}
    for idx, a in enumerate(ordered):
        for ent in (a.src_user, a.src_comp, a.dst_comp):
            if not ent:
                continue
            prev_idxs = last_seen.get(ent, [])
            for p_idx in reversed(prev_idxs):
                if a.step - ordered[p_idx].step <= window_steps:
                    union(p_idx, idx)
                    break
            last_seen.setdefault(ent, []).append(idx)

    groups: dict[int, list[AlertCandidate]] = {}
    for idx, a in enumerate(ordered):
        groups.setdefault(find(idx), []).append(a)

    crit_map = asset_criticality or {}
    stories: list[Story] = []
    for grp in groups.values():
        grp.sort(key=lambda a: (a.step, a.event_ref))
        all_techs: set[str] = set()
        entities: set[str] = set()
        for a in grp:
            all_techs.update(infer_techniques(a))
            entities.update(e for e in (a.src_user, a.src_comp, a.dst_comp) if e)

        phase_map = build_phase_map(all_techs)
        sorted_ents = tuple(sorted(entities))
        sorted_techs = tuple(t for ts in phase_map.values() for t in ts)
        w_start, w_end = grp[0].step, grp[-1].step

        # Deterministic story key
        raw_key = f"{'|'.join(sorted_ents)}@{w_start // max(window_steps, 1)}"
        story_key = "STORY-" + hashlib.sha256(raw_key.encode()).hexdigest()[:12].upper()

        # Highest criticality among story entities
        best_crit = "medium"
        for e in sorted_ents:
            c = crit_map.get(e)
            if c and CRITICALITY_WEIGHT.get(c, 1.0) > CRITICALITY_WEIGHT.get(best_crit, 1.0):
                best_crit = c

        sev = score_story(grp, phase_map, criticality=best_crit)
        phases_str = " -> ".join(phase_map.keys())
        primary_user = grp[0].src_user
        title = f"{primary_user}: {phases_str} ({len(grp)} alerts)"

        stories.append(Story(
            story_key=story_key,
            title=title,
            severity=sev,
            phase_map=phase_map,
            techniques=sorted_techs,
            entities=sorted_ents,
            alerts=tuple(grp),
            window_start=w_start,
            window_end=w_end,
        ))

    stories.sort(key=lambda s: (-s.severity, s.window_start, s.story_key))
    return stories
