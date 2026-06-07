from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

SUPPORTED_SCHEMA_VERSION = "spark-observer-handoff.v1"
ALLOWED_PACKET_KINDS = {
    "self_observation",
    "incident_report",
    "repair_plan",
    "security_advisory",
    "reflection_digest",
}
ACTIVE_STATUSES = {"open", "watching", "escalated", "proposed_fix"}
SEVERITY_RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
DIAGNOSIS_SEVERITY = {
    "unknown": "info",
    "low": "info",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}
CONFIDENCE_RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3}
SECRET_PATTERNS = [
    re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bgh[opurs]_[A-Za-z0-9_]{12,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{12,})\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._-]{12,}\b", re.IGNORECASE),
]
WORD_PATTERN = re.compile(r"[a-z0-9_:-]+")


class HandoffValidationError(ValueError):
    pass


@dataclass
class NormalizedPacket:
    packet_id: str
    packet_kind: str
    severity: str
    confidence: str
    status: str
    target_surface: str
    related_packet_ids: list[str]
    summary: str
    content: dict[str, Any]
    pattern: str


def build_failure_output(message: str, *, returncode: int = 1) -> dict[str, Any]:
    safe_message = sanitize_text(message)
    return {
        "returncode": returncode,
        "stdout": "",
        "stderr": safe_message,
        "metrics": {
            "packet_count": 0,
            "packet_kind_count": 0,
            "diagnosis_count": 0,
            "repair_candidate_count": 0,
            "security_finding_count": 0,
        },
        "result": {
            "packet_count": 0,
            "packet_kinds": [],
            "analysis": "No analysis produced because the handoff payload was invalid.",
            "recommended_actions": ["Provide a valid spark-observer-handoff.v1 payload."],
            "diagnoses": [],
            "repair_candidates": [],
            "security_findings": [],
            "reflection": {
                "what_broke": [],
                "what_improved": [],
                "what_is_uncertain": [safe_message],
                "next_best_action": ["Validate the chip handoff payload and rerun the packets hook."],
            },
        },
    }


def process_handoff_payload(payload: dict[str, Any]) -> dict[str, Any]:
    try:
        packet_bundle, watchtower = _validate_payload(payload)
    except HandoffValidationError as exc:
        return build_failure_output(str(exc), returncode=2)

    raw_packets = packet_bundle.get("packets") or []
    normalized_packets, invalid_packet_count = _normalize_packets(raw_packets)
    normalized_packets, duplicate_packet_count = _deduplicate_packets(normalized_packets)
    packet_kinds = sorted({packet.packet_kind for packet in normalized_packets})

    if not normalized_packets:
        analysis = "No valid observer packets were supplied in the Builder handoff."
        if invalid_packet_count:
            analysis += f" {invalid_packet_count} malformed packet entries were ignored."
        recommended_actions = [
            "Confirm Builder exported the expected observer packet bundle before re-running the handoff.",
        ]
        return {
            "returncode": 0,
            "stdout": sanitize_text("No valid observer packets to analyze."),
            "stderr": "",
            "metrics": {
                "packet_count": 0,
                "packet_kind_count": 0,
                "diagnosis_count": 0,
                "repair_candidate_count": 0,
                "security_finding_count": 0,
            },
            "result": {
                "packet_count": 0,
                "packet_kinds": [],
                "analysis": sanitize_text(analysis),
                "recommended_actions": _unique(recommended_actions),
                "diagnoses": [],
                "repair_candidates": [],
                "security_findings": [],
                "reflection": {
                    "what_broke": [],
                    "what_improved": [],
                    "what_is_uncertain": ["Builder handed off an empty or invalid packet bundle."],
                    "next_best_action": _unique(recommended_actions),
                },
            },
        }

    clusters = _cluster_packets(normalized_packets)
    diagnoses = _build_diagnoses(clusters, watchtower)
    repair_candidates = _build_repair_candidates(clusters)
    security_findings = _build_security_findings(clusters)
    reflection = _build_reflection(clusters, watchtower, invalid_packet_count)
    recommended_actions = _build_recommended_actions(diagnoses, repair_candidates, security_findings, reflection)
    analysis = _build_analysis(
        packet_count=len(normalized_packets),
        packet_kinds=packet_kinds,
        clusters=clusters,
        watchtower=watchtower,
        invalid_packet_count=invalid_packet_count,
    )
    stdout = _build_stdout(
        packet_count=len(normalized_packets),
        diagnosis_count=len(diagnoses),
        repair_candidate_count=len(repair_candidates),
        security_finding_count=len(security_findings),
    )

    return {
        "returncode": 0,
        "stdout": sanitize_text(stdout),
        "stderr": "",
        "metrics": {
            "packet_count": len(normalized_packets),
            "packet_kind_count": len(packet_kinds),
            "diagnosis_count": len(diagnoses),
            "repair_candidate_count": len(repair_candidates),
            "security_finding_count": len(security_findings),
            "duplicate_packet_count": duplicate_packet_count,
        },
        "result": {
            "packet_count": len(normalized_packets),
            "packet_kinds": packet_kinds,
            "analysis": sanitize_text(analysis),
            "recommended_actions": _unique(recommended_actions),
            "diagnoses": diagnoses,
            "repair_candidates": repair_candidates,
            "security_findings": security_findings,
            "reflection": reflection,
        },
    }


def _validate_payload(payload: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    if not isinstance(payload, dict):
        raise HandoffValidationError("Input payload must be a JSON object.")
    schema_version = str(payload.get("schema_version") or "").strip()
    if schema_version != SUPPORTED_SCHEMA_VERSION:
        raise HandoffValidationError(
            f"Unsupported schema_version '{sanitize_text(schema_version or 'missing')}'. Expected '{SUPPORTED_SCHEMA_VERSION}'."
        )
    packet_bundle = payload.get("packet_bundle")
    if not isinstance(packet_bundle, dict):
        raise HandoffValidationError("Input payload is missing a valid packet_bundle object.")
    packets = packet_bundle.get("packets")
    if packets is None:
        packet_bundle["packets"] = []
    elif not isinstance(packets, list):
        raise HandoffValidationError("packet_bundle.packets must be a list.")
    watchtower = payload.get("watchtower")
    if watchtower is None:
        watchtower = {}
    if not isinstance(watchtower, dict):
        raise HandoffValidationError("watchtower must be an object when present.")
    return packet_bundle, watchtower


def _normalize_packets(raw_packets: list[Any]) -> tuple[list[NormalizedPacket], int]:
    normalized: list[NormalizedPacket] = []
    invalid_count = 0
    for index, packet in enumerate(raw_packets):
        if not isinstance(packet, dict):
            invalid_count += 1
            continue
        packet_id = str(packet.get("packet_id") or f"packet-{index + 1}").strip()
        packet_kind = str(packet.get("packet_kind") or "unknown").strip()
        if packet_kind not in ALLOWED_PACKET_KINDS:
            invalid_count += 1
            continue
        content = packet.get("content")
        if not isinstance(content, dict):
            content = {}
        related_packet_ids = [
            str(item).strip()
            for item in packet.get("related_packet_ids", [])
            if str(item).strip()
        ] if isinstance(packet.get("related_packet_ids"), list) else []
        summary = sanitize_text(str(packet.get("summary") or "").strip())
        normalized.append(
            NormalizedPacket(
                packet_id=packet_id,
                packet_kind=packet_kind,
                severity=_normalize_ranked_value(packet.get("severity"), SEVERITY_RANK),
                confidence=_normalize_ranked_value(packet.get("confidence"), CONFIDENCE_RANK),
                status=str(packet.get("status") or "open").strip() or "open",
                target_surface=str(packet.get("target_surface") or "unknown").strip() or "unknown",
                related_packet_ids=related_packet_ids,
                summary=summary,
                content=content,
                pattern=_infer_pattern(packet_kind, content, summary),
            )
        )
    return normalized, invalid_count


def _deduplicate_packets(
    packets: list[NormalizedPacket],
) -> tuple[list[NormalizedPacket], int]:
    """Deduplicate packets by packet_id, keeping the first occurrence of each ID.

    Duplicate packet_ids in the input silently caused data loss during clustering
    because the ``by_id`` dict comprehension would overwrite the first packet with
    the second.  This function makes the deduplication explicit and returns the
    count so it can be reported in output metrics.
    """
    seen: set[str] = set()
    deduplicated: list[NormalizedPacket] = []
    duplicate_count = 0
    for packet in packets:
        if packet.packet_id in seen:
            duplicate_count += 1
            continue
        seen.add(packet.packet_id)
        deduplicated.append(packet)
    return deduplicated, duplicate_count


def _cluster_packets(packets: list[NormalizedPacket]) -> list[dict[str, Any]]:
    by_id = {packet.packet_id: packet for packet in packets}
    visited: set[str] = set()
    clusters: list[dict[str, Any]] = []

    for packet in packets:
        if packet.packet_id in visited:
            continue
        stack = [packet]
        member_ids: set[str] = set()
        while stack:
            current = stack.pop()
            if current.packet_id in visited:
                continue
            visited.add(current.packet_id)
            member_ids.add(current.packet_id)
            for related_id in current.related_packet_ids:
                related = by_id.get(related_id)
                if related is not None and related.packet_id not in visited:
                    stack.append(related)
            for candidate in packets:
                if candidate.packet_id in visited:
                    continue
                if candidate.pattern == current.pattern and candidate.target_surface == current.target_surface:
                    stack.append(candidate)

        members = [by_id[packet_id] for packet_id in member_ids]
        severity = max((packet.severity for packet in members), key=lambda item: SEVERITY_RANK.get(item, 0))
        confidence = max((packet.confidence for packet in members), key=lambda item: CONFIDENCE_RANK.get(item, 0))
        kinds = Counter(packet.packet_kind for packet in members)
        statuses = Counter(packet.status for packet in members)
        active = any(packet.status in ACTIVE_STATUSES for packet in members)
        clusters.append(
            {
                "cluster_key": f"{members[0].pattern}:{members[0].target_surface}",
                "pattern": members[0].pattern,
                "target_surface": members[0].target_surface,
                "packet_ids": sorted(member_ids),
                "members": sorted(members, key=lambda item: item.packet_id),
                "severity": severity,
                "confidence": confidence,
                "packet_kinds": dict(kinds),
                "statuses": dict(statuses),
                "active": active,
            }
        )

    clusters.sort(
        key=lambda cluster: (
            -SEVERITY_RANK.get(cluster["severity"], 0),
            cluster["pattern"],
            cluster["target_surface"],
        )
    )
    return clusters


def _build_diagnoses(clusters: list[dict[str, Any]], watchtower: dict[str, Any]) -> list[dict[str, Any]]:
    diagnoses: list[dict[str, Any]] = []
    for index, cluster in enumerate(clusters, start=1):
        if not cluster["active"]:
            continue
        summary = _pattern_diagnosis_summary(cluster["pattern"], cluster["target_surface"])
        diagnoses.append(
            {
                "diagnosis_id": f"diag-{index}",
                "summary": sanitize_text(summary),
                "confidence": cluster["confidence"],
                "severity": DIAGNOSIS_SEVERITY.get(cluster["severity"], "info"),
                "based_on_packet_ids": cluster["packet_ids"],
                "rationale": sanitize_text(_build_diagnosis_rationale(cluster, watchtower)),
                "operator_action": sanitize_text(_pattern_operator_action(cluster["pattern"], cluster["target_surface"])),
            }
        )
    return diagnoses


def _build_repair_candidates(clusters: list[dict[str, Any]]) -> list[dict[str, Any]]:
    repairs: list[dict[str, Any]] = []
    for cluster in clusters:
        members: list[NormalizedPacket] = cluster["members"]
        repair_packets = [packet for packet in members if packet.packet_kind == "repair_plan"]
        if repair_packets:
            source = repair_packets[0]
            repairs.append(
                {
                    "repair_id": f"repair-{len(repairs) + 1}",
                    "summary": sanitize_text(_safe_content_text(source.content, "recommended_fix", _pattern_repair_summary(cluster["pattern"]))),
                    "autonomy_class": sanitize_text(_safe_content_text(source.content, "autonomy_class", "proposal_only")),
                    "based_on_packet_ids": cluster["packet_ids"],
                    "verification_step": sanitize_text(_join_content_list(source.content.get("verification_step")) or _pattern_verification_step(cluster["pattern"])),
                    "rollback_condition": sanitize_text(_join_content_list(source.content.get("rollback_condition")) or _pattern_rollback_condition(cluster["pattern"])),
                    "expected_outcome": sanitize_text(_join_content_list(source.content.get("expected_outcome")) or _pattern_expected_outcome(cluster["pattern"])),
                }
            )
            continue
        if not cluster["active"]:
            continue
        repairs.append(
            {
                "repair_id": f"repair-{len(repairs) + 1}",
                "summary": sanitize_text(_pattern_repair_summary(cluster["pattern"])),
                "autonomy_class": "proposal_only",
                "based_on_packet_ids": cluster["packet_ids"],
                "verification_step": sanitize_text(_pattern_verification_step(cluster["pattern"])),
                "rollback_condition": sanitize_text(_pattern_rollback_condition(cluster["pattern"])),
                "expected_outcome": sanitize_text(_pattern_expected_outcome(cluster["pattern"])),
            }
        )
    return repairs


def _build_security_findings(clusters: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for cluster in clusters:
        members: list[NormalizedPacket] = cluster["members"]
        security_packets = [packet for packet in members if packet.packet_kind == "security_advisory"]
        if security_packets:
            source = security_packets[0]
            findings.append(
                {
                    "finding_id": f"sec-{len(findings) + 1}",
                    "summary": sanitize_text(_pattern_security_summary(cluster["pattern"])),
                    "based_on_packet_ids": cluster["packet_ids"],
                    "claim": sanitize_text(_safe_content_text(source.content, "claim", _pattern_security_claim(cluster["pattern"]))),
                    "falsifiability": sanitize_text(_safe_content_text(source.content, "falsifiability", _pattern_security_falsifiability(cluster["pattern"]))),
                    "recommendation_class": sanitize_text(_safe_content_text(source.content, "recommendation_class", "investigate")),
                }
            )
            continue
        if cluster["pattern"] in {"secret_boundary", "environment_parity"} and cluster["active"]:
            findings.append(
                {
                    "finding_id": f"sec-{len(findings) + 1}",
                    "summary": sanitize_text(_pattern_security_summary(cluster["pattern"])),
                    "based_on_packet_ids": cluster["packet_ids"],
                    "claim": sanitize_text(_pattern_security_claim(cluster["pattern"])),
                    "falsifiability": sanitize_text(_pattern_security_falsifiability(cluster["pattern"])),
                    "recommendation_class": "investigate",
                }
            )
    return findings


def _build_reflection(
    clusters: list[dict[str, Any]],
    watchtower: dict[str, Any],
    invalid_packet_count: int,
) -> dict[str, list[str]]:
    active_clusters = [cluster for cluster in clusters if cluster["active"]]
    resolved_clusters = [cluster for cluster in clusters if not cluster["active"]]
    what_broke = [_pattern_reflection_broke(cluster["pattern"]) for cluster in active_clusters[:4]]
    what_improved = [_pattern_reflection_improved(cluster["pattern"]) for cluster in resolved_clusters[:3]]
    what_is_uncertain: list[str] = []
    if not active_clusters:
        what_is_uncertain.append("No active packet cluster remained after bounded review.")
    if invalid_packet_count:
        what_is_uncertain.append(f"{invalid_packet_count} malformed packet entries were ignored during analysis.")
    degraded_dimensions = _degraded_watchtower_dimensions(watchtower)
    if degraded_dimensions:
        what_is_uncertain.append(
            f"Watchtower still reports degraded dimensions: {', '.join(degraded_dimensions)}."
        )
    next_best_action = [
        _pattern_operator_action(cluster["pattern"], cluster["target_surface"])
        for cluster in active_clusters[:3]
    ]
    if not next_best_action:
        next_best_action.append("Confirm the next Builder export still contains the expected observer packet flow.")
    return {
        "what_broke": _unique([sanitize_text(item) for item in what_broke if item]),
        "what_improved": _unique([sanitize_text(item) for item in what_improved if item]),
        "what_is_uncertain": _unique([sanitize_text(item) for item in what_is_uncertain if item]),
        "next_best_action": _unique([sanitize_text(item) for item in next_best_action if item]),
    }


def _build_recommended_actions(
    diagnoses: list[dict[str, Any]],
    repair_candidates: list[dict[str, Any]],
    security_findings: list[dict[str, Any]],
    reflection: dict[str, list[str]],
) -> list[str]:
    actions = [item["operator_action"] for item in diagnoses[:3]]
    actions.extend(item["verification_step"] for item in repair_candidates[:2])
    actions.extend(item["claim"] for item in security_findings[:1])
    actions.extend(reflection.get("next_best_action") or [])
    return [sanitize_text(action) for action in _unique(actions) if action]


def _build_analysis(
    *,
    packet_count: int,
    packet_kinds: list[str],
    clusters: list[dict[str, Any]],
    watchtower: dict[str, Any],
    invalid_packet_count: int,
) -> str:
    active_clusters = [cluster for cluster in clusters if cluster["active"]]
    degraded_dimensions = _degraded_watchtower_dimensions(watchtower)
    parts = [
        f"Bounded review processed {packet_count} valid packets across {len(packet_kinds)} packet kinds.",
        f"Active problem clusters identified: {len(active_clusters)}.",
    ]
    if degraded_dimensions:
        parts.append(f"Watchtower still marks these dimensions as degraded: {', '.join(degraded_dimensions)}.")
    if active_clusters:
        cluster_descriptions = ", ".join(
            f"{cluster['pattern']}[{','.join(cluster['packet_ids'][:3])}]"
            for cluster in active_clusters[:4]
        )
        parts.append(f"Highest-signal clusters: {cluster_descriptions}.")
    if invalid_packet_count:
        parts.append(f"{invalid_packet_count} malformed packet entries were ignored.")
    parts.append("The chip stayed proposal-oriented and did not assume facts outside Builder handoff evidence.")
    return " ".join(parts)


def _build_stdout(
    *,
    packet_count: int,
    diagnosis_count: int,
    repair_candidate_count: int,
    security_finding_count: int,
) -> str:
    return (
        f"Reviewed {packet_count} packets; produced {diagnosis_count} diagnoses, "
        f"{repair_candidate_count} repair candidates, and {security_finding_count} security findings."
    )


def _infer_pattern(packet_kind: str, content: dict[str, Any], summary: str) -> str:
    if packet_kind == "security_advisory":
        return "secret_boundary"
    if packet_kind == "reflection_digest":
        return "retrospective"
    fields = [
        str(content.get("issue_type") or ""),
        str(content.get("observation_type") or ""),
        str(content.get("advisory_type") or ""),
        str(content.get("claim") or ""),
        summary,
    ]
    text = " ".join(fields).lower()
    if _contains_any(text, ("secret", "credential", "token", "permission", "plugin", "provenance", "unsafe")):
        return "secret_boundary"
    if _contains_any(text, ("dispatch", "delivery", "execution", "tool", "parser", "intent")):
        return "execution_lineage"
    if _contains_any(text, ("cron", "scheduler", "heartbeat", "freshness", "stalled", "closure")):
        return "background_closure"
    if _contains_any(text, ("session", "resume", "history", "overwrite", "integrity")):
        return "session_integrity"
    if _contains_any(text, ("environment", "endpoint", "inheritance", "parity", "child")):
        return "environment_parity"
    if _contains_any(text, ("config", "reload", "split-brain", "split_brain", "mutation", "no-op")):
        return "config_authority"
    if _contains_any(text, ("memory", "promotion", "residue", "contamination", "keepability")):
        return "memory_contamination"
    if _contains_any(text, ("contradiction", "conflict")):
        return "contradiction_management"
    return "general_observer_health"


def _contains_any(text: str, terms: tuple[str, ...]) -> bool:
    return any(term in text for term in terms)


def _degraded_watchtower_dimensions(watchtower: dict[str, Any]) -> list[str]:
    dimensions = watchtower.get("health_dimensions")
    if not isinstance(dimensions, dict):
        return []
    degraded: list[str] = []
    for name, payload in dimensions.items():
        if not isinstance(payload, dict):
            continue
        state = str(payload.get("state") or "").strip().lower()
        if state and state not in {"healthy", "ok"}:
            degraded.append(name)
    return sorted(degraded)


def _build_diagnosis_rationale(cluster: dict[str, Any], watchtower: dict[str, Any]) -> str:
    degraded = _degraded_watchtower_dimensions(watchtower)
    packet_kinds = ", ".join(sorted(cluster["packet_kinds"]))
    rationale = (
        f"Builder handed off {len(cluster['packet_ids'])} related packets "
        f"({packet_kinds}) for pattern '{cluster['pattern']}' on {cluster['target_surface']}."
    )
    if degraded:
        rationale += f" Relevant watchtower degradation: {', '.join(degraded)}."
    rationale += " Diagnosis remains bounded to supplied packet and watchtower evidence."
    return rationale


def _pattern_diagnosis_summary(pattern: str, target_surface: str) -> str:
    mapping = {
        "config_authority": "Config authority drift remains active and should stay under Builder-controlled rollback gates.",
        "execution_lineage": "Execution lineage is ambiguous; Builder should keep intent, dispatch, result, and delivery separated.",
        "background_closure": "Background closure and freshness signals suggest an active runtime continuity problem.",
        "session_integrity": "Session integrity evidence suggests state lineage could be truncated or overwritten.",
        "environment_parity": "Environment parity appears inconsistent across runtime paths or child processes.",
        "secret_boundary": "A secret or provenance boundary issue is still plausible and requires operator review.",
        "memory_contamination": "Operational residue appears too close to memory promotion surfaces.",
        "contradiction_management": "Contradiction handling is still active and should not be collapsed into one explanation.",
        "retrospective": "Recent reflection packets suggest a retrospective follow-up is warranted.",
        "general_observer_health": "Observer evidence indicates an unresolved Builder-side operating issue.",
    }
    return mapping.get(pattern, mapping["general_observer_health"]) + f" Target surface: {target_surface}."


def _pattern_operator_action(pattern: str, target_surface: str) -> str:
    mapping = {
        "config_authority": "Review Builder config mutation audit and validate rollback handles before approving any repair.",
        "execution_lineage": "Inspect the Builder handoff for dispatch, tool-result, and delivery gaps before treating execution as complete.",
        "background_closure": "Check Builder run open/close lineage and freshness signals for the affected scheduler path.",
        "session_integrity": "Compare Builder session/run lineage across storage lanes before accepting resumed state as canonical.",
        "environment_parity": "Compare Builder environment snapshots across parent, child, and service paths.",
        "secret_boundary": "Quarantine the affected surface and verify provenance or secret handling before further delivery.",
        "memory_contamination": "Keep ops residue out of memory promotion until provenance and keepability are revalidated.",
        "contradiction_management": "Preserve both hypotheses and request another Builder export before narrowing the explanation.",
        "retrospective": "Review the last bounded reflection packets and verify whether the linked incident is still active.",
        "general_observer_health": "Review the linked Builder packets and confirm the current watchtower state before acting.",
    }
    return mapping.get(pattern, mapping["general_observer_health"]) + f" Surface: {target_surface}."


def _pattern_repair_summary(pattern: str) -> str:
    mapping = {
        "config_authority": "Tighten config mutation audit checks and keep any repair inside explicit rollback boundaries.",
        "execution_lineage": "Add or validate missing execution lineage records before approving downstream automation.",
        "background_closure": "Restore canonical run finalization and freshness tracking for the affected background path.",
        "session_integrity": "Block state overwrite until fuller session lineage is reconciled.",
        "environment_parity": "Align runtime inheritance so Builder child paths receive the same endpoint and credential shape.",
        "secret_boundary": "Constrain secret or provenance exposure and require explicit quarantine review.",
        "memory_contamination": "Separate ops residue from promotion candidates and re-run keepability checks.",
        "contradiction_management": "Preserve the competing explanations and gather one more bounded packet export.",
        "retrospective": "Capture a smaller retrospective packet set tied to the unresolved incident cluster.",
        "general_observer_health": "Re-run the Builder export after the affected surface is revalidated.",
    }
    return mapping.get(pattern, mapping["general_observer_health"])


def _pattern_verification_step(pattern: str) -> str:
    mapping = {
        "config_authority": "Re-export Builder packets after the config audit change and confirm no unauthorized mutation remains open.",
        "execution_lineage": "Verify Builder shows intent, dispatch, result, and delivery for the affected packet cluster.",
        "background_closure": "Confirm the next Builder export records a closed or failed run plus fresh scheduler state.",
        "session_integrity": "Verify a follow-up export shows stable session lineage with no truncation attempt.",
        "environment_parity": "Compare follow-up environment snapshots across parent and child paths for parity.",
        "secret_boundary": "Confirm Builder records the surface as quarantined or downgraded after boundary review.",
        "memory_contamination": "Verify no residue-bearing packet is promoted into memory-facing flows.",
        "contradiction_management": "Confirm the next export either preserves the contradiction or resolves it with evidence.",
        "retrospective": "Validate that the next reflection digest cites only currently active evidence packets.",
        "general_observer_health": "Run a follow-up Builder export and confirm severity is stable or reduced.",
    }
    return mapping.get(pattern, mapping["general_observer_health"])


def _pattern_rollback_condition(pattern: str) -> str:
    mapping = {
        "config_authority": "Rollback if the audit change still allows runtime-derived state to rewrite canonical config.",
        "execution_lineage": "Rollback if follow-up exports still claim execution without dispatch and result evidence.",
        "background_closure": "Rollback if the background path remains freshness-dead or lacks canonical close records.",
        "session_integrity": "Rollback if repaired state would overwrite fuller lineage with sparser state.",
        "environment_parity": "Rollback if child or service paths still diverge from Builder parent runtime settings.",
        "secret_boundary": "Rollback if the change broadens secret exposure or weakens provenance labeling.",
        "memory_contamination": "Rollback if ops residue still crosses into memory promotion outputs.",
        "contradiction_management": "Rollback if the proposed fix suppresses unresolved contradictions.",
        "retrospective": "Rollback if the reflection step starts asserting facts outside the supplied packets.",
        "general_observer_health": "Rollback if severity increases or supporting evidence becomes less complete.",
    }
    return mapping.get(pattern, mapping["general_observer_health"])


def _pattern_expected_outcome(pattern: str) -> str:
    mapping = {
        "config_authority": "Builder config authority becomes auditable, bounded, and rollback-ready.",
        "execution_lineage": "Execution claims become evidence-backed rather than inferred.",
        "background_closure": "Scheduler health and run closure become visible in Builder truth surfaces.",
        "session_integrity": "Session lineage remains stable across reset and resume paths.",
        "environment_parity": "Runtime paths expose the same endpoint and credential expectations.",
        "secret_boundary": "Secret or provenance risk is downgraded without expanding automation authority.",
        "memory_contamination": "Ops residue stays out of durable memory-facing flows.",
        "contradiction_management": "Contradictions remain explicit until Builder evidence resolves them.",
        "retrospective": "Retrospective output stays bounded to active evidence and next-step guidance.",
        "general_observer_health": "The affected observer packet cluster moves toward verified or archived.",
    }
    return mapping.get(pattern, mapping["general_observer_health"])


def _pattern_security_summary(pattern: str) -> str:
    mapping = {
        "secret_boundary": "Security or provenance boundary review is required before Builder can treat the surface as healthy.",
        "environment_parity": "Environment parity drift may have a security impact if credentials or endpoints diverge across paths.",
    }
    return mapping.get(pattern, "Security review is required for the supplied packet cluster.")


def _pattern_security_claim(pattern: str) -> str:
    mapping = {
        "secret_boundary": "The supplied packets suggest secret or provenance handling may cross a boundary Builder should keep explicit.",
        "environment_parity": "The supplied packets suggest runtime divergence could change which credentials or endpoints are actually used.",
    }
    return mapping.get(pattern, "The supplied packets indicate a bounded security review is warranted.")


def _pattern_security_falsifiability(pattern: str) -> str:
    mapping = {
        "secret_boundary": "Downgrade this finding if Builder provenance and secret-handling records show the surface stayed quarantined and scoped.",
        "environment_parity": "Downgrade this finding if Builder environment snapshots show identical effective settings across all runtime paths.",
    }
    return mapping.get(pattern, "Downgrade this finding if a follow-up Builder export removes the triggering evidence.")


def _pattern_reflection_broke(pattern: str) -> str:
    mapping = {
        "config_authority": "A config-authority concern stayed active across the current handoff window.",
        "execution_lineage": "Execution lineage evidence remained incomplete for at least one active cluster.",
        "background_closure": "Background closure or freshness remained degraded.",
        "session_integrity": "Session lineage remained at risk of truncation or overwrite.",
        "environment_parity": "Runtime parity remained inconsistent across execution paths.",
        "secret_boundary": "Secret or provenance boundary review remained unresolved.",
        "memory_contamination": "Ops residue and memory promotion boundaries remained too close.",
        "contradiction_management": "A contradiction stayed open and unresolved.",
        "retrospective": "Retrospective follow-up is still pending.",
        "general_observer_health": "At least one observer health cluster stayed open.",
    }
    return mapping.get(pattern, mapping["general_observer_health"])


def _pattern_reflection_improved(pattern: str) -> str:
    mapping = {
        "config_authority": "Config-related packet activity appears bounded enough to leave active review.",
        "execution_lineage": "Execution-lineage packet activity appears less active than the open clusters.",
        "background_closure": "Background-path evidence shows no active packet cluster in the current handoff.",
        "session_integrity": "Session-integrity activity is not active in the current packet set.",
        "environment_parity": "Environment parity does not dominate the current active clusters.",
        "secret_boundary": "No active security cluster dominates the current handoff beyond the flagged findings.",
        "memory_contamination": "Memory contamination is not the highest active signal in this export.",
        "contradiction_management": "Contradictions do not dominate the current active packet set.",
        "retrospective": "Reflection activity is bounded and not driving the active incident load.",
        "general_observer_health": "Some observer packets now appear inactive or already bounded.",
    }
    return mapping.get(pattern, mapping["general_observer_health"])


def _safe_content_text(content: dict[str, Any], key: str, fallback: str) -> str:
    value = content.get(key)
    if isinstance(value, str) and value.strip():
        return sanitize_text(value.strip())
    return sanitize_text(fallback)


def _join_content_list(value: Any) -> str:
    if isinstance(value, list):
        parts = [sanitize_text(str(item).strip()) for item in value if str(item).strip()]
        return "; ".join(parts)
    if isinstance(value, str):
        return sanitize_text(value.strip())
    return ""


def _normalize_ranked_value(value: Any, mapping: dict[str, int]) -> str:
    normalized = str(value or "").strip().lower()
    return normalized if normalized in mapping else "unknown"


def sanitize_text(text: str) -> str:
    sanitized = text
    for pattern in SECRET_PATTERNS:
        sanitized = pattern.sub("[redacted-secret]", sanitized)
    words = WORD_PATTERN.findall(sanitized)
    rebuilt = sanitized
    for word in words:
        if len(word) >= 32 and any(char.isdigit() for char in word) and any(char.isalpha() for char in word):
            rebuilt = rebuilt.replace(word, "[redacted-secret]")
    return rebuilt


def _unique(items: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for item in items:
        normalized = item.strip()
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        ordered.append(normalized)
    return ordered
