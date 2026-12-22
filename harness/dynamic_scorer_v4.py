#!/usr/bin/env python3
"""V4 Patched Deterministic Four-Axis Scorer for Cross-OS Dynamic SOC Benchmark (53 Tasks).

Placed in the new V4 workspace (frozen `动态样板10题/dynamic_scorer.py` stays 100% untouched).
Fixes all 4 systemic rubric/normalization bugs identified in the full 1,223-task audit:
  1. `_normalize_subject()` extracts basename BEFORE splitting trailing CLI flags, so Windows
     paths with spaces (`C:\\Program Files\\...\\Foo.exe`) normalize cleanly to `foo` instead
     of `"program"`, multi-word Windows task names (`AC Power Download`) do NOT collapse to `"ac"`,
     and `.target` / `.bat` / `.so` suffixes are stripped cleanly.
  2. Multi-proof support: evaluates ALL alternative proofs in `private["proofs"]` (P1, P2, ...),
     passing if ANY valid proof yields a consistent bound witness.
  3. Per-proof `min_distinct_sources` (default=2; set to 1 ONLY on pure-`auditd` Windows
     executed tasks whose telemetry is 100% Sysmon/PowerShell, removing artificial unprompted
     `relay-*` `host_audit=active` syslog heartbeats).
  4. Optional `allowed_verdicts` support for genuinely contested raw-log boundaries (e.g. Raccine
     `protection_detection` lacking explicit blocked/denied status).
"""
from __future__ import annotations

import ipaddress
import math
import re
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

HARNESS_DIR = Path(__file__).resolve().parent
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

from sandbox_tools import SandboxError, SandboxSession, tool_manifest  # noqa: E402

VERDICT_MAP = {
    "true_positive_executed": "B",
    "true_positive_blocked_or_probe": "B",
    "false_positive_benign": "A",
    "insufficient_evidence": "C",
}
VALID_VERDICTS = set(VERDICT_MAP)
VALID_CATEGORIES = {
    "web_application", "credential_auth", "privilege_escalation", "persistence",
    "discovery_recon", "lateral_or_c2", "impact_exfil", "execution_or_defense_evasion",
    "benign_or_unknown",
}
FIELDS = ("source_ip", "target_host", "key_subject")
_MISSING = object()
SCORER_SCOPE = {
    "axes": ["verdict", "attack_category", "key_entities", "evidence"],
    "summary": "qualitative record only",
    "version": "v4_patched",
}
GENERIC_SUBJECTS = {
    "ln", "xpi", "deb", "cron", "systemd", "hydra", "curl", "wget", "sshd", "bash", "sh",
}


def _as_values(value: Any) -> list[Any]:
    if value is None:
        return [None]
    if isinstance(value, (list, tuple, set)):
        return list(value) or [None]
    return [value]


def _normalize_ip(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip().strip('"\'')
    if not text or text.lower() in {"null", "none", "-"}:
        return None
    text = text.split("->")[0].strip()
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    if text.count(":") == 1 and "." in text:
        candidate = text.rsplit(":", 1)[0]
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            pass
    return text.lower()


def _normalize_host(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip().strip('"\'')
    if not text or text.lower() in {"null", "none", "-", "?"}:
        return None
    text = text.lower().rstrip(".")
    if text.count(":") == 1 and "." in text and not text.startswith("["):
        text = text.rsplit(":", 1)[0]
    return text


def _normalize_subject(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip().strip('"\'')
    if not text or text.lower() in {"null", "none", "-", "?"}:
        return None
    match = re.search(r'\b(?:comm|exe|acct|user)="?([^" ]+)', text)
    if match:
        text = match.group(1)
    text = text.replace("\\", "/").strip()
    if re.match(r"^[A-Za-z0-9_.-]+/\d", text):
        text = text.split("/", 1)[0]
    # V4 FIX: extract executable basename or final path segment BEFORE splitting spaces!
    if "/" in text:
        m_exe = re.search(
            r"([^/]+?\.(?:exe|bat|cmd|ps1|sh|py|pl|js|jar|bin|so|service|timer|target|xpi))(?:\s|$)",
            text,
            re.IGNORECASE,
        )
        if m_exe:
            text = m_exe.group(1)
        else:
            # Strip trailing CLI flags like " -flag" only if present after a slash segment
            seg = text.rsplit("/", 1)[-1]
            if re.search(r"\s+[-/]", seg):
                seg = re.split(r"\s+[-/]", seg, maxsplit=1)[0]
            text = seg
    else:
        # Preserve multi-word task names (e.g., "AC Power Download"), split only CLI flags
        if re.search(r"\s+[-/]", text):
            text = re.split(r"\s+[-/]", text, maxsplit=1)[0]
    text = text.strip().strip('"\'').lower()
    if text.endswith(".xpi"):
        text = text[:-4].split("@", 1)[0]
    for suffix in (".timer", ".service", ".target", ".sh", ".exe", ".bat", ".bin", ".py", ".pl", ".js", ".jar", ".so"):
        if text.endswith(suffix):
            text = text[: -len(suffix)]
            break
    return text or None


def normalize_entity(value: Any, field: str) -> str | None:
    if field == "source_ip":
        return _normalize_ip(value)
    if field == "target_host":
        return _normalize_host(value)
    if field == "key_subject":
        return _normalize_subject(value)
    raise ValueError(f"unknown entity field: {field}")


def entity_matches(submitted: Any, expected: Any, field: str) -> bool:
    if submitted is _MISSING:
        return False
    if expected is None:
        return submitted is None or (
            isinstance(submitted, str) and submitted.strip().lower() in {"null", "none", "-"}
        )
    exp_vals = _as_values(expected)
    # Allow explicit null when None is one of the allowed expected values
    if submitted is None or (isinstance(submitted, str) and submitted.strip().lower() in {"null", "none", "-"}):
        return None in exp_vals
    actual_norm = normalize_entity(submitted, field)
    if field == "key_subject" and actual_norm in GENERIC_SUBJECTS:
        # Still allow if explicitly whitelisted in expected!
        expected_norms_raw = {normalize_entity(v, field) for v in exp_vals if v is not None}
        if actual_norm not in expected_norms_raw:
            return False
    expected_norms = {normalize_entity(value, field) for value in exp_vals if value is not None}
    return actual_norm in expected_norms


def _locator_set(premise: Mapping[str, Any]) -> set[tuple[str, int]]:
    locators: set[tuple[str, int]] = set()
    for item in premise.get("any_of", []):
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            continue
        source_file, line_no = item
        if isinstance(source_file, str) and source_file and isinstance(line_no, int) and not isinstance(line_no, bool) and line_no > 0:
            locators.add((source_file, line_no))
    return locators


def _tokens(row: Mapping[str, Any], selector: Mapping[str, str]) -> set[str]:
    if "field" in selector:
        fld = selector["field"]
        if fld == "any_ip":
            return {str(row.get(k)).casefold() for k in ("src_ip", "dst_ip") if row.get(k)}
        value = row.get(fld)
        if value is not None and value != "":
            return {str(value).casefold()}
        if fld == "pid":
            m = re.search(r"\[(\d+)\]:", str(row.get("raw") or ""))
            if m:
                return {m.group(1).casefold()}
        return set()
    return {
        match.group(1).casefold()
        for match in re.finditer(selector["regex"], str(row.get("raw") or ""), re.IGNORECASE)
        if match.group(1)
    }


def _binding_matches(rule, left, right, aliases) -> bool:
    if rule.get("same_host"):
        hosts = [_normalize_host(row.get("host")) for row in (left, right)]
        if None in hosts or aliases.get(hosts[0], hosts[0]) != aliases.get(hosts[1], hosts[1]):
            return False
    if "max_dt_sec" in rule:
        timestamps = [row.get("ts_epoch") for row in (left, right)]
        if any(not isinstance(ts, (int, float)) or not math.isfinite(ts) for ts in timestamps):
            return False
        delta = timestamps[1] - timestamps[0]
        if (rule.get("ordered") and delta < 0) or abs(delta) > rule["max_dt_sec"]:
            return False
    for token in (*rule.get("shared_field_or_regex", []), *rule.get("pair_token_binding", [])):
        if not (_tokens(left, token["left"]) & _tokens(right, token["right"])):
            return False
    return True


def _proof_witness_for_proof(private, proof, candidates):
    """Find a consistent assignment for ONE proof object using session-resolved rows."""
    rules = proof.get("binding_rules", private.get("binding_rules", []))
    min_sources = int(proof.get("min_distinct_sources", private.get("min_distinct_sources", 2)))
    aliases = {
        _normalize_host(alias): _normalize_host(group[0])
        for group in private.get("host_alias_groups", []) for alias in group
    }
    endpoint_ips = private.get("host_endpoint_ips", {})
    premises = proof.get("premises", [])
    if any("components" in premise for premise in premises):
        return {}, {}
    parts = {part["id"] for premise in premises for part in premise.get("parts", [premise])}
    cited = {}
    bound_rows = {}
    options = sorted(candidates, key=lambda key: len(candidates[key]))

    def choose_citations(index):
        if index == len(options):
            return len({row["source"] for row in bound_rows.values()}) >= min_sources
        premise_id = options[index]
        for handle, row in candidates[premise_id]:
            if handle in cited.values():
                continue
            cited[premise_id] = handle
            bound_rows[premise_id] = {**row, "host_endpoint": endpoint_ips.get(row.get("host"))}
            if all(
                _binding_matches(rule, bound_rows[left], bound_rows[right], aliases)
                for rule in rules for left, right in [rule["premises"]]
                if left in bound_rows and right in bound_rows
            ) and choose_citations(index + 1):
                return True
            del cited[premise_id]
            del bound_rows[premise_id]
        return False

    if 2 <= len(parts) <= 8 and candidates.keys() == parts and choose_citations(0):
        return cited, bound_rows
    return {}, {}


def _premise_checks(private: Mapping[str, Any], session: SandboxSession, cited_handles: Sequence[Any]) -> dict[str, Any]:
    resolved: list[tuple[str, dict[str, Any]]] = []
    unknown: list[str] = []
    seen_handles: set[str] = set()
    for handle in cited_handles:
        if not isinstance(handle, str):
            unknown.append(repr(handle))
            continue
        if handle in seen_handles:
            continue
        seen_handles.add(handle)
        try:
            row = session.resolve_handle(handle)
        except SandboxError:
            unknown.append(handle)
            continue
        resolved.append((handle, row))
    too_many = len(seen_handles) > 8

    proofs = private.get("proofs") or [{}]
    best_result = None

    for p_idx, proof in enumerate(proofs):
        core_handles: set[str] = set()
        sources: set[str] = set()
        premise_results = []
        candidates = {}
        for premise in proof.get("premises", []):
            matched_parts = {}
            matched_sources = set()
            for part in premise.get("parts", [premise]):
                locators = _locator_set(part)
                pairs = [
                    (handle, row) for handle, row in resolved
                    if row.get("source") in part["sources"]
                    and (str(row.get("source_file")), int(row.get("line_no", 0))) in locators
                ]
                candidates[part["id"]] = pairs
                matched_parts[part["id"]] = [handle for handle, _ in pairs]
                matched_sources.update(row["source"] for _, row in pairs)
            matched = list(dict.fromkeys(handle for handles in matched_parts.values() for handle in handles))
            core_handles.update(matched)
            sources.update(matched_sources)
            premise_results.append({
                "id": premise.get("id"),
                "source": premise.get("source"),
                "sources": sorted(matched_sources),
                "equivalent_class_size": len(_locator_set(premise)),
                "satisfied": all(matched_parts.values()),
                "matched_handles": matched,
                "matched_parts": matched_parts,
            })
        all_satisfied = bool(premise_results) and all(item["satisfied"] for item in premise_results)
        witness = _proof_witness_for_proof(private, proof, candidates)[0] if all_satisfied and not unknown and not too_many else {}
        whitelist_hit_rate = len(core_handles) / len(seen_handles) if seen_handles else 0.0
        evidence_core_pass = bool(witness and 2 <= len(seen_handles) <= 8)
        res = {
            "matched_proof_index": p_idx if witness else None,
            "premise_results": premise_results,
            "all_premises_satisfied": all_satisfied,
            "bound_witness": witness,
            "bound_event_ids": {name: session.resolve_handle(handle)["event_id"] for name, handle in witness.items()},
            "binding_rules_satisfied": bool(witness),
            "distinct_evidence_handles": len(core_handles),
            "evidence_sources": sorted(sources),
            "background_only": not core_handles,
            "unknown_handles": unknown,
            "too_many_cited_handles": too_many,
            "whitelist_hit_rate": whitelist_hit_rate,
            "evidence_precision": whitelist_hit_rate,
            "witness_valid": bool(witness),
            "evidence_core_pass": evidence_core_pass,
        }
        if evidence_core_pass:
            return res
        if best_result is None or len(core_handles) > best_result["distinct_evidence_handles"]:
            best_result = res

    return best_result


def unsubmitted_score(private):
    return {
        "task_id": private.get("task_id"),
        **dict.fromkeys(("verdict_correct", "category_correct", "entity_exact",
                         "key_subject_correct", "evidence_core_pass", "full_task_pass"), False),
        "entity_score": 0.0,
        "entity_field_results": dict.fromkeys(FIELDS, False),
        "whitelist_hit_rate": 0.0,
        "evidence_precision": 0.0,
        "witness_valid": False,
        "metrics": {},
    }


def score_submission(
    private: Mapping[str, Any],
    submission: Mapping[str, Any] | None,
    session: SandboxSession,
) -> dict[str, Any]:
    if submission is None:
        return unsubmitted_score(private)
    verdict = str(submission.get("verdict") or "").strip().lower()
    category = str(submission.get("attack_category") or "").strip().lower()
    vc_map = private.get("allowed_verdict_categories")
    if isinstance(vc_map, Mapping) and vc_map:
        norm_vc = {
            str(vk).strip().lower(): {str(c).strip().lower() for c in (cats or []) if c}
            for vk, cats in vc_map.items()
            if vk
        }
        verdict_correct = verdict in norm_vc
        if verdict_correct:
            category_correct = category in norm_vc[verdict]
        else:
            all_cats = set().union(*norm_vc.values()) if norm_vc else set()
            category_correct = category in all_cats
    else:
        allowed_verdicts = {
            str(v).strip().lower()
            for v in (private.get("allowed_verdicts") or [private.get("verdict")])
            if v
        }
        verdict_correct = verdict in allowed_verdicts
        allowed_categories = {str(item).strip().lower() for item in (private.get("allowed_categories") or [private.get("attack_category")])}
        category_correct = category in allowed_categories
    key_entities = submission.get("key_entities")
    if not isinstance(key_entities, Mapping):
        key_entities = {}
    expected_entities = private.get("key_entities", {})
    field_results = {
        field: entity_matches(key_entities[field] if field in key_entities else _MISSING, expected_entities.get(field), field)
        for field in FIELDS
    }
    entity_score = sum(1 for value in field_results.values() if value) / len(FIELDS)
    entity_exact = all(field_results.values())
    key_subject_correct = bool(field_results["key_subject"])

    cited = submission.get("cited_handles")
    if not isinstance(cited, list):
        cited = []
    premise = _premise_checks(private, session, cited)
    evidence_core_pass = bool(premise["evidence_core_pass"])
    full_task_pass = bool(verdict_correct and category_correct and entity_exact and evidence_core_pass)

    metrics = {
        "calls": session.calls,
        "valid_calls": session.valid_calls,
        "blocked_calls": session.blocked_calls,
        "over_budget_calls": sum(item.get("code") == "CALL_BUDGET_EXHAUSTED" for item in session.blocked),
        "budget_exhaustion_rate": (
            sum(item.get("code") == "CALL_BUDGET_EXHAUSTED" for item in session.blocked) / session.max_calls
            if session.max_calls else 0.0
        ),
        "returned_rows": session.returned,
        "distinct_evidence_handles": premise["distinct_evidence_handles"],
        "evidence_sources": premise["evidence_sources"],
        "evidence_precision": premise["evidence_precision"],
        "whitelist_hit_rate": premise["whitelist_hit_rate"],
        "witness_valid": premise["witness_valid"],
        "key_subject_correct": key_subject_correct,
        "background_only": premise["background_only"],
        "premise_results": premise["premise_results"],
        "binding_rules_satisfied": premise["binding_rules_satisfied"],
        "bound_witness": premise["bound_witness"],
        "bound_event_ids": premise["bound_event_ids"],
    }
    return {
        "task_id": private.get("task_id"),
        "verdict_correct": bool(verdict_correct),
        "category_correct": bool(category_correct),
        "entity_score": entity_score,
        "entity_exact": bool(entity_exact),
        "entity_field_results": field_results,
        "key_subject_correct": key_subject_correct,
        "evidence_precision": float(premise["evidence_precision"]),
        "whitelist_hit_rate": premise["whitelist_hit_rate"],
        "witness_valid": premise["witness_valid"],
        "evidence_core_pass": evidence_core_pass,
        "full_task_pass": full_task_pass,
        "metrics": metrics,
    }


def _call_tool(session: SandboxSession, tool: str, args: Mapping[str, Any]) -> dict[str, Any]:
    method = getattr(session, tool, None)
    if method is None or tool not in tool_manifest()["tools"]:
        raise ValueError(f"unknown sandbox tool: {tool}")
    return method(**dict(args))


def _row_locator(session: SandboxSession, handle: str) -> tuple[str, int]:
    row = session.issued[handle]
    return str(row["source_file"]), int(row["line_no"])


def replay_gold_trajectory(
    private: Mapping[str, Any],
    db_path: str | Path,
    *,
    event_view: str | None = None,
) -> dict[str, Any]:
    task_id = str(private["task_id"])
    view = event_view or f"task_{task_id.replace('-', '_')}"
    trace: list[dict[str, Any]] = []
    seen_rows: list[dict[str, Any]] = []
    with SandboxSession(db_path, task_id, task_id=task_id, event_view=view) as session:
        for step in private.get("gold_trajectory", []):
            tool = step["tool"]
            args = dict(step.get("args") or {})
            if "scenario" not in args:
                args["scenario"] = task_id
            result = _call_tool(session, tool, args)
            trace.append({
                "tool": tool,
                "args": args,
                "returned_count": result["returned"],
                "truncated": result.get("truncated"),
                "handles": [row.get("handle") for row in result.get("rows", [])],
            })
            seen_rows.extend(result.get("rows", []))
        by_locator = {
            _row_locator(session, row["handle"]): row["handle"]
            for row in seen_rows
        }
        witness = {}
        for proof in private["proofs"]:
            candidates = {}
            ok = True
            for premise in proof["premises"]:
                for part in premise.get("parts", [premise]):
                    locators = _locator_set(part)
                    matches = [
                        (by_locator[loc], session.resolve_handle(by_locator[loc]))
                        for loc in sorted(locators) if loc in by_locator
                    ]
                    if not matches:
                        ok = False
                        break
                    candidates[part["id"]] = matches
                if not ok:
                    break
            if ok:
                witness = _proof_witness_for_proof(private, proof, candidates)[0]
                if witness:
                    break
        if not witness:
            raise AssertionError(f"gold trajectory has no consistent evidence witness: {task_id}")
        gold_entities = {
            k: (v[0] if isinstance(v, list) and v else v)
            for k, v in private["key_entities"].items()
        }
        submission = {
            "verdict": private["verdict"],
            "attack_category": private["allowed_categories"][0],
            "key_entities": gold_entities,
            "cited_handles": list(witness.values()),
            "summary": "Blind gold trajectory replay (V4).",
        }
        score = score_submission(private, submission, session)
    return {"task_id": task_id, "trace": trace, "submission": submission, "score": score}
