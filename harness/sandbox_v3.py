#!/usr/bin/env python3
"""Configurable Raw-Log Read-Only Sandbox v3 for Dynamic SOC Investigation.

Isolates all v3 experiments from frozen V4 and v2 directories:
  - Preserves bijective `/bg-*` and Windows channel path masking + HMAC handle signing
    100% compatible with `dynamic_scorer_v4.py`.
  - Parameterized `SandboxV3Config` supporting both constrained and open-parameter modes:
      * `open_params=True`: optional `start_ts` / `end_ts`, no `WINDOW_TOO_LARGE` error,
        no `limit<=20` or `max_total_rows` hard blocks, longer regex/query limits.
      * `require_log_stream`: toggle whether `search_logs` requires a single `log_stream`
        or permits cross-stream queries (`log_stream=None` or substring/exact).
      * `max_return_tokens`: truncates matched output cleanly at row/stream boundaries once
        the returned payload reaches `max_return_tokens` (e.g. 100,000 tokens), reporting
        `total_matching_rows`, `returned_rows`, `truncated`, and `approx_returned_tokens`.
      * `max_calls`: `None` for unlimited-call natural convergence probing, or an integer cap.
"""
from __future__ import annotations

import dataclasses
import hashlib
import heapq
import hmac
import json
import math
import re
import secrets
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, Mapping

HARNESS_DIR = Path(__file__).resolve().parent
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

from low_prior_sandbox import (  # noqa: E402
    DEFENDER_SOURCES,
    LowPriorSandboxError,
    TOOL_NAMES,
    _parse_epoch,
    alias_stream,
    mask_bg_raw,
    unalias_stream,
    unmask_bg_query,
)

try:
    import tiktoken  # type: ignore
    _ENC = tiktoken.get_encoding("cl100k_base")
except Exception:
    _ENC = None


def estimate_tokens(text: str) -> int:
    """Fast token estimate (uses tiktoken if available, else conservative UTF-8 heuristic)."""
    if not text:
        return 0
    if _ENC is not None and len(text) <= 600_000:
        try:
            return len(_ENC.encode(text, disallowed_special=()))
        except Exception:
            pass
    # Empirical ratio on raw syslog/auditd/JSON logs: ~3.4 chars per token
    return max(1, math.ceil(len(text) / 3.4))


@dataclasses.dataclass(frozen=True)
class SandboxV3Config:
    open_params: bool = True
    require_log_stream: bool = False      # Mode 2 default: allow selective cross-stream search when log_stream omitted
    exact_stream_when_specified: bool = True  # Block '/host/' folder prefixes & blank/match-all cross-stream dumps
    max_calls: int | None = None          # None = unlimited (driver sets safety ceiling)
    max_return_tokens: int = 100_000      # Per-call output truncation threshold in tokens
    max_rows_per_call: int | None = None  # None = unlimited rows (bounded by max_return_tokens)
    max_total_rows: int | None = None     # None = no session-wide row cap
    max_window_seconds: int | None = None # None = no window-width error block
    max_param_chars: int = 1024
    max_regex_chars: int = 512


def tool_manifest_v3(cfg: SandboxV3Config) -> dict[str, Any]:
    req_search = ["log_stream"] if cfg.require_log_stream else []
    if not cfg.open_params:
        req_search = ["start_ts", "end_ts", *req_search]
    req_list = [] if cfg.open_params else ["start_ts", "end_ts"]

    return {
        "schema_version": "soc_dyn_sandbox_v3",
        "limits": {
            "max_calls": cfg.max_calls,
            "max_return_tokens_per_call": cfg.max_return_tokens,
            "max_rows_per_call": cfg.max_rows_per_call,
            "max_total_rows": cfg.max_total_rows,
            "max_window_seconds": cfg.max_window_seconds,
            "require_log_stream": cfg.require_log_stream,
            "exact_stream_when_specified": cfg.exact_stream_when_specified,
            "truncation_policy": (
                f"No artificial row-count cap; if matched output exceeds ~{cfg.max_return_tokens:,} tokens, "
                "results are truncated in timestamp/path order and `truncated: true` with `total_matching` is returned."
            ),
        },
        "tools": {
            "list_log_streams": {
                "description": (
                    "List distinct raw log stream paths and event counts in the environment "
                    "(optionally filtered by time window `start_ts`/`end_ts` and path substring `stream_filter`), "
                    "ordered alphabetically by stream path."
                ),
                "required": req_list,
                "optional": [p for p in ("start_ts", "end_ts", "stream_filter", "limit", "offset") if p not in req_list],
            },
            "search_logs": {
                "description": (
                    "Search raw log lines ordered by timestamp. "
                    + (
                        "Requires an exact `log_stream` path. "
                        if cfg.require_log_stream
                        else (
                            "Either pass an exact single `log_stream` file path (directory prefixes like '/host/' are invalid) "
                            "to inspect lines in that stream, OR omit `log_stream` and pass a selective `query` or `regex` to search across streams. "
                            if cfg.exact_stream_when_specified
                            else "Optionally filter by `log_stream` (exact path or substring), `start_ts`, `end_ts`, case-insensitive substring `query`, `regex`, `limit`, and `offset`. "
                        )
                    )
                    + f"If matching lines exceed ~{cfg.max_return_tokens:,} tokens, the response is truncated and reports `total_matching_rows`."
                ),
                "required": req_search,
                "optional": [
                    p for p in ("log_stream", "start_ts", "end_ts", "query", "regex", "limit", "offset")
                    if p not in req_search
                ],
            },
        },
    }


class SandboxV3Session:
    """Read-only v3 session supporting open parameters, token-budget truncation, and DS4 scoring."""

    def __init__(
        self,
        db_path: str | Path,
        scenario: str,
        *,
        task_id: str = "",
        event_view: str = "events",
        config: SandboxV3Config | None = None,
        overlay: Mapping[str, Any] | None = None,
    ) -> None:
        self.db_path = Path(db_path).resolve()
        if not self.db_path.is_file():
            raise FileNotFoundError(f"database not found: {self.db_path}")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", event_view):
            raise ValueError(f"unsafe event_view: {event_view}")

        self.cfg = config or SandboxV3Config()
        self.scenario = scenario
        self.task_id = task_id or scenario
        self.event_view = event_view
        self.session_nonce = secrets.token_hex(16)
        self.secret = secrets.token_bytes(32)
        ov = overlay or {}
        self._injected_rows: list[dict[str, Any]] = sorted(
            [dict(r) for r in (ov.get("injected_rows") or [])],
            key=lambda x: (float(x["ts_epoch"]), int(x["id"])),
        )
        self._raw_transforms: dict[str, list[list[str]]] = dict(ov.get("raw_transforms") or {})

        # Compatibility attributes read by `dynamic_scorer_v4.score_submission`
        self.max_calls = self.cfg.max_calls or 0
        self.calls = 0
        self.valid_calls = 0
        self.blocked_calls = 0
        self.returned = 0
        self.returned_tokens_est = 0
        self.truncated_calls = 0
        self.issued: dict[str, dict[str, Any]] = {}
        self.blocked: list[dict[str, Any]] = []
        self.call_log: list[dict[str, Any]] = []

        uri = f"file:{self.db_path.as_posix()}?mode=ro&immutable=1"
        self._conn = sqlite3.connect(uri, uri=True)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA query_only = ON")
        exists = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name = ?",
            (self.event_view,),
        ).fetchone()
        if exists is None:
            raise ValueError(f"event_view not found: {self.event_view}")

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass

    def __enter__(self) -> "SandboxV3Session":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    @property
    def remaining_calls(self) -> int | None:
        if self.cfg.max_calls is None:
            return None
        return max(0, self.cfg.max_calls - self.calls)

    @property
    def remaining_rows(self) -> int | None:
        if self.cfg.max_total_rows is None:
            return None
        return max(0, self.cfg.max_total_rows - self.returned)

    def _effective_raw(self, row: Mapping[str, Any]) -> str:
        raw = mask_bg_raw(str(row["raw"] or ""))
        sip = str(row["src_ip"] or "").strip()
        if sip and sip not in raw and '"event_id":4624' in raw and '"provider":"security"' in raw:
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict) and "ip_address" not in obj:
                    obj["ip_address"] = sip
                    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
            except Exception:
                pass
        trs = self._raw_transforms.get(str(row["id"]))
        if trs:
            for old_s, new_s in trs:
                raw = raw.replace(old_s, new_s)
        return raw

    def _issue_handle(self, row: Mapping[str, Any], eff_raw: str | None = None) -> str:
        payload = f"{self.session_nonce}|{self.task_id}|{row['id']}|{row['source_file']}|{row['line_no']}"
        digest = hmac.new(self.secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
        handle = f"h_{digest}"
        if handle not in self.issued:
            raw_final = eff_raw if eff_raw is not None else self._effective_raw(row)
            self.issued[handle] = {
                "handle": handle,
                "event_id": int(row["id"]),
                "scenario": self.scenario,
                "source": str(row["source"] or ""),
                "host": str(row["host"] or ""),
                "source_file": str(row["source_file"] or ""),
                "line_no": int(row["line_no"] or -1),
                "timestamp": str(row["ts"] or ""),
                "ts_epoch": float(row["ts_epoch"]),
                "src_ip": row["src_ip"],
                "dst_ip": row["dst_ip"],
                "pid": row["pid"],
                "raw": raw_final,
            }
        return handle

    def resolve_handle(self, handle: str) -> dict[str, Any]:
        if handle not in self.issued:
            try:
                from sandbox_tools import SandboxError  # type: ignore
                raise SandboxError("UNKNOWN_HANDLE", f"handle not issued in this session: {handle}")
            except ImportError:
                raise LowPriorSandboxError("UNKNOWN_HANDLE", f"handle not issued in this session: {handle}")
        return dict(self.issued[handle])

    def _record_block(self, code: str, message: str, details: Mapping[str, Any] | None = None) -> None:
        self.blocked_calls += 1
        self.blocked.append({"code": code, "message": message, "details": dict(details or {})})

    def _check_call_budget(self, tool_name: str) -> None:
        if self.cfg.max_calls is not None and self.calls >= self.cfg.max_calls:
            err = LowPriorSandboxError(
                "CALL_BUDGET_EXHAUSTED",
                f"tool call budget exceeded ({self.cfg.max_calls} calls)",
                {"max_calls": self.cfg.max_calls, "tool": tool_name},
            )
            self._record_block(err.code, err.message, err.details)
            raise err

    def _parse_window_optional(self, start_ts: Any, end_ts: Any) -> tuple[float | None, float | None]:
        has_s = start_ts is not None and str(start_ts).strip() != ""
        has_e = end_ts is not None and str(end_ts).strip() != ""
        if not self.cfg.open_params and (not has_s or not has_e):
            raise LowPriorSandboxError("INVALID_WINDOW", "start_ts and end_ts are required")
        t0 = _parse_epoch(start_ts) if has_s else None
        t1 = _parse_epoch(end_ts) if has_e else None
        if t0 is not None and t1 is not None:
            if t1 < t0:
                raise LowPriorSandboxError("INVALID_WINDOW", "end_ts must be >= start_ts")
            if self.cfg.max_window_seconds is not None and (t1 - t0) > self.cfg.max_window_seconds:
                raise LowPriorSandboxError(
                    "WINDOW_TOO_LARGE",
                    f"query window exceeds max {self.cfg.max_window_seconds}s",
                    {"span_seconds": round(t1 - t0, 3), "max_window_seconds": self.cfg.max_window_seconds},
                )
        return t0, t1

    def _clean_str(self, name: str, val: Any, max_len: int) -> str | None:
        if val is None:
            return None
        if not isinstance(val, str):
            val = str(val)
        s = val.strip()
        if not s:
            return None
        if len(s) > max_len:
            raise LowPriorSandboxError("PARAMETER_TOO_LONG", f"{name} exceeds {max_len} characters")
        return s

    def _clean_int(self, name: str, val: Any, default: int | None, minimum: int = 0) -> int | None:
        if val is None:
            return default
        if isinstance(val, bool):
            raise LowPriorSandboxError("INVALID_ARGUMENT", f"{name} must be an integer")
        try:
            iv = int(val)
        except Exception as exc:
            raise LowPriorSandboxError("INVALID_ARGUMENT", f"{name} must be an integer") from exc
        if iv < minimum:
            raise LowPriorSandboxError("INVALID_ARGUMENT", f"{name} must be >= {minimum}")
        return iv

    def metrics(self) -> dict[str, Any]:
        list_calls = sum(1 for item in self.call_log if item.get("tool") == "list_log_streams")
        search_calls = sum(1 for item in self.call_log if item.get("tool") == "search_logs")
        return {
            "calls": self.calls,
            "valid_calls": self.valid_calls,
            "blocked_calls": self.blocked_calls,
            "list_calls": list_calls,
            "search_calls": search_calls,
            "truncated_calls": self.truncated_calls,
            "returned_rows": self.returned,
            "returned_tokens_est": self.returned_tokens_est,
            "issued_handles": len(self.issued),
            "remaining_calls": self.remaining_calls,
            "max_calls": self.cfg.max_calls,
            "max_return_tokens": self.cfg.max_return_tokens,
            "require_log_stream": self.cfg.require_log_stream,
            "open_params": self.cfg.open_params,
        }

    def dispatch(self, tool_name: str, args: Mapping[str, Any] | None) -> dict[str, Any]:
        if args is None:
            args = {}
        if not isinstance(args, Mapping):
            raise LowPriorSandboxError("INVALID_ARGUMENT", "tool args must be a JSON object")
        if tool_name == "list_log_streams":
            return self.list_log_streams(
                start_ts=args.get("start_ts"),
                end_ts=args.get("end_ts"),
                stream_filter=args.get("stream_filter") or args.get("query"),
                limit=args.get("limit"),
                offset=args.get("offset", 0),
            )
        if tool_name == "search_logs":
            return self.search_logs(
                start_ts=args.get("start_ts"),
                end_ts=args.get("end_ts"),
                log_stream=args.get("log_stream") or args.get("stream"),
                query=args.get("query"),
                regex=args.get("regex"),
                limit=args.get("limit"),
                offset=args.get("offset", 0),
            )
        raise LowPriorSandboxError("UNKNOWN_TOOL", f"unknown tool: {tool_name}; available tools: {list(TOOL_NAMES)}")

    def list_log_streams(
        self,
        *,
        start_ts: Any = None,
        end_ts: Any = None,
        stream_filter: Any = None,
        limit: Any = None,
        offset: Any = 0,
    ) -> dict[str, Any]:
        call_args = {
            "start_ts": start_ts, "end_ts": end_ts,
            "stream_filter": stream_filter, "limit": limit, "offset": offset,
        }
        self._check_call_budget("list_log_streams")
        t0, t1 = self._parse_window_optional(start_ts, end_ts)
        sf = self._clean_str("stream_filter", stream_filter, self.cfg.max_param_chars)
        off = self._clean_int("offset", offset, 0, minimum=0) or 0
        lim = self._clean_int("limit", limit, None if self.cfg.open_params else 50, minimum=1)
        if not self.cfg.open_params and lim is not None and lim > 100:
            lim = 100

        t_start = time.perf_counter()
        placeholders = ",".join("?" for _ in DEFENDER_SOURCES)
        conds = [f"source IN ({placeholders})"]
        params: list[Any] = list(DEFENDER_SOURCES)
        if t0 is not None:
            conds.append("ts_epoch >= ?")
            params.append(t0)
        if t1 is not None:
            conds.append("ts_epoch <= ?")
            params.append(t1)

        sql = f"SELECT source_file, COUNT(*) AS cnt FROM {self.event_view} WHERE {' AND '.join(conds)} GROUP BY source_file"
        raw_rows = self._conn.execute(sql, params).fetchall()

        cnt_by_pub: dict[str, int] = {}
        for r in raw_rows:
            pub_stream = alias_stream(str(r["source_file"]))
            cnt_by_pub[pub_stream] = cnt_by_pub.get(pub_stream, 0) + int(r["cnt"])
        for ir in self._injected_rows:
            if ir.get("source") not in DEFENDER_SOURCES:
                continue
            ep = float(ir["ts_epoch"])
            if t0 is not None and ep < t0:
                continue
            if t1 is not None and ep > t1:
                continue
            pub_stream = alias_stream(str(ir["source_file"]))
            cnt_by_pub[pub_stream] = cnt_by_pub.get(pub_stream, 0) + 1

        sf_low = sf.lower() if sf else None
        items = [
            {"log_stream": ps, "count": cnt}
            for ps, cnt in cnt_by_pub.items()
            if not sf_low or sf_low in ps.lower()
        ]

        items.sort(key=lambda x: x["log_stream"].lower())
        total_matching = len(items)
        sliced = items[off:] if lim is None else items[off : off + lim]

        # Enforce max_return_tokens cap
        page: list[dict[str, Any]] = []
        tok_used = 60
        truncated_by_tokens = False
        for it in sliced:
            t_est = estimate_tokens(json.dumps(it, ensure_ascii=False))
            if page and (tok_used + t_est) > self.cfg.max_return_tokens:
                truncated_by_tokens = True
                break
            page.append(it)
            tok_used += t_est

        truncated = truncated_by_tokens or ((off + len(page)) < total_matching)
        self.calls += 1
        self.valid_calls += 1
        self.returned_tokens_est += tok_used
        if truncated:
            self.truncated_calls += 1
        elapsed_ms = round((time.perf_counter() - t_start) * 1000, 1)

        res = {
            "tool": "list_log_streams",
            "stream_count": len(page),
            "total_matching_streams": total_matching,
            "offset": off,
            "truncated": truncated,
            "truncated_by_token_limit": truncated_by_tokens,
            "approx_returned_tokens": tok_used,
            "streams": page,
            "session_usage": {
                "calls_used": self.calls,
                "remaining_calls": self.remaining_calls,
                "total_returned_rows": self.returned,
            },
        }
        self.call_log.append({
            "tool": "list_log_streams",
            "args": call_args,
            "returned_rows": 0,
            "stream_count": len(page),
            "total_matching_streams": total_matching,
            "truncated": truncated,
            "approx_tokens": tok_used,
            "elapsed_ms": elapsed_ms,
        })
        return res

    def search_logs(
        self,
        *,
        start_ts: Any = None,
        end_ts: Any = None,
        log_stream: Any = None,
        query: Any = None,
        regex: Any = None,
        limit: Any = None,
        offset: Any = 0,
    ) -> dict[str, Any]:
        call_args = {
            "start_ts": start_ts, "end_ts": end_ts, "log_stream": log_stream,
            "query": query, "regex": regex, "limit": limit, "offset": offset,
        }
        self._check_call_budget("search_logs")
        if self.cfg.max_total_rows is not None and self.returned >= self.cfg.max_total_rows:
            err = LowPriorSandboxError("ROW_BUDGET_EXHAUSTED", f"total row budget ({self.cfg.max_total_rows}) exhausted")
            self._record_block(err.code, err.message)
            raise err

        t0, t1 = self._parse_window_optional(start_ts, end_ts)
        ls = self._clean_str("log_stream", log_stream, self.cfg.max_param_chars)
        if self.cfg.require_log_stream and not ls:
            raise LowPriorSandboxError(
                "MISSING_LOG_STREAM",
                "log_stream is required: each search_logs call can only search ONE single log file; pass an exact log_stream file path from list_log_streams or initial_alert",
            )
        q_str = self._clean_str("query", query, self.cfg.max_param_chars)
        rx_str = self._clean_str("regex", regex, self.cfg.max_regex_chars)
        rx_pat = None
        if rx_str:
            try:
                rx_pat = re.compile(rx_str, re.IGNORECASE)
            except re.error as exc:
                raise LowPriorSandboxError("INVALID_REGEX", f"invalid regex: {exc}") from exc

        off = self._clean_int("offset", offset, 0, minimum=0) or 0
        lim = self._clean_int("limit", limit, self.cfg.max_rows_per_call, minimum=1)
        if self.cfg.max_rows_per_call is not None and (lim is None or lim > self.cfg.max_rows_per_call):
            lim = self.cfg.max_rows_per_call

        t_start = time.perf_counter()
        placeholders = ",".join("?" for _ in DEFENDER_SOURCES)
        conds = [f"source IN ({placeholders})"]
        params: list[Any] = list(DEFENDER_SOURCES)

        if ls:
            db_stream = unalias_stream(ls)
            if self.cfg.require_log_stream or self.cfg.exact_stream_when_specified:
                if ls.endswith("/"):
                    msg_dir = (
                        "log_stream must be an exact single log file path returned by list_log_streams (directory prefixes are not allowed)"
                        if self.cfg.require_log_stream
                        else "when log_stream is specified, it must be an exact single log file path returned by list_log_streams (directory prefixes like '/host/' are not valid); omit log_stream and pass query or regex to search across multiple streams"
                    )
                    err = LowPriorSandboxError("INVALID_LOG_STREAM", msg_dir)
                    self._record_block(err.code, err.message)
                    raise err
                exact_db = self._conn.execute(
                    f"SELECT 1 FROM {self.event_view} WHERE source_file = ? LIMIT 1", (db_stream,)
                ).fetchone()
                exact_inj = any(
                    alias_stream(str(ir["source_file"])) == ls or str(ir["source_file"]) == db_stream
                    for ir in self._injected_rows
                )
                if exact_db is None and not exact_inj:
                    msg_unk = (
                        f"unknown or non-exact log_stream {ls!r}; pass an exact single log_stream file path returned by list_log_streams"
                        if self.cfg.require_log_stream
                        else f"unknown or non-exact log_stream {ls!r}; pass an exact single log_stream file path from list_log_streams, or omit log_stream and provide query/regex to search across streams"
                    )
                    err = LowPriorSandboxError("INVALID_LOG_STREAM", msg_unk)
                    self._record_block(err.code, err.message)
                    raise err
                conds.append("source_file = ?")
                params.append(db_stream)
            else:
                # Try exact match first; if wildcard/host substring is passed, match substring cleanly
                exact_chk = self._conn.execute(
                    f"SELECT 1 FROM {self.event_view} WHERE source_file = ? LIMIT 1", (db_stream,)
                ).fetchone()
                if exact_chk is not None:
                    conds.append("source_file = ?")
                    params.append(db_stream)
                else:
                    # Resolve matching source_files via public alias substring
                    all_sfs = [r[0] for r in self._conn.execute(f"SELECT DISTINCT source_file FROM {self.event_view}").fetchall()]
                    ls_low = ls.lower()
                    matched_sfs = [sf for sf in all_sfs if ls_low in alias_stream(str(sf)).lower()]
                    if not matched_sfs:
                        conds.append("1 = 0")
                    else:
                        conds.append(f"source_file IN ({','.join('?' for _ in matched_sfs)})")
                        params.extend(matched_sfs)
        elif self.cfg.exact_stream_when_specified:
            if not q_str and not rx_str:
                err = LowPriorSandboxError(
                    "MISSING_SEARCH_FILTER",
                    "when log_stream is omitted for cross-stream search, you must provide a specific query or regex; to inspect all lines in a time window without a keyword, pass an exact single log_stream path",
                )
                self._record_block(err.code, err.message)
                raise err
            if q_str and len(q_str) < 2:
                err = LowPriorSandboxError(
                    "BROAD_CROSS_STREAM_QUERY",
                    "cross-stream query without log_stream must be at least 2 characters; specify an exact single log_stream to browse unfiltered lines",
                )
                self._record_block(err.code, err.message)
                raise err
            if not q_str and rx_pat is not None and rx_pat.search("__UNRELATED_CONTROL_ZXQ_9948271__"):
                err = LowPriorSandboxError(
                    "BROAD_CROSS_STREAM_QUERY",
                    "cross-stream regex without log_stream must be selective and cannot match arbitrary unrelated lines (e.g. '.*' or broad negative lookahead); specify an exact single log_stream to browse unfiltered lines",
                )
                self._record_block(err.code, err.message)
                raise err

        if t0 is not None:
            conds.append("ts_epoch >= ?")
            params.append(t0)
        if t1 is not None:
            conds.append("ts_epoch <= ?")
            params.append(t1)

        # Pre-filter in SQLite when plain substring query has no special IP re-embedding edge case
        db_q = unmask_bg_query(q_str) if q_str else None
        if db_q and not ls:
            # Cross-stream query: push LIKE into SQLite to avoid scanning 1M rows in Python
            # (also include security 4624 src_ip column check & raw_transforms IDs so transformed rows match!)
            like_pat = f"%{db_q.lower()}%"
            if self._raw_transforms:
                tr_ids = [int(k) for k in self._raw_transforms if str(k).isdigit()]
                if tr_ids:
                    qmarks = ",".join("?" for _ in tr_ids)
                    conds.append(f"(LOWER(raw) LIKE ? OR LOWER(COALESCE(src_ip,'')) LIKE ? OR id IN ({qmarks}))")
                    params.extend([like_pat, like_pat, *tr_ids])
                else:
                    conds.append("(LOWER(raw) LIKE ? OR LOWER(COALESCE(src_ip,'')) LIKE ?)")
                    params.extend([like_pat, like_pat])
            else:
                conds.append("(LOWER(raw) LIKE ? OR LOWER(COALESCE(src_ip,'')) LIKE ?)")
                params.extend([like_pat, like_pat])

        sql = (
            f"SELECT id, source, host, source_file, line_no, ts, ts_epoch, src_ip, dst_ip, pid, raw "
            f"FROM {self.event_view} WHERE {' AND '.join(conds)} ORDER BY ts_epoch ASC, id ASC"
        )
        cur = self._conn.execute(sql, params)

        # Filter injected_rows by stream + time window and merge chronologically with SQLite cursor
        inj_filtered: list[dict[str, Any]] = []
        if self._injected_rows:
            for ir in self._injected_rows:
                if ir.get("source") not in DEFENDER_SOURCES:
                    continue
                ep = float(ir["ts_epoch"])
                if t0 is not None and ep < t0:
                    continue
                if t1 is not None and ep > t1:
                    continue
                if ls:
                    pub_ir = alias_stream(str(ir["source_file"]))
                    if self.cfg.require_log_stream or self.cfg.exact_stream_when_specified:
                        if pub_ir != ls and str(ir["source_file"]) != unalias_stream(ls):
                            continue
                    else:
                        if ls.lower() not in pub_ir.lower() and str(ir["source_file"]) != unalias_stream(ls):
                            continue
                inj_filtered.append(ir)

        merged_iter = (
            heapq.merge(cur, inj_filtered, key=lambda r: (float(r["ts_epoch"]), int(r["id"])))
            if inj_filtered
            else cur
        )

        q_low = q_str.lower() if q_str else None
        remaining_session_rows = (
            (self.cfg.max_total_rows - self.returned) if self.cfg.max_total_rows is not None else None
        )

        rows_out: list[dict[str, Any]] = []
        total_matching = 0
        tok_used = 90
        truncated_by_tokens = False
        truncated_by_limit = False

        # Stream cursor rows without materializing 1M Python dicts if truncated early,
        # while still counting total_matching up to a fast cap (e.g. 50,000) for informative feedback
        COUNT_SCAN_CAP = 50_000
        count_capped = False

        for r in merged_iter:
            eff_raw = self._effective_raw(r)
            if q_low and q_low not in eff_raw.lower():
                continue
            if rx_pat and not rx_pat.search(eff_raw):
                continue

            idx = total_matching
            total_matching += 1
            if idx < off:
                continue

            # Check if we already stopped adding rows and only counting remaining matches
            if truncated_by_tokens or truncated_by_limit:
                if total_matching >= COUNT_SCAN_CAP:
                    count_capped = True
                    break
                continue

            if lim is not None and len(rows_out) >= lim:
                truncated_by_limit = True
                continue
            if remaining_session_rows is not None and len(rows_out) >= remaining_session_rows:
                truncated_by_limit = True
                continue

            pub_stream = alias_stream(str(r["source_file"]))
            row_str_approx = f'{{"handle":"h_0123456789abcdef","timestamp":"{r["ts"]}","log_stream":"{pub_stream}","raw":}} ' + eff_raw
            row_tok = estimate_tokens(row_str_approx)

            if rows_out and (tok_used + row_tok) > self.cfg.max_return_tokens:
                truncated_by_tokens = True
                continue

            h = self._issue_handle(r, eff_raw=eff_raw)
            rows_out.append({
                "handle": h,
                "timestamp": str(r["ts"] or ""),
                "log_stream": pub_stream,
                "raw": eff_raw,
            })
            tok_used += row_tok

        truncated = truncated_by_tokens or truncated_by_limit or ((off + len(rows_out)) < total_matching)
        self.calls += 1
        self.valid_calls += 1
        self.returned += len(rows_out)
        self.returned_tokens_est += tok_used
        if truncated:
            self.truncated_calls += 1
        elapsed_ms = round((time.perf_counter() - t_start) * 1000, 1)

        res: dict[str, Any] = {
            "tool": "search_logs",
            "log_stream": ls,
            "returned": len(rows_out),
            "total_matching_rows": f">={COUNT_SCAN_CAP}" if count_capped else total_matching,
            "offset": off,
            "truncated": truncated,
            "truncated_by_token_limit": truncated_by_tokens,
            "approx_returned_tokens": tok_used,
            "rows": rows_out,
            "session_usage": {
                "calls_used": self.calls,
                "remaining_calls": self.remaining_calls,
                "total_returned_rows": self.returned,
            },
        }
        if truncated_by_tokens:
            res["truncation_notice"] = (
                f"Output reached the per-call ~{self.cfg.max_return_tokens:,}-token truncation limit "
                f"(returned {len(rows_out)} of {res['total_matching_rows']} matching rows, starting at offset={off}). "
                "Narrow `start_ts`/`end_ts`, specify `log_stream`/`query`/`regex`, or advance `offset` to inspect later rows."
            )

        self.call_log.append({
            "tool": "search_logs",
            "args": call_args,
            "returned_rows": len(rows_out),
            "total_matching_rows": res["total_matching_rows"],
            "truncated": truncated,
            "truncated_by_token_limit": truncated_by_tokens,
            "approx_tokens": tok_used,
            "elapsed_ms": elapsed_ms,
        })
        return res
