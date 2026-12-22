#!/usr/bin/env python3
"""Low-Prior Generic Raw-Log Read-Only Sandbox v2 for Dynamic SOC Investigation.

Strict zero-prior hardening (audited against every point of mentor/senior feedback):
  1. Only 2 minimal generic read-only tools:
       - `list_log_streams(start_ts, end_ts, stream_filter=None, limit=50, offset=0)`
           Pure log-source catalog listing (NO raw-text `query` backdoor; alphabetical ordering).
       - `search_logs(start_ts, end_ts, log_stream, query=None, regex=None, limit=20, offset=0)`
           `log_stream` is REQUIRED and EXACT path match (NO global 1M-row cross-stream grep!).
  2. Bijective read-only stream-name presentation layer (ZERO changes to frozen SQLite DBs):
       - Masks `/bg-{audit,auth,dns,fw,siem,syslog,web}NN/` benchmark prefixes into realistic
         enterprise hostnames (`srv-prodNN`, `iam-nodeNN`, `ns-edgeNN`, `gw-edgeNN`, `mon-nodeNN`,
         `ops-nodeNN`, `app-nodeNN`) in both stream paths and raw background lines.
       - Maps Windows internal bucket filenames (`auditd.jsonl`, `auth.jsonl`, `wazuh.jsonl`, ...)
         to authentic Windows channel paths (`EventLogs/Sysmon-Operational.jsonl`, `EventLogs/Security.jsonl`, ...).
  3. Preserves raw heterogeneous log structures: NO pre-extracted `host`, `src_ip`, `dst_ip`,
     `pid`, or `source` filters/fields exposed to the model. Each returned row exposes ONLY:
       `{"handle", "timestamp", "log_stream", "raw"}`
  4. Server-side `session.issued[handle]` retains the exact original frozen DB row so
     `dynamic_scorer_v4` scores identically to the legacy 6-tool baseline.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

DEFENDER_SOURCES = ("auditd", "auth", "dns", "suricata", "syslog", "wazuh", "web")
TOOL_NAMES = ("list_log_streams", "search_logs")
MAX_PARAMETER_LENGTH = 256
MAX_REGEX_LENGTH = 128
PUBLIC_ROW_FIELDS = ("handle", "timestamp", "log_stream", "raw")

# Bijective background prefix masking (zero collision with any real task hostnames)
_BG_TO_PUB = {
    "audit": "srv-prod",
    "auth": "iam-node",
    "dns": "ns-edge",
    "fw": "gw-edge",
    "siem": "mon-node",
    "syslog": "ops-node",
    "web": "app-node",
}
_PUB_TO_BG = {v: k for k, v in _BG_TO_PUB.items()}
_RE_BG_STREAM = re.compile(r"^/bg-(audit|auth|dns|fw|siem|syslog|web)(\d+)(/.*)$")
_RE_PUB_BG_STREAM = re.compile(r"^/(srv-prod|iam-node|ns-edge|gw-edge|mon-node|ops-node|app-node)(\d+)(/.*)$")
_RE_BG_RAW = re.compile(r"\bbg-(audit|auth|dns|fw|siem|syslog|web)(\d+)\b")
_RE_PUB_BG_RAW = re.compile(r"\b(srv-prod|iam-node|ns-edge|gw-edge|mon-node|ops-node|app-node)(\d+)\b")

# Bijective Windows channel naming (removes Linux/tool bucket names like auditd.jsonl on Windows)
_WIN_FILE_TO_PUB = {
    "auditd.jsonl": "EventLogs/Sysmon-Operational.jsonl",
    "auth.jsonl": "EventLogs/Security.jsonl",
    "dns.jsonl": "EventLogs/DNS-Client.jsonl",
    "syslog.jsonl": "EventLogs/System.jsonl",
    "wazuh.jsonl": "Agent/Alerts.jsonl",
    "web.jsonl": "IIS/access.jsonl",
    "suricata.jsonl": "Network/ids.jsonl",
}
_PUB_TO_WIN_FILE = {v: k for k, v in _WIN_FILE_TO_PUB.items()}


def alias_stream(raw_source_file: str) -> str:
    """Convert frozen DB `source_file` into authentic low-prior public `log_stream`."""
    s = str(raw_source_file or "")
    m = _RE_BG_STREAM.match(s)
    if m:
        return f"/{_BG_TO_PUB[m.group(1)]}{m.group(2)}{m.group(3)}"
    if "/" in s and not s.startswith("/"):
        host, rest = s.split("/", 1)
        if rest in _WIN_FILE_TO_PUB:
            return f"{host}/{_WIN_FILE_TO_PUB[rest]}"
    return s


def unalias_stream(public_stream: str) -> str:
    """Invert `alias_stream()` back to the exact frozen DB `source_file`."""
    s = str(public_stream or "").strip()
    m = _RE_PUB_BG_STREAM.match(s)
    if m:
        return f"/bg-{_PUB_TO_BG[m.group(1)]}{m.group(2)}{m.group(3)}"
    if "/" in s and not s.startswith("/"):
        host, rest = s.split("/", 1)
        if rest in _PUB_TO_WIN_FILE:
            return f"{host}/{_PUB_TO_WIN_FILE[rest]}"
    return s


def mask_bg_raw(raw_text: str) -> str:
    """Mask `bg-*` hostnames inside background raw log lines into matching enterprise names."""
    if "bg-" not in raw_text:
        return raw_text
    return _RE_BG_RAW.sub(lambda m: f"{_BG_TO_PUB[m.group(1)]}{m.group(2)}", raw_text)


def unmask_bg_query(query_text: str) -> str:
    """Translate masked enterprise hostnames in user query back to DB tokens for SQLite lookup."""
    return _RE_PUB_BG_RAW.sub(lambda m: f"bg-{_PUB_TO_BG[m.group(1)]}{m.group(2)}", query_text)


class LowPriorSandboxError(RuntimeError):
    """Policy or query validation error with machine-readable code."""

    def __init__(self, code: str, message: str, details: Mapping[str, Any] | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = dict(details or {})

    def as_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "details": self.details}


def _parse_epoch(value: Any) -> float:
    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            parsed = float(value)
        elif isinstance(value, str) and value.strip():
            text = value.strip()
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            dt = datetime.fromisoformat(text)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            parsed = dt.timestamp()
        else:
            raise LowPriorSandboxError("INVALID_TIME", "time must be an epoch number or ISO-8601 string")
    except LowPriorSandboxError:
        raise
    except (OverflowError, OSError, ValueError) as exc:
        raise LowPriorSandboxError("INVALID_TIME", f"invalid time: {value!r}") from exc
    if not math.isfinite(parsed):
        raise LowPriorSandboxError("INVALID_TIME", "time must be finite")
    return parsed


def _check_str_param(name: str, value: Any, max_len: int = MAX_PARAMETER_LENGTH) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise LowPriorSandboxError("INVALID_ARGUMENT", f"{name} must be a string")
    if len(value) > max_len:
        raise LowPriorSandboxError("INVALID_ARGUMENT", f"{name} exceeds {max_len} characters")
    return value


def tool_manifest(
    *,
    max_calls: int = 15,
    max_rows_per_call: int = 20,
    max_total_rows: int = 150,
    max_window_seconds: int = 7200,
) -> dict[str, Any]:
    """Minimal, zero-prior generic tool manifest (strict per-stream search, no global raw grep)."""
    return {
        "budget": {
            "max_calls": max_calls,
            "max_rows_per_call": max_rows_per_call,
            "max_total_rows": max_total_rows,
            "max_window_seconds": max_window_seconds,
        },
        "tools": {
            "list_log_streams": {
                "description": (
                    "List distinct raw log stream paths and event counts active in a time window, "
                    "ordered alphabetically by stream path. Counts as 1 tool call and 0 returned log rows."
                ),
                "parameters": {
                    "start_ts": "required; epoch seconds or ISO-8601 UTC timestamp",
                    "end_ts": "required; epoch seconds or ISO-8601 UTC timestamp (span <= max_window_seconds)",
                    "stream_filter": "optional; case-insensitive substring filter on log_stream path",
                    "limit": "optional; 1..100, default 50",
                    "offset": "optional; non-negative integer offset for pagination, default 0",
                },
            },
            "search_logs": {
                "description": (
                    "Search raw log lines within a single specified log_stream and time window, ordered by timestamp. "
                    "Each returned row contains only handle, timestamp, log_stream, and raw."
                ),
                "parameters": {
                    "start_ts": "required; epoch seconds or ISO-8601 UTC timestamp",
                    "end_ts": "required; epoch seconds or ISO-8601 UTC timestamp (span <= max_window_seconds)",
                    "log_stream": "required; exact log_stream path from initial_alert or list_log_streams",
                    "query": "optional; case-insensitive literal substring filter on raw log text",
                    "regex": "optional; case-insensitive regex matched against raw log text (<=128 chars)",
                    "limit": f"optional; 1..{max_rows_per_call}, default {max_rows_per_call}",
                    "offset": "optional; non-negative integer offset for pagination, default 0",
                },
            },
        },
    }


def openai_tool_schemas(max_rows_per_call: int = 20) -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": "list_log_streams",
                "description": (
                    "List distinct raw log stream paths and event counts active in a time window, "
                    "ordered alphabetically by stream path. Counts as 1 tool call and 0 returned log rows."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "start_ts": {"anyOf": [{"type": "number"}, {"type": "string"}]},
                        "end_ts": {"anyOf": [{"type": "number"}, {"type": "string"}]},
                        "stream_filter": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                        "offset": {"type": "integer", "minimum": 0},
                    },
                    "required": ["start_ts", "end_ts"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "search_logs",
                "description": (
                    "Search raw log lines within a single specified log_stream and time window, ordered by timestamp. "
                    "Each returned row contains only handle, timestamp, log_stream, and raw."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "start_ts": {"anyOf": [{"type": "number"}, {"type": "string"}]},
                        "end_ts": {"anyOf": [{"type": "number"}, {"type": "string"}]},
                        "log_stream": {"type": "string"},
                        "query": {"type": "string"},
                        "regex": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": max_rows_per_call},
                        "offset": {"type": "integer", "minimum": 0},
                    },
                    "required": ["start_ts", "end_ts", "log_stream"],
                },
            },
        },
    ]


class LowPriorSandboxSession:
    """Read-only generic raw-log session v2 compatible with `dynamic_scorer_v4`."""

    def __init__(
        self,
        db_path: str | Path,
        scenario: str,
        *,
        task_id: str = "",
        event_view: str = "events",
        max_calls: int = 15,
        max_rows_per_call: int = 20,
        max_total_rows: int = 150,
        max_window_seconds: int = 7200,
    ) -> None:
        self.db_path = Path(db_path).resolve()
        if not self.db_path.is_file():
            raise FileNotFoundError(f"database not found: {self.db_path}")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", event_view):
            raise ValueError(f"unsafe event_view: {event_view}")

        self.scenario = scenario
        self.task_id = task_id or scenario
        self.event_view = event_view
        self.session_nonce = secrets.token_hex(16)
        self.secret = secrets.token_bytes(32)

        self.max_calls = int(max_calls)
        self.max_rows_per_call = int(max_rows_per_call)
        self.max_total_rows = int(max_total_rows)
        self.max_window_seconds = int(max_window_seconds)

        self.calls = 0
        self.valid_calls = 0
        self.blocked_calls = 0
        self.returned = 0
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

    def __enter__(self) -> "LowPriorSandboxSession":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    @property
    def remaining_calls(self) -> int:
        return max(0, self.max_calls - self.calls)

    @property
    def remaining_rows(self) -> int:
        return max(0, self.max_total_rows - self.returned)

    def _effective_raw(self, row: Mapping[str, Any]) -> str:
        """Return authentic raw log text:
        1) Mask `bg-*` hostnames in background noise lines into matching enterprise hostnames.
        2) For frozen Windows Security 4624 JSON rows where `src_ip` was stored only in SQLite's
           column, re-embed `"ip_address"` into the raw JSON payload (read-only) so raw logs
           remain 100% faithful to native Windows EVTX.
        """
        raw = mask_bg_raw(str(row["raw"] or ""))
        sip = str(row["src_ip"] or "").strip()
        if sip and sip not in raw and '"event_id":4624' in raw and '"provider":"security"' in raw:
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict) and "ip_address" not in obj:
                    obj["ip_address"] = sip
                    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
            except Exception:
                pass
        return raw

    def _issue_handle(self, row: Mapping[str, Any]) -> str:
        payload = f"{self.session_nonce}|{self.task_id}|{row['id']}|{row['source_file']}|{row['line_no']}"
        digest = hmac.new(self.secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
        handle = f"h_{digest}"
        if handle not in self.issued:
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
                "raw": str(row["raw"] or ""),
            }
        return handle

    def resolve_handle(self, handle: str) -> dict[str, Any]:
        """Backend resolution used by `dynamic_scorer_v4` (keeps original frozen DB source_file/line_no)."""
        if handle not in self.issued:
            try:
                from sandbox_tools import SandboxError  # type: ignore
                raise SandboxError("UNKNOWN_HANDLE", f"handle not issued in this session: {handle}")
            except ImportError:
                raise LowPriorSandboxError("UNKNOWN_HANDLE", f"handle not issued in this session: {handle}")
        return dict(self.issued[handle])

    def _validate_window(self, start_ts: Any, end_ts: Any) -> tuple[float, float]:
        t0 = _parse_epoch(start_ts)
        t1 = _parse_epoch(end_ts)
        if t1 < t0:
            raise LowPriorSandboxError("INVALID_WINDOW", "end_ts must be >= start_ts")
        if (t1 - t0) > self.max_window_seconds:
            raise LowPriorSandboxError(
                "WINDOW_TOO_LARGE",
                f"query window exceeds max {self.max_window_seconds}s",
                {"span_seconds": round(t1 - t0, 3), "max_window_seconds": self.max_window_seconds},
            )
        return t0, t1

    def _record_block(self, code: str, message: str, details: Mapping[str, Any] | None = None) -> None:
        self.blocked_calls += 1
        self.blocked.append({
            "code": code,
            "message": message,
            "details": dict(details or {}),
        })

    def metrics(self) -> dict[str, Any]:
        list_calls = sum(1 for item in self.call_log if item.get("tool") == "list_log_streams")
        search_calls = sum(1 for item in self.call_log if item.get("tool") == "search_logs")
        return {
            "calls": self.calls,
            "valid_calls": self.valid_calls,
            "blocked_calls": self.blocked_calls,
            "list_calls": list_calls,
            "search_calls": search_calls,
            "returned_rows": self.returned,
            "issued_handles": len(self.issued),
            "remaining_calls": self.remaining_calls,
            "remaining_rows": self.remaining_rows,
            "max_calls": self.max_calls,
            "max_rows_per_call": self.max_rows_per_call,
            "max_total_rows": self.max_total_rows,
            "max_window_seconds": self.max_window_seconds,
        }

    def _check_call_budget(self, tool_name: str, args: dict[str, Any]) -> None:
        if self.calls >= self.max_calls:
            err = LowPriorSandboxError(
                "CALL_BUDGET_EXHAUSTED",
                f"tool call budget exceeded ({self.max_calls} calls)",
                {"max_calls": self.max_calls, "tool": tool_name},
            )
            self._record_block(err.code, err.message, err.details)
            raise err

    def dispatch(self, tool_name: str, args: Mapping[str, Any] | None) -> dict[str, Any]:
        if not isinstance(args, Mapping):
            raise LowPriorSandboxError("INVALID_ARGUMENT", "tool args must be a JSON object")
        if tool_name == "list_log_streams":
            allowed = {"start_ts", "end_ts", "stream_filter", "limit", "offset"}
            extra = set(args.keys()) - allowed
            if extra:
                raise LowPriorSandboxError("INVALID_ARGUMENT", f"unexpected parameters for list_log_streams: {sorted(extra)}")
            return self.list_log_streams(
                start_ts=args.get("start_ts"),
                end_ts=args.get("end_ts"),
                stream_filter=args.get("stream_filter"),
                limit=args.get("limit", 50),
                offset=args.get("offset", 0),
            )
        if tool_name == "search_logs":
            allowed = {"start_ts", "end_ts", "log_stream", "query", "regex", "limit", "offset"}
            extra = set(args.keys()) - allowed
            if extra:
                raise LowPriorSandboxError("INVALID_ARGUMENT", f"unexpected parameters for search_logs: {sorted(extra)}")
            return self.search_logs(
                start_ts=args.get("start_ts"),
                end_ts=args.get("end_ts"),
                log_stream=args.get("log_stream"),
                query=args.get("query"),
                regex=args.get("regex"),
                limit=args.get("limit", self.max_rows_per_call),
                offset=args.get("offset", 0),
            )
        raise LowPriorSandboxError("UNKNOWN_TOOL", f"unknown tool: {tool_name}; available tools: {list(TOOL_NAMES)}")

    def list_log_streams(
        self,
        *,
        start_ts: Any,
        end_ts: Any,
        stream_filter: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        call_args = {"start_ts": start_ts, "end_ts": end_ts, "stream_filter": stream_filter, "limit": limit, "offset": offset}
        self._check_call_budget("list_log_streams", call_args)
        t0, t1 = self._validate_window(start_ts, end_ts)
        sf = _check_str_param("stream_filter", stream_filter)
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
            raise LowPriorSandboxError("INVALID_ARGUMENT", "limit must be an integer between 1 and 100")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise LowPriorSandboxError("INVALID_ARGUMENT", "offset must be a non-negative integer")

        t_start = time.perf_counter()
        placeholders = ",".join("?" for _ in DEFENDER_SOURCES)
        sql = (
            f"SELECT source_file, COUNT(*) AS cnt "
            f"FROM {self.event_view} "
            f"WHERE source IN ({placeholders}) AND ts_epoch >= ? AND ts_epoch <= ? "
            f"GROUP BY source_file"
        )
        raw_rows = self._conn.execute(sql, [*DEFENDER_SOURCES, t0, t1]).fetchall()

        items = []
        sf_low = sf.lower() if sf else None
        for r in raw_rows:
            pub_stream = alias_stream(str(r["source_file"]))
            if sf_low and sf_low not in pub_stream.lower():
                continue
            items.append({"log_stream": pub_stream, "count": int(r["cnt"])})

        items.sort(key=lambda x: x["log_stream"].lower())
        total_matching = len(items)
        page = items[offset : offset + limit]
        truncated = (offset + limit) < total_matching

        self.calls += 1
        self.valid_calls += 1
        elapsed_ms = round((time.perf_counter() - t_start) * 1000, 1)
        result = {
            "tool": "list_log_streams",
            "stream_count": len(page),
            "total_matching_streams": total_matching,
            "offset": offset,
            "truncated": truncated,
            "streams": page,
            "budget": {
                "calls_used": self.calls,
                "remaining_calls": self.remaining_calls,
                "rows_used": self.returned,
                "remaining_rows": self.remaining_rows,
            },
        }
        self.call_log.append({
            "tool": "list_log_streams", "args": call_args, "returned_rows": 0,
            "stream_count": len(page), "total_matching_streams": total_matching, "elapsed_ms": elapsed_ms,
        })
        return result

    def search_logs(
        self,
        *,
        start_ts: Any,
        end_ts: Any,
        log_stream: str | None = None,
        query: str | None = None,
        regex: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        call_args = {
            "start_ts": start_ts, "end_ts": end_ts, "log_stream": log_stream,
            "query": query, "regex": regex, "limit": limit, "offset": offset,
        }
        self._check_call_budget("search_logs", call_args)
        t0, t1 = self._validate_window(start_ts, end_ts)
        ls = _check_str_param("log_stream", log_stream)
        if not ls:
            raise LowPriorSandboxError(
                "MISSING_LOG_STREAM",
                "log_stream is required; pass an exact log_stream path from initial_alert or list_log_streams",
            )
        q = _check_str_param("query", query)
        rx_str = _check_str_param("regex", regex, max_len=MAX_REGEX_LENGTH)
        rx_compiled = None
        if rx_str:
            try:
                rx_compiled = re.compile(rx_str, re.IGNORECASE)
            except re.error as exc:
                raise LowPriorSandboxError("INVALID_REGEX", f"invalid regex: {exc}") from exc
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= self.max_rows_per_call):
            raise LowPriorSandboxError("INVALID_ARGUMENT", f"limit must be an integer between 1 and {self.max_rows_per_call}")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise LowPriorSandboxError("INVALID_ARGUMENT", "offset must be a non-negative integer")

        if self.remaining_rows <= 0:
            err = LowPriorSandboxError(
                "ROW_BUDGET_EXHAUSTED",
                f"total row budget exceeded ({self.max_total_rows} rows)",
                {"max_total_rows": self.max_total_rows, "tool": "search_logs"},
            )
            self._record_block(err.code, err.message, err.details)
            raise err

        db_source_file = unalias_stream(ls)
        eff_limit = min(limit, self.remaining_rows)
        t_start = time.perf_counter()
        placeholders = ",".join("?" for _ in DEFENDER_SOURCES)
        where = [f"source IN ({placeholders})", "ts_epoch >= ?", "ts_epoch <= ?", "source_file = ?"]
        params: list[Any] = [*DEFENDER_SOURCES, t0, t1, db_source_file]
        if q:
            q_db = unmask_bg_query(q)
            where.append(
                "(instr(lower(raw), lower(?)) > 0 OR instr(lower(raw), lower(?)) > 0 "
                "OR (instr(raw, '\"event_id\":4624') > 0 AND instr(lower(coalesce(src_ip, '')), lower(?)) > 0))"
            )
            params.extend([q, q_db, q])

        sql = (
            f"SELECT id, source, host, source_file, line_no, ts, ts_epoch, src_ip, dst_ip, pid, raw "
            f"FROM {self.event_view} WHERE {' AND '.join(where)} "
            f"ORDER BY ts_epoch ASC, id ASC"
        )

        matched_rows: list[sqlite3.Row] = []
        truncated = False
        if rx_compiled is None:
            sql_paged = sql + " LIMIT ? OFFSET ?"
            fetched = self._conn.execute(sql_paged, [*params, eff_limit + 1, offset]).fetchall()
            truncated = len(fetched) > eff_limit
            matched_rows = fetched[:eff_limit]
        else:
            cur = self._conn.execute(sql, params)
            skipped = 0
            scanned = 0
            max_scan = 200_000
            for row in cur:
                scanned += 1
                if rx_compiled.search(self._effective_raw(row)):
                    if skipped < offset:
                        skipped += 1
                        continue
                    if len(matched_rows) < eff_limit:
                        matched_rows.append(row)
                    else:
                        truncated = True
                        break
                if scanned >= max_scan:
                    truncated = True
                    break

        public_rows = []
        for row in matched_rows:
            handle = self._issue_handle(row)
            public_rows.append({
                "handle": handle,
                "timestamp": str(row["ts"] or ""),
                "log_stream": alias_stream(str(row["source_file"] or "")),
                "raw": self._effective_raw(row),
            })

        self.calls += 1
        self.valid_calls += 1
        self.returned += len(public_rows)
        elapsed_ms = round((time.perf_counter() - t_start) * 1000, 1)

        result = {
            "tool": "search_logs",
            "log_stream": ls,
            "returned": len(public_rows),
            "truncated": truncated,
            "offset": offset,
            "rows": public_rows,
            "budget": {
                "calls_used": self.calls,
                "remaining_calls": self.remaining_calls,
                "rows_used": self.returned,
                "remaining_rows": self.remaining_rows,
            },
        }
        self.call_log.append({
            "tool": "search_logs", "args": call_args, "returned_rows": len(public_rows),
            "truncated": truncated, "elapsed_ms": elapsed_ms,
        })
        return result
