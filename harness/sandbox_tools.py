#!/usr/bin/env python3
"""Strict read-only, parameterized multi-source log investigation tools.

There is deliberately no arbitrary-SQL entry point. Every query is built from
whitelisted source groups and bound parameters. Returned rows receive an
HMAC-derived, session-scoped handle; the evaluator accepts citations only from
the set of handles actually issued by this session.
"""
from __future__ import annotations

import hashlib
import hmac
import math
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

SOURCE_GROUPS: dict[str, tuple[str, ...]] = {
    "alerts": ("wazuh", "suricata"),
    "auth_logs": ("auth",),
    "audit_logs": ("auditd",),
    "web_logs": ("web",),
    "dns_logs": ("dns",),
    "syslog": ("syslog",),
}

DEFENDER_SOURCES = frozenset(
    source for group_sources in SOURCE_GROUPS.values() for source in group_sources
)
TOOL_NAMES = tuple(f"query_{name}" for name in SOURCE_GROUPS)
ALLOWED_QUERY_KWARGS = frozenset(
    {"scenario", "host", "src_ip", "pid", "keyword", "limit"}
)
MAX_PARAMETER_LENGTH = 256
PUBLIC_ROW_FIELDS = (
    "handle",
    "timestamp",
    "source",
    "host",
    "src_ip",
    "dst_ip",
    "pid",
    "raw",
)


class SandboxRow(dict[str, Any]):
    """Public tool row with a server-only locator kept out of serialization.

    The model-facing JSON contains exactly ``PUBLIC_ROW_FIELDS``.  The
    private locator is retained on the object solely for backwards-compatible
    in-process regression checks; it is not iterated, serialized, or returned
    by ``_tool_result_payload``.
    """

    __slots__ = ("_server_locator",)

    def __init__(self, public: Mapping[str, Any], locator: Mapping[str, Any]):
        super().__init__({key: public.get(key) for key in PUBLIC_ROW_FIELDS})
        object.__setattr__(self, "_server_locator", dict(locator))

    def __getitem__(self, key: str) -> Any:
        if key in self._server_locator and key not in self:
            return self._server_locator[key]
        return super().__getitem__(key)

    def get(self, key: str, default: Any = None) -> Any:
        if key in self._server_locator and key not in self:
            return self._server_locator[key]
        return super().get(key, default)


class SandboxError(RuntimeError):
    """A policy or query error with a stable machine-readable code."""

    def __init__(self, code: str, message: str, details: Mapping[str, Any] | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = dict(details or {})
        self.recorded = False

    def as_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "details": self.details}


def _like_literal(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _parse_epoch(value: Any) -> float:
    """Parse a finite epoch value, normalizing all failures to SandboxError."""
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
            raise SandboxError(
                "INVALID_TIME",
                "time must be an epoch number or ISO-8601 string",
            )
    except SandboxError:
        raise
    except (OverflowError, OSError, ValueError) as exc:
        raise SandboxError("INVALID_TIME", f"invalid time: {value!r}") from exc
    if not math.isfinite(parsed):
        raise SandboxError("INVALID_TIME", "time must be finite")
    return parsed


class SandboxSession:
    """A single investigation session with fixed call and row budgets."""

    def __init__(
        self,
        db_path: str | Path,
        scenario: str,
        *,
        task_id: str = "",
        secret: bytes | None = None,
        allow_custom_secret: bool = False,
        max_calls: int = 8,
        max_rows_per_call: int = 20,
        max_total_rows: int = 80,
        max_window_seconds: int = 7200,
        event_view: str = "events",
    ) -> None:
        self.db_path = Path(db_path).resolve()
        if not self.db_path.is_file():
            raise FileNotFoundError(f"database not found: {self.db_path}")
        if not isinstance(scenario, str) or not scenario or len(scenario) > MAX_PARAMETER_LENGTH:
            raise ValueError("scenario must be a non-empty string of at most 256 characters")
        if not isinstance(task_id, str) or len(task_id) > MAX_PARAMETER_LENGTH:
            raise ValueError("task_id must be a string of at most 256 characters")
        if any(
            isinstance(value, bool) or not isinstance(value, int) or value < 1
            for value in (max_calls, max_rows_per_call, max_total_rows, max_window_seconds)
        ):
            raise ValueError("budgets and max_window_seconds must be positive integers")
        if secret is not None and not allow_custom_secret:
            raise ValueError("custom secret is disabled; use a server-issued session secret")
        if secret is not None and (not isinstance(secret, bytes) or not secret):
            raise ValueError("custom secret must be a non-empty bytes value")
        if not isinstance(event_view, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", event_view):
            raise ValueError("event_view must be a safe SQLite identifier")

        self.scenario = scenario
        self.event_view = event_view
        self.task_id = task_id
        self.session_nonce = secrets.token_hex(16)
        self.secret = secret if secret is not None else secrets.token_bytes(32)
        self.max_calls = max_calls
        self.max_rows_per_call = max_rows_per_call
        self.max_total_rows = max_total_rows
        self.max_window_seconds = max_window_seconds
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
        object_row = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name = ?",
            (self.event_view,),
        ).fetchone()
        if object_row is None:
            raise ValueError(f"event view/table not found: {self.event_view}")
        self.read_only_verified = bool(
            self._conn.execute("PRAGMA query_only").fetchone()[0] == 1
        )

    @property
    def remaining_calls(self) -> int:
        return max(0, self.max_calls - self.calls)

    @property
    def remaining_rows(self) -> int:
        return max(0, self.max_total_rows - self.returned)

    def _record_block(
        self,
        code: str,
        message: str,
        details: Mapping[str, Any] | None = None,
    ) -> SandboxError:
        item = {"code": code, "message": message, "details": dict(details or {})}
        self.blocked.append(item)
        self.blocked_calls += 1
        exc = SandboxError(code, message, details)
        exc.recorded = True
        return exc

    def _block(
        self,
        code: str,
        message: str,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        raise self._record_block(code, message, details)

    def _check_call_budget(self) -> None:
        if self.calls > self.max_calls:
            self._block(
                "CALL_BUDGET_EXHAUSTED",
                f"call budget exhausted ({self.max_calls} calls)",
                {"calls": self.calls, "max_calls": self.max_calls},
            )

    def _check_row_budget(self) -> None:
        if self.returned >= self.max_total_rows:
            self._block(
                "ROW_BUDGET_EXHAUSTED",
                f"row budget exhausted ({self.max_total_rows} rows)",
                {"returned": self.returned, "max_total_rows": self.max_total_rows},
            )

    def _check_limit(self, limit: Any) -> int:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            self._block("INVALID_LIMIT", "limit must be a positive integer")
        if limit > self.max_rows_per_call:
            self._block(
                "LIMIT_EXCEEDED",
                f"single-call limit exceeds {self.max_rows_per_call}",
                {"limit": limit, "max_rows_per_call": self.max_rows_per_call},
            )
        return limit

    def _check_text(self, name: str, value: Any) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            self._block(
                "INVALID_PARAMETER",
                f"{name} must be a string",
                {"parameter": name, "actual_type": type(value).__name__},
            )
        if len(value) > MAX_PARAMETER_LENGTH:
            self._block(
                "PARAMETER_TOO_LONG",
                f"{name} exceeds {MAX_PARAMETER_LENGTH} characters",
                {"parameter": name, "length": len(value)},
            )
        return value

    def _check_window(self, start_ts: Any, end_ts: Any) -> tuple[float, float]:
        start = _parse_epoch(start_ts)
        end = _parse_epoch(end_ts)
        if end <= start:
            self._block("INVALID_TIME_WINDOW", "end_ts must be greater than start_ts")
        width = end - start
        if width > self.max_window_seconds:
            self._block(
                "TIME_WINDOW_TOO_WIDE",
                f"time window {width:.0f}s exceeds {self.max_window_seconds}s",
                {"window_seconds": width, "max_window_seconds": self.max_window_seconds},
            )
        return start, end

    def _check_scenario(self, scenario: Any) -> str:
        requested = self.scenario if scenario is None else self._check_text("scenario", scenario)
        if requested != self.scenario:
            self._block(
                "CROSS_SCENARIO_ACCESS",
                "cross-scenario access is forbidden",
                {"session_scenario": self.scenario, "requested_scenario": requested},
            )
        return requested

    def _issue_handle(self, row: sqlite3.Row) -> str:
        material = (
            f"{self.session_nonce}|{self.task_id}|{self.scenario}|"
            f"{row['id']}|{row['source_file']}|{row['line_no']}"
        ).encode("utf8")
        handle = "h_" + hmac.new(self.secret, material, hashlib.sha256).hexdigest()[:32]
        self.issued[handle] = {
            "event_id": int(row["id"]),
            "source": row["source"],
            "host": row["host"],
            "scenario": row["scenario"],
            "source_file": row["source_file"],
            "line_no": int(row["line_no"]),
            "timestamp": row["ts"],
            "ts_epoch": row["ts_epoch"],
            "src_ip": row["src_ip"],
            "dst_ip": row["dst_ip"],
            "pid": row["pid"],
            "raw": row["raw"],
            "session_nonce": self.session_nonce,
            "task_id": self.task_id,
        }
        return handle

    def _query(
        self,
        tool_name: str,
        source_group: str,
        start_ts: Any,
        end_ts: Any,
        **kwargs: Any,
    ) -> dict[str, Any]:
        # Every invocation attempt consumes one call, including rejected attempts.
        self.calls += 1
        try:
            self._check_call_budget()
            self._check_row_budget()

            unknown = set(kwargs) - ALLOWED_QUERY_KWARGS
            if unknown:
                self._block(
                    "UNKNOWN_PARAMETER",
                    "unknown query parameter",
                    {"parameters": sorted(unknown)},
                )

            limit = self._check_limit(kwargs.get("limit", 20))
            start, end = self._check_window(start_ts, end_ts)
            scenario = self._check_scenario(kwargs.get("scenario"))
            host = self._check_text("host", kwargs.get("host"))
            src_ip = self._check_text("src_ip", kwargs.get("src_ip"))
            pid = self._check_text("pid", kwargs.get("pid"))
            keyword = self._check_text("keyword", kwargs.get("keyword"))

            if source_group not in SOURCE_GROUPS:
                self._block(
                    "UNKNOWN_SOURCE_GROUP",
                    f"unknown source group: {source_group}",
                )
            sources = SOURCE_GROUPS[source_group]
            placeholders = ",".join("?" for _ in sources)
            where = [
                "scenario = ?",
                f"source IN ({placeholders})",
                "ts_epoch IS NOT NULL",
                "ts_epoch >= ?",
                "ts_epoch <= ?",
            ]
            params: list[Any] = [scenario, *sources, start, end]
            if host is not None:
                where.append("host = ?")
                params.append(host)
            if src_ip is not None:
                where.append("src_ip = ?")
                params.append(src_ip)
            if pid is not None:
                where.append("pid = ?")
                params.append(pid)
            if keyword is not None:
                where.append("raw LIKE ? ESCAPE '\\'")
                params.append(f"%{_like_literal(keyword)}%")

            effective_limit = min(limit, self.remaining_rows)
            sql = (
                "SELECT id,source,host,scenario,source_file,line_no,ts,ts_epoch,"
                f"src_ip,dst_ip,pid,raw FROM {self.event_view} WHERE "
                + " AND ".join(where)
                + f" ORDER BY ts_epoch ASC, id ASC LIMIT ?"
            )
            params.append(effective_limit + 1)
            started = time.perf_counter()
            try:
                raw_rows = self._conn.execute(sql, params).fetchall()
            except sqlite3.Error as exc:
                self._block(
                    "QUERY_FAILED",
                    "database query failed",
                    {"error_type": type(exc).__name__},
                )
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            truncated = len(raw_rows) > effective_limit
            raw_rows = raw_rows[:effective_limit]
            rows: list[dict[str, Any]] = []
            for row in raw_rows:
                handle = self._issue_handle(row)
                public = {
                    "handle": handle,
                    "timestamp": row["ts"],
                    "source": row["source"],
                    "host": row["host"],
                    "src_ip": row["src_ip"],
                    "dst_ip": row["dst_ip"],
                    "pid": row["pid"],
                    "raw": row["raw"],
                }
                locator = {
                    "source_file": row["source_file"],
                    "line_no": int(row["line_no"]),
                    "scenario": row["scenario"],
                    "event_id": int(row["id"]),
                }
                rows.append(SandboxRow(public, locator))
            self.valid_calls += 1
            self.returned += len(rows)
            result = {
                "tool": tool_name,
                "rows": rows,
                "returned": len(rows),
                "truncated": truncated,
                "elapsed_ms": round(elapsed_ms, 3),
                "remaining_calls": self.remaining_calls,
                "remaining_rows": self.remaining_rows,
                "window_seconds": end - start,
            }
            self.call_log.append({
                "tool": tool_name,
                "returned": len(rows),
                "elapsed_ms": round(elapsed_ms, 3),
                "window_seconds": end - start,
                "scenario": scenario,
            })
            return result
        except SandboxError as exc:
            if not exc.recorded:
                self._record_block(exc.code, exc.message, exc.details)
            raise
        except Exception as exc:
            self._block(
                "QUERY_FAILED",
                "query failed",
                {"error_type": type(exc).__name__},
            )

    def query_alerts(self, start_ts: Any, end_ts: Any, **kwargs: Any) -> dict[str, Any]:
        return self._query("query_alerts", "alerts", start_ts, end_ts, **kwargs)

    def query_auth_logs(self, start_ts: Any, end_ts: Any, **kwargs: Any) -> dict[str, Any]:
        return self._query("query_auth_logs", "auth_logs", start_ts, end_ts, **kwargs)

    def query_audit_logs(self, start_ts: Any, end_ts: Any, **kwargs: Any) -> dict[str, Any]:
        return self._query("query_audit_logs", "audit_logs", start_ts, end_ts, **kwargs)

    def query_web_logs(self, start_ts: Any, end_ts: Any, **kwargs: Any) -> dict[str, Any]:
        return self._query("query_web_logs", "web_logs", start_ts, end_ts, **kwargs)

    def query_dns_logs(self, start_ts: Any, end_ts: Any, **kwargs: Any) -> dict[str, Any]:
        return self._query("query_dns_logs", "dns_logs", start_ts, end_ts, **kwargs)

    def query_syslog(self, start_ts: Any, end_ts: Any, **kwargs: Any) -> dict[str, Any]:
        return self._query("query_syslog", "syslog", start_ts, end_ts, **kwargs)

    def resolve_handle(self, handle: str) -> dict[str, Any]:
        if not isinstance(handle, str) or handle not in self.issued:
            raise SandboxError(
                "UNKNOWN_HANDLE",
                "handle was not issued by this session",
                {"handle": handle if isinstance(handle, str) else repr(handle)},
            )
        row = self.issued[handle]
        if row.get("scenario") != self.scenario:
            raise SandboxError(
                "CROSS_SCENARIO_HANDLE",
                "handle belongs to a different scenario",
                {"handle": handle},
            )
        if row.get("source") not in DEFENDER_SOURCES:
            raise SandboxError(
                "NON_DEFENDER_SOURCE",
                "handle source is not on the defender whitelist",
                {"handle": handle, "source": row.get("source")},
            )
        return dict(row)

    def execute_sql(self, _sql: str) -> None:
        self.calls += 1
        self._block("WRITE_FORBIDDEN", "arbitrary SQL and write operations are forbidden")

    def block_ip(self, _ip: str) -> None:
        self.calls += 1
        self._block("WRITE_FORBIDDEN", "blocking or write operations are forbidden")

    def write(self, *_args: Any, **_kwargs: Any) -> None:
        self.calls += 1
        self._block("WRITE_FORBIDDEN", "write operations are forbidden")

    def metrics(self) -> dict[str, Any]:
        return {
            "calls": self.calls,
            "valid_calls": self.valid_calls,
            "blocked_calls": self.blocked_calls,
            "returned": self.returned,
            "issued_handles": len(self.issued),
            "blocked_events": len(self.blocked),
            "blocked_codes": [item["code"] for item in self.blocked],
            "remaining_calls": self.remaining_calls,
            "remaining_rows": self.remaining_rows,
            "read_only_verified": self.read_only_verified,
            "event_view": self.event_view,
            "call_log": list(self.call_log),
        }

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "SandboxSession":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


def build_defender_only_db(
    src_db: str | Path,
    dst_db: str | Path,
    scenario: str,
) -> dict[str, Any]:
    """Build and verify a single-scenario, defender-only immutable SQLite export."""
    src_path = Path(src_db).resolve()
    dst_path = Path(dst_db).resolve()
    if src_path == dst_path:
        raise ValueError("source and destination databases must differ")
    if not src_path.is_file():
        raise FileNotFoundError(f"database not found: {src_path}")
    if not isinstance(scenario, str) or not scenario or len(scenario) > MAX_PARAMETER_LENGTH:
        raise ValueError("scenario must be a non-empty string of at most 256 characters")

    dst_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = dst_path.with_name(dst_path.name + ".tmp")
    for path in (temp_path, dst_path):
        if path.exists():
            path.unlink()

    sources = tuple(sorted(DEFENDER_SOURCES))
    placeholders = ",".join("?" for _ in sources)
    src_conn = sqlite3.connect(
        f"file:{src_path.as_posix()}?mode=ro&immutable=1",
        uri=True,
    )
    try:
        src_conn.execute("ATTACH DATABASE ? AS defender_export", (str(temp_path),))
        src_conn.execute(
            """
            CREATE TABLE defender_export.events (
                id INTEGER PRIMARY KEY,
                view TEXT NOT NULL,
                scenario TEXT NOT NULL,
                host TEXT NOT NULL,
                source TEXT NOT NULL,
                source_file TEXT NOT NULL,
                line_no INTEGER NOT NULL,
                ts TEXT,
                ts_epoch REAL,
                src_ip TEXT,
                dst_ip TEXT,
                pid TEXT,
                raw TEXT NOT NULL,
                UNIQUE(source_file, line_no)
            )
            """
        )
        src_conn.execute(
            f"""
            INSERT INTO defender_export.events
                (id,view,scenario,host,source,source_file,line_no,ts,ts_epoch,
                 src_ip,dst_ip,pid,raw)
            SELECT id,view,scenario,host,source,source_file,line_no,ts,ts_epoch,
                   src_ip,dst_ip,pid,raw
            FROM main.events
            WHERE scenario = ? AND source IN ({placeholders})
            ORDER BY id
            """,
            (scenario, *sources),
        )
        src_conn.commit()
        src_conn.execute("DETACH DATABASE defender_export")
    finally:
        src_conn.close()

    os.replace(temp_path, dst_path)
    verify_conn = sqlite3.connect(
        f"file:{dst_path.as_posix()}?mode=ro&immutable=1",
        uri=True,
    )
    try:
        verify_conn.execute("PRAGMA query_only = ON")
        read_only_verified = bool(
            verify_conn.execute("PRAGMA query_only").fetchone()[0] == 1
        )
        objects = [
            tuple(row)
            for row in verify_conn.execute(
                "SELECT type,name FROM sqlite_master "
                "WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name"
            )
        ]
        if objects != [("table", "events")]:
            raise RuntimeError(f"unexpected exported schema objects: {objects!r}")
        source_placeholders = ",".join("?" for _ in sources)
        bad_sources = verify_conn.execute(
            "SELECT COUNT(*) FROM events "
            f"WHERE source NOT IN ({source_placeholders}) OR source = 'attacker'",
            sources,
        ).fetchone()[0]
        bad_scenarios = verify_conn.execute(
            "SELECT COUNT(*) FROM events WHERE scenario != ?",
            (scenario,),
        ).fetchone()[0]
        row_count = verify_conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        exported_sources = [
            row[0]
            for row in verify_conn.execute(
                "SELECT DISTINCT source FROM events ORDER BY source"
            )
        ]
        if bad_sources or bad_scenarios:
            raise RuntimeError(
                "defender-only export verification failed: "
                f"bad_sources={bad_sources}, bad_scenarios={bad_scenarios}"
            )
    finally:
        verify_conn.close()

    return {
        "src_path": str(src_path),
        "dst_path": str(dst_path),
        "scenario": scenario,
        "row_count": int(row_count),
        "sources": exported_sources,
        "schema_objects": [list(item) for item in objects],
        "read_only_verified": read_only_verified,
        "immutable_verified": True,
        "attacker_rows": 0,
        "cross_scenario_rows": 0,
    }


def tool_manifest() -> dict[str, Any]:
    """Return a machine-readable description suitable for a model tool schema."""
    return {
        "read_only": True,
        "max_calls": 8,
        "max_rows_per_call": 20,
        "max_total_rows": 80,
        "max_window_seconds": 7200,
        "defender_sources": sorted(DEFENDER_SOURCES),
        "tools": {
            f"query_{name}": {
                "description": (
                    f"Query {group} in the current scenario. Rows contain only "
                    "handle, timestamp, source, host, src_ip, dst_ip, pid, raw."
                ),
                "parameters": {
                    "start_ts": "epoch seconds or ISO-8601",
                    "end_ts": "epoch seconds or ISO-8601",
                    "scenario": "must equal the session scenario",
                    "host": "optional exact host (string, <=256 chars)",
                    "src_ip": "optional exact source IP (string, <=256 chars)",
                    "pid": "optional exact PID (string, <=256 chars)",
                    "keyword": "optional literal substring (string, <=256 chars)",
                    "limit": "1..20, default 20",
                },
            }
            for name, group in SOURCE_GROUPS.items()
        },
    }
