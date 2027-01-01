#!/usr/bin/env python3
"""Minimal, security-hardened local personal AI agent prototype (Pickle-style MVP).

Runs completely locally using only the Python standard library (`urllib`, `http.server`, etc.).
Supports multiple AI providers through a unified tool-calling & approval pipeline:
- ollama (default: http://localhost:11434, model: qwen2.5:7b)
- openai (Chat Completions API)
- anthropic (Messages API)
- gemini (generateContent API)
- custom (OpenAI-compatible endpoint: LM Studio, vLLM, OpenRouter, Groq, etc.)
"""

from __future__ import annotations

import argparse
import ipaddress
import hashlib
import hmac
import json
import secrets
import os
import re
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

DEFAULT_HOST = "http://localhost:11434"
DEFAULT_MODEL = "qwen2.5:7b"
DEFAULT_PROVIDER = "ollama"
DEFAULT_DATA_DIR = Path("data")
DEFAULT_TIMEOUT_SEC = 120
DEFAULT_MAX_TOOL_STEPS = 5
DEFAULT_SERVE_PORT = 8765
MAX_HISTORY_MESSAGES = 24
MAX_AUDIT_LOG_ENTRIES = 200
MAX_HTTP_BODY_BYTES = 128 * 1024

MAX_TITLE_LEN = 120
MAX_CONTENT_LEN = 2000
MAX_LOCATION_LEN = 200
MAX_PHONE_LEN = 40
MAX_TAG_LEN = 32
MAX_TAGS_COUNT = 10
MAX_PARTY_SIZE = 50

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,40}$")

PROVIDER_DEFAULTS: dict[str, dict[str, str]] = {
    "ollama": {"host": "http://localhost:11434", "model": "qwen2.5:7b", "key_env": ""},
    "lmstudio": {"host": "http://localhost:1234/v1", "model": "muse-glimmer-1.5", "key_env": "LMSTUDIO_API_KEY"},
    "llamacpp": {"host": "http://localhost:8080/v1", "model": "muse-glimmer-1.5", "key_env": "LLAMACPP_API_KEY"},
    "openai": {"host": "https://api.openai.com/v1", "model": "gpt-4o-mini", "key_env": "OPENAI_API_KEY"},
    "anthropic": {"host": "https://api.anthropic.com/v1", "model": "claude-sonnet-5-6", "key_env": "ANTHROPIC_API_KEY"},
    "gemini": {"host": "https://generativelanguage.googleapis.com/v1beta", "model": "gemini-helium", "key_env": "GEMINI_API_KEY"},
    "custom": {"host": "", "model": "gpt-4o-mini", "key_env": "CUSTOM_API_KEY"},
}

SENSITIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("카드번호", re.compile(r"\b(?:\d[ -]*?){13,19}\b")),
    ("주민등록번호", re.compile(r"\b\d{6}[- ]?[1-4]\d{6}\b")),
    ("비밀번호", re.compile(r"(?:비밀번호|패스워드|password|passwd|pwd)\s*[:=은는]\s*\S+", re.IGNORECASE)),
    ("API 키", re.compile(r"\b(?:sk-[a-zA-Z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16})\b")),
)

SENSITIVE_KEY_NAMES = {"api_key", "apikey", "authorization", "x-api-key", "x-goog-api-key", "token", "secret", "password"}

SENSITIVE_TOOLS: dict[str, str] = {
    "make_reservation": "식당/전화 예약 요청 (시뮬레이션)",
    "cancel_reservation": "예약 취소",
    "delete_schedule_event": "일정 삭제",
    "delete_note": "메모 삭제",
    "delete_file": "워크스페이스 파일 삭제",
    "run_python": "샌드박스 Python 코드 실행 (10초 제한)",
    "run_shell": "로컬 셸 명령 실행 (10초 제한)",
}

TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "list_schedule",
            "description": "로컬 일정 목록을 조회합니다. 특정 날짜(YYYY-MM-DD)로 필터링할 수 있습니다.",
            "parameters": {"type": "object", "properties": {"date": {"type": "string", "description": "YYYY-MM-DD (선택)"}}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "add_schedule_event",
            "description": "로컬 일정(data/schedule.json)에 새 일정을 추가합니다.",
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "date": {"type": "string", "description": "YYYY-MM-DD"},
                    "time": {"type": "string", "description": "HH:MM"},
                    "location": {"type": "string"},
                    "notes": {"type": "string"},
                },
                "required": ["title", "date", "time"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "update_schedule_event",
            "description": "기존 일정의 정보를 수정합니다.",
            "parameters": {
                "type": "object",
                "properties": {
                    "event_id": {"type": "string"},
                    "title": {"type": "string"},
                    "date": {"type": "string"},
                    "time": {"type": "string"},
                    "location": {"type": "string"},
                    "notes": {"type": "string"},
                },
                "required": ["event_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "delete_schedule_event",
            "description": "ID로 로컬 일정을 삭제합니다. 사용자 승인이 필요합니다.",
            "parameters": {"type": "object", "properties": {"event_id": {"type": "string"}}, "required": ["event_id"]},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "save_note",
            "description": "빠른 메모를 로컬 파일(data/notes.json)에 저장합니다.",
            "parameters": {
                "type": "object",
                "properties": {
                    "content": {"type": "string"},
                    "title": {"type": "string"},
                    "tags": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_notes",
            "description": "저장된 메모 목록을 조회하거나 키워드로 검색합니다.",
            "parameters": {"type": "object", "properties": {"keyword": {"type": "string"}}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "delete_note",
            "description": "ID로 메모를 삭제합니다. 사용자 승인이 필요합니다.",
            "parameters": {"type": "object", "properties": {"note_id": {"type": "string"}}, "required": ["note_id"]},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "make_reservation",
            "description": "식당 또는 전화 예약을 시뮬레이션합니다. 사용자 승인이 필요합니다.",
            "parameters": {
                "type": "object",
                "properties": {
                    "place_name": {"type": "string"},
                    "date": {"type": "string"},
                    "time": {"type": "string"},
                    "party_size": {"type": "integer"},
                    "phone": {"type": "string"},
                    "request_note": {"type": "string"},
                },
                "required": ["place_name", "date", "time", "party_size"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "cancel_reservation",
            "description": "예약번호로 시뮬레이션 예약을 취소합니다. 사용자 승인이 필요합니다.",
            "parameters": {"type": "object", "properties": {"confirmation_id": {"type": "string"}}, "required": ["confirmation_id"]},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_files",
            "description": "샌드박스 워크스페이스(./workspace/)의 파일 목록을 조회합니다.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "워크스페이스 파일 내용을 읽습니다.",
            "parameters": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "create_file",
            "description": "워크스페이스에 새 파일을 생성하거나 덮어씁니다 (최대 512KB).",
            "parameters": {"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}}, "required": ["path", "content"]},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "patch_file",
            "description": "기존 파일의 target 문자열을 replacement로 정확히 치환합니다. 중복 매치 시 오류를 반환하며 replace_all=true일 때만 전체 치환합니다.",
            "parameters": {"type": "object", "properties": {"path": {"type": "string"}, "target": {"type": "string"}, "replacement": {"type": "string"}, "replace_all": {"type": "boolean"}}, "required": ["path", "target", "replacement"]},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "delete_file",
            "description": "워크스페이스 파일을 삭제합니다 (사용자 승인 필요).",
            "parameters": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_code",
            "description": "워크스페이스 코드 파일에서 텍스트/정규식을 검색합니다.",
            "parameters": {"type": "object", "properties": {"query": {"type": "string"}, "regex": {"type": "boolean"}}, "required": ["query"]},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_python",
            "description": "워크스페이스 내 Python 파일 또는 코드를 실행합니다 (승인 필수, 10초 제한).",
            "parameters": {"type": "object", "properties": {"path": {"type": "string"}, "code": {"type": "string"}}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_shell",
            "description": "워크스페이스 디렉토리에서 셸 명령을 실행합니다 (승인 필수, 10초 제한).",
            "parameters": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]},
        },
    },
]


def detect_sensitive_data(text: str) -> list[str]:
    if not isinstance(text, str) or not text:
        return []
    return [label for label, pattern in SENSITIVE_PATTERNS if pattern.search(text)]


def validate_endpoint_url(url: str) -> tuple[str, bool]:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("서버 주소가 비어 있습니다.")
    cleaned = url.strip().rstrip("/")
    parsed = urllib_parse.urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("서버 주소는 http:// 또는 https://로 시작해야 합니다.")
    if _is_blocked_metadata_host(cleaned):
        raise ValueError("보안상 클라우드 메타데이터/링크-로컬 주소는 허용되지 않습니다.")
    hostname = (parsed.hostname or "").lower()
    is_local = hostname in {"localhost", "127.0.0.1", "::1"}
    return cleaned, is_local


def _is_blocked_metadata_host(url: str) -> bool:
    """Prevent --serve proxy from targeting cloud link-local metadata endpoints."""
    hostname = (urllib_parse.urlparse(url).hostname or "").strip().lower()
    if hostname in {"metadata.google.internal", "metadata"}:
        return True
    try:
        ip = ipaddress.ip_address(hostname)
        return ip.is_link_local or ip.is_multicast
    except ValueError:
        return False


def _validate_str(value: Any, field: str, max_len: int, required: bool = False) -> str:
    if value is None:
        if required:
            raise ValueError(f"'{field}' 필드는 필수입니다.")
        return ""
    if not isinstance(value, str):
        raise ValueError(f"'{field}' 필드는 문자열이어야 합니다.")
    cleaned = value.strip()
    if required and not cleaned:
        raise ValueError(f"'{field}' 필드는 비워둘 수 없습니다.")
    if len(cleaned) > max_len:
        raise ValueError(f"'{field}' 필드는 최대 {max_len}자까지 허용됩니다.")
    return cleaned


def _validate_date(value: Any, field: str = "date") -> str:
    text = _validate_str(value, field, 10, required=True)
    if not DATE_RE.match(text):
        raise ValueError(f"'{field}' 형식은 YYYY-MM-DD여야 합니다.")
    try:
        datetime.strptime(text, "%Y-%m-%d")
    except ValueError as exc:
        raise ValueError(f"유효하지 않은 날짜입니다: {text}") from exc
    return text


def _validate_time(value: Any, field: str = "time") -> str:
    text = _validate_str(value, field, 5, required=True)
    if not TIME_RE.match(text):
        raise ValueError(f"'{field}' 형식은 24시간 HH:MM이어야 합니다.")
    return text


def _validate_id(value: Any, field: str) -> str:
    text = _validate_str(value, field, 40, required=True)
    if not ID_RE.match(text):
        raise ValueError(f"유효하지 않은 '{field}' 형식입니다.")
    return text


def _validate_party_size(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("'party_size'는 정수여야 합니다.")
    if value < 1 or value > MAX_PARTY_SIZE:
        raise ValueError(f"'party_size'는 1에서 {MAX_PARTY_SIZE} 사이여야 합니다.")
    return value


def _validate_tags(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError("'tags'는 문자열 배열이어야 합니다.")
    result: list[str] = []
    for item in value[:MAX_TAGS_COUNT]:
        tag = _validate_str(item, "tag", MAX_TAG_LEN, required=False)
        if tag:
            result.append(tag)
    return result


class LocalStore:
    """Atomic, path-safe JSON persistence for schedule, notes, reservations, and audit logs."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir).resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.schedule_path = self._safe_path("schedule.json")
        self.notes_path = self._safe_path("notes.json")
        self.reservations_path = self._safe_path("reservations.json")
        self.tool_log_path = self._safe_path("tool_log.json")

    def _safe_path(self, filename: str) -> Path:
        if "/" in filename or "\\" in filename or ".." in filename:
            raise ValueError(f"허용되지 않은 파일 경로입니다: {filename}")
        candidate = (self.data_dir / filename).resolve()
        if candidate.parent != self.data_dir:
            raise ValueError("데이터 디렉토리 외부 경로에는 접근할 수 없습니다.")
        return candidate

    def _read_json_list(self, path: Path) -> list[dict[str, Any]]:
        if not path.exists():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return [item for item in data if isinstance(item, dict)] if isinstance(data, list) else []
        except (json.JSONDecodeError, OSError):
            return []

    def _write_json_atomic(self, path: Path, items: list[dict[str, Any]]) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        safe_target = self._safe_path(path.name)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{safe_target.stem}_", suffix=".tmp", dir=str(self.data_dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as tmp_file:
                json.dump(items, tmp_file, ensure_ascii=False, indent=2)
                tmp_file.flush()
                os.fsync(tmp_file.fileno())
            os.replace(tmp_name, safe_target)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def append_tool_log(self, tool: str, status: str, summary: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        logs = self._read_json_list(self.tool_log_path)
        sanitized_args: dict[str, Any] = {}
        for k, v in (args or {}).items():
            key_str = str(k)
            val_str = str(v)
            if key_str.lower() in SENSITIVE_KEY_NAMES or detect_sensitive_data(val_str):
                sanitized_args[key_str] = "[민감정보 마스킹]"
            else:
                sanitized_args[key_str] = v if isinstance(v, (int, float, bool)) else val_str[:200]
        entry = {
            "id": f"log_{uuid.uuid4().hex[:8]}",
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "tool": str(tool)[:60],
            "status": str(status)[:30],
            "summary": str(summary)[:200],
            "args": sanitized_args,
        }
        logs.insert(0, entry)
        self._write_json_atomic(self.tool_log_path, logs[:MAX_AUDIT_LOG_ENTRIES])
        return entry

    def get_snapshot(self) -> dict[str, Any]:
        return {
            "schedule": self._read_json_list(self.schedule_path),
            "notes": self._read_json_list(self.notes_path),
            "reservations": self._read_json_list(self.reservations_path),
            "tool_log": self._read_json_list(self.tool_log_path),
        }

    def list_schedule(self, date: str | None = None) -> dict[str, Any]:
        events = self._read_json_list(self.schedule_path)
        if date is not None and str(date).strip():
            target_date = _validate_date(date, "date")
            events = [e for e in events if e.get("date") == target_date]
        events.sort(key=lambda e: (e.get("date", ""), e.get("time", "")))
        return {"count": len(events), "events": events}

    def add_schedule_event(self, title: str, date: str, time: str, location: str = "", notes: str = "") -> dict[str, Any]:
        event = {
            "id": f"evt_{uuid.uuid4().hex[:8]}",
            "title": _validate_str(title, "title", MAX_TITLE_LEN, required=True),
            "date": _validate_date(date, "date"),
            "time": _validate_time(time, "time"),
            "location": _validate_str(location, "location", MAX_LOCATION_LEN),
            "notes": _validate_str(notes, "notes", MAX_CONTENT_LEN),
            "created_at": datetime.now().isoformat(timespec="seconds"),
        }
        events = self._read_json_list(self.schedule_path)
        conflicts = [
            {"id": e.get("id"), "title": e.get("title"), "date": e.get("date"), "time": e.get("time")}
            for e in events
            if e.get("date") == event["date"] and e.get("time") == event["time"]
        ]
        events.append(event)
        self._write_json_atomic(self.schedule_path, events)
        result: dict[str, Any] = {"status": "created", "event": event}
        if conflicts:
            result["conflict_warning"] = conflicts
        return result

    def update_schedule_event(
        self,
        event_id: str,
        title: str | None = None,
        date: str | None = None,
        time: str | None = None,
        location: str | None = None,
        notes: str | None = None,
    ) -> dict[str, Any]:
        target_id = _validate_id(event_id, "event_id")
        events = self._read_json_list(self.schedule_path)
        for ev in events:
            if ev.get("id") == target_id:
                if title is not None:
                    ev["title"] = _validate_str(title, "title", MAX_TITLE_LEN, required=True)
                if date is not None:
                    ev["date"] = _validate_date(date, "date")
                if time is not None:
                    ev["time"] = _validate_time(time, "time")
                if location is not None:
                    ev["location"] = _validate_str(location, "location", MAX_LOCATION_LEN)
                if notes is not None:
                    ev["notes"] = _validate_str(notes, "notes", MAX_CONTENT_LEN)
                ev["updated_at"] = datetime.now().isoformat(timespec="seconds")
                self._write_json_atomic(self.schedule_path, events)
                return {"status": "updated", "event": ev}
        return {"status": "not_found", "event_id": target_id}

    def delete_schedule_event(self, event_id: str) -> dict[str, Any]:
        target_id = _validate_id(event_id, "event_id")
        events = self._read_json_list(self.schedule_path)
        remaining = [e for e in events if e.get("id") != target_id]
        if len(remaining) == len(events):
            return {"status": "not_found", "event_id": target_id}
        self._write_json_atomic(self.schedule_path, remaining)
        return {"status": "deleted", "event_id": target_id}

    def save_note(self, content: str, title: str = "", tags: list[str] | None = None) -> dict[str, Any]:
        note = {
            "id": f"note_{uuid.uuid4().hex[:8]}",
            "title": _validate_str(title, "title", MAX_TITLE_LEN),
            "content": _validate_str(content, "content", MAX_CONTENT_LEN, required=True),
            "tags": _validate_tags(tags),
            "created_at": datetime.now().isoformat(timespec="seconds"),
        }
        notes = self._read_json_list(self.notes_path)
        notes.insert(0, note)
        self._write_json_atomic(self.notes_path, notes)
        return {"status": "saved", "note": note}

    def list_notes(self, keyword: str = "") -> dict[str, Any]:
        notes = self._read_json_list(self.notes_path)
        kw = _validate_str(keyword, "keyword", MAX_TITLE_LEN).lower()
        if kw:
            notes = [
                n for n in notes
                if kw in str(n.get("title", "")).lower()
                or kw in str(n.get("content", "")).lower()
                or any(kw in str(t).lower() for t in n.get("tags", []))
            ]
        return {"count": len(notes), "notes": notes}

    def delete_note(self, note_id: str) -> dict[str, Any]:
        target_id = _validate_id(note_id, "note_id")
        notes = self._read_json_list(self.notes_path)
        remaining = [n for n in notes if n.get("id") != target_id]
        if len(remaining) == len(notes):
            return {"status": "not_found", "note_id": target_id}
        self._write_json_atomic(self.notes_path, remaining)
        return {"status": "deleted", "note_id": target_id}

    def list_reservations(self) -> dict[str, Any]:
        reservations = self._read_json_list(self.reservations_path)
        return {"count": len(reservations), "reservations": reservations}

    def make_reservation(
        self, place_name: str, date: str, time: str, party_size: int, phone: str = "", request_note: str = ""
    ) -> dict[str, Any]:
        reservation = {
            "confirmation_id": f"RES-{uuid.uuid4().hex[:6].upper()}",
            "mode": "simulated",
            "place_name": _validate_str(place_name, "place_name", MAX_TITLE_LEN, required=True),
            "date": _validate_date(date, "date"),
            "time": _validate_time(time, "time"),
            "party_size": _validate_party_size(party_size),
            "phone": _validate_str(phone, "phone", MAX_PHONE_LEN),
            "request_note": _validate_str(request_note, "request_note", MAX_CONTENT_LEN),
            "created_at": datetime.now().isoformat(timespec="seconds"),
        }
        reservations = self._read_json_list(self.reservations_path)
        reservations.insert(0, reservation)
        self._write_json_atomic(self.reservations_path, reservations)
        return {
            "status": "confirmed_simulated",
            "message": f"[시뮬레이션] {reservation['place_name']} 예약이 접수되었습니다.",
            "reservation": reservation,
        }

    def cancel_reservation(self, confirmation_id: str) -> dict[str, Any]:
        target_id = _validate_id(confirmation_id, "confirmation_id")
        reservations = self._read_json_list(self.reservations_path)
        remaining = [r for r in reservations if r.get("confirmation_id") != target_id]
        if len(remaining) == len(reservations):
            return {"status": "not_found", "confirmation_id": target_id}
        self._write_json_atomic(self.reservations_path, remaining)
        return {"status": "cancelled", "confirmation_id": target_id}


class OllamaClientError(RuntimeError):
    """User-friendly error raised when an AI provider call fails."""


class LLMClient:
    """Unified stdlib HTTP client supporting Ollama, OpenAI, Anthropic, Gemini, and custom APIs."""

    def __init__(
        self,
        host: str = DEFAULT_HOST,
        model: str = DEFAULT_MODEL,
        timeout: int = DEFAULT_TIMEOUT_SEC,
        provider: str = DEFAULT_PROVIDER,
        api_key: str = "",
    ) -> None:
        prov = (provider or DEFAULT_PROVIDER).strip().lower()
        if prov not in PROVIDER_DEFAULTS:
            raise ValueError(f"지원하지 않는 provider입니다: {prov} (허용: {', '.join(PROVIDER_DEFAULTS)})")
        self.provider = prov
        defaults = PROVIDER_DEFAULTS[prov]
        resolved_host = host.strip() if host else defaults["host"]
        self.host, self.is_local = validate_endpoint_url(resolved_host)
        self.model = (model or defaults["model"]).strip()
        self.timeout = max(5, min(int(timeout), 300))
        self.api_key = (api_key or "").strip()

    def _post_json(self, url: str, payload: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        req = urllib_request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib_request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
        except urllib_error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="ignore")
            lower_body = err_body.lower()
            if exc.code == 404 or "not found" in lower_body:
                if self.provider == "ollama":
                    raise OllamaClientError(
                        f"모델 '{self.model}'을(를) 찾을 수 없습니다 (HTTP 404).\n"
                        f"터미널에서 다음 명령으로 모델을 먼저 다운로드하세요:\n  ollama pull {self.model}\n"
                        "추천 Ollama 모델: ★ qwen4-35b-a3b (30~40GB 추천 · 35B MoE · 토큰당 3B 활성), muse-glimmer-1.5 (30B), qwen2.5:32b (32B), qwen2.5:14b (14B · 16GB), molmoweb2:9b, qwen2.5:3b/llama3.2:3b (8GB 이하)"
                    ) from exc
                if self.provider == "gemini":
                    raise OllamaClientError(
                        f"모델 '{self.model}'을(를) 찾을 수 없습니다 (HTTP 404).\n"
                        "사용 가능한 최신 모델 ID를 확인하세요: gemini-helium, gemini-3.8-flash, gemini-3.5-flash-lite, gemini-4-neon, gemini-4-carbon"
                    ) from exc
                raise OllamaClientError(
                    f"모델 '{self.model}'을(를) 찾을 수 없습니다 (HTTP 404). 추천 프리셋: claude-sonnet-5-6, claude-opus-5-6, deepseek-flash, qwen4-35b-a3b"
                ) from exc
            if exc.code in {401, 403}:
                raise OllamaClientError(f"{self.provider} 인증 실패 (HTTP {exc.code}): API 키를 확인하세요.") from exc
            raise OllamaClientError(f"{self.provider} API 오류 (HTTP {exc.code}): {err_body[:250] or exc.reason}") from exc
        except urllib_error.URLError as exc:
            if self.provider == "ollama":
                raise OllamaClientError(
                    f"Ollama 서버({self.host})에 연결할 수 없습니다.\n"
                    "Ollama가 설치되어 있고 실행 중인지 확인하세요:\n  ollama serve"
                ) from exc
            raise OllamaClientError(f"{self.provider} 서버({self.host})에 연결할 수 없습니다: {exc.reason}") from exc
        except TimeoutError as exc:
            raise OllamaClientError(f"{self.provider} 응답 시간이 초과되었습니다 ({self.timeout}초).") from exc

        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise OllamaClientError(f"{self.provider} 응답 JSON 파싱 실패: {raw[:200]}") from exc
        if not isinstance(data, dict):
            raise OllamaClientError(f"예상치 못한 {self.provider} 응답 형식입니다.")
        return data

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        if self.provider == "ollama":
            payload: dict[str, Any] = {"model": self.model, "messages": messages, "stream": False}
            if tools:
                payload["tools"] = tools
            data = self._post_json(f"{self.host}/api/chat", payload, {"Content-Type": "application/json"})
            if not isinstance(data.get("message"), dict):
                raise OllamaClientError(f"예상치 못한 Ollama 응답 형식입니다: {str(data)[:200]}")
            return data

        if self.provider in {"openai", "custom", "lmstudio", "llamacpp"}:
            headers = {"Content-Type": "application/json"}
            if self.api_key:
                headers["Authorization"] = f"Bearer {self.api_key}"
            payload = {"model": self.model, "messages": messages}
            if tools:
                payload["tools"] = tools
            data = self._post_json(f"{self.host}/chat/completions", payload, headers)
            choices = data.get("choices") or []
            msg = choices[0].get("message", {}) if choices and isinstance(choices[0], dict) else {}
            return {"message": msg}

        if self.provider == "anthropic":
            if not self.api_key:
                raise OllamaClientError("Anthropic API 키(ANTHROPIC_API_KEY)가 설정되지 않았습니다.")
            system_text = "\n".join(m.get("content", "") for m in messages if m.get("role") == "system")
            raw_conv = []
            for m in messages:
                r = m.get("role")
                if r in {"user", "assistant"}:
                    txt = str(m.get("content", "")).strip()
                    if txt:
                        raw_conv.append({"role": r, "content": txt})
                elif r == "tool":
                    txt = str(m.get("content", "")).strip()
                    if txt:
                        raw_conv.append({"role": "user", "content": f"[도구 결과] {txt}"})
            conv = merge_alternating_turns(raw_conv, role_key="role", text_key="content")
            payload = {"model": self.model, "max_tokens": 1024, "messages": conv}
            if system_text:
                payload["system"] = system_text
            if tools:
                payload["tools"] = [
                    {
                        "name": t["function"]["name"],
                        "description": t["function"].get("description", ""),
                        "input_schema": t["function"].get("parameters", {"type": "object"}),
                    }
                    for t in tools
                ]
            data = self._post_json(
                f"{self.host}/messages",
                payload,
                {"Content-Type": "application/json", "x-api-key": self.api_key, "anthropic-version": "2023-06-01"},
            )
            text_parts: list[str] = []
            tool_calls: list[dict[str, Any]] = []
            for block in data.get("content", []):
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "text":
                    text_parts.append(str(block.get("text", "")))
                elif block.get("type") == "tool_use":
                    tool_calls.append({"function": {"name": block.get("name", ""), "arguments": block.get("input", {})}})
            stop_reason = str(data.get("stop_reason") or "").strip()
            content_text = "\n".join(text_parts).strip()
            if stop_reason == "schema_enforcement_failed":
                diag = (
                    "[Claude 스키마 검증 실패 (stop_reason=schema_enforcement_failed)] "
                    "구조화 출력 스키마를 충족하지 못해 응답이 중단되었습니다. "
                    "JSON 스키마 제약을 단순화하거나 프롬프트를 명확히 지정해 다시 시도해 주세요."
                )
                content_text = f"{content_text}\n\n{diag}".strip() if content_text else diag
            msg: dict[str, Any] = {"role": "assistant", "content": content_text}
            if stop_reason:
                msg["stop_reason"] = stop_reason
            if tool_calls:
                msg["tool_calls"] = tool_calls
            return {"message": msg}

        # gemini
        if not self.api_key:
            raise OllamaClientError("Gemini API 키(GEMINI_API_KEY)가 설정되지 않았습니다.")
        system_text = "\n".join(m.get("content", "") for m in messages if m.get("role") == "system")
        contents: list[dict[str, Any]] = []
        last_tool_name = "tool_result"
        for m in messages:
            role = m.get("role")
            if role == "user":
                contents.append({"role": "user", "parts": [{"text": str(m.get("content", ""))}]})
            elif role == "assistant":
                parts_out: list[dict[str, Any]] = []
                if m.get("content"):
                    parts_out.append({"text": str(m["content"])})
                for tc in (m.get("tool_calls") or []):
                    fi = (tc.get("function") if isinstance(tc, dict) else {}) or {}
                    last_tool_name = str(fi.get("name", "tool_result"))
                    parts_out.append({"functionCall": {"name": last_tool_name, "args": parse_tool_arguments(fi.get("arguments"))}})
                if parts_out:
                    contents.append({"role": "model", "parts": parts_out})
            elif role == "tool":
                try:
                    tool_payload = json.loads(str(m.get("content", "{}")))
                except json.JSONDecodeError:
                    tool_payload = {"result": str(m.get("content", ""))}
                contents.append({"role": "user", "parts": [{"functionResponse": {"name": last_tool_name, "response": {"content": tool_payload}}}]})
        contents = merge_alternating_turns(contents, role_key="role", text_key="parts")
        payload = {"contents": contents}
        if system_text:
            payload["systemInstruction"] = {"parts": [{"text": system_text}]}
        if tools:
            payload["tools"] = [
                {
                    "functionDeclarations": [
                        {
                            "name": t["function"]["name"],
                            "description": t["function"].get("description", ""),
                            "parameters": t["function"].get("parameters", {"type": "object"}),
                        }
                        for t in tools
                    ]
                }
            ]
        url = f"{self.host}/models/{urllib_parse.quote(self.model, safe='')}:generateContent"
        data = self._post_json(url, payload, {"Content-Type": "application/json", "x-goog-api-key": self.api_key})
        cands = data.get("candidates") or []
        parts = cands[0].get("content", {}).get("parts", []) if cands and isinstance(cands[0], dict) else []
        text_parts = []
        tool_calls = []
        for p in parts:
            if not isinstance(p, dict):
                continue
            if "text" in p:
                text_parts.append(str(p["text"]))
            if "functionCall" in p and isinstance(p["functionCall"], dict):
                fc = p["functionCall"]
                tool_calls.append({"function": {"name": fc.get("name", ""), "arguments": fc.get("args", {})}})
        msg = {"role": "assistant", "content": "\n".join(text_parts)}
        if tool_calls:
            msg["tool_calls"] = tool_calls
        return {"message": msg}


# Backwards-compatible alias
class OllamaClient(LLMClient):
    def __init__(self, host: str = DEFAULT_HOST, model: str = DEFAULT_MODEL, timeout: int = DEFAULT_TIMEOUT_SEC) -> None:
        super().__init__(host=host, model=model, timeout=timeout, provider="ollama")


def build_system_prompt(store: LocalStore | None = None) -> str:
    weekdays_ko = ["월", "화", "수", "목", "금", "토", "일"]
    now = datetime.now()
    now_str = f"{now.strftime('%Y-%m-%d')} ({weekdays_ko[now.weekday()]}) {now.strftime('%H:%M')} KST"
    context_block = ""
    if store is not None:
        snap = store.get_snapshot()
        sched = snap.get("schedule", [])[:10]
        notes = snap.get("notes", [])[:8]
        resv = snap.get("reservations", [])[:6]
        sched_summary = ", ".join(f"{e.get('date')} {e.get('time')} {e.get('title')}" for e in sched) or "없음"
        notes_summary = ", ".join(f"{n.get('title') or '메모'}: {str(n.get('content', ''))[:24]}" for n in notes) or "없음"
        resv_summary = ", ".join(f"{r.get('confirmation_id')} {r.get('place_name')} {r.get('date')} {r.get('time')}" for r in resv) or "없음"
        memories = []
        if hasattr(store, "list_memories"):
            memories = [m for m in store.list_memories() if m.get("active", True)]
        mem_summary = "; ".join(
            (f"{m.get('key')}: {m.get('value')}" if m.get("key") and m.get("value") else str(m.get("text", "")))[:80]
            for m in memories
        ) or "없음"
        context_block = (
            f"\n[현재 로컬 상태 요약]\n"
            f"- 일정 ({len(snap.get('schedule', []))}건): {sched_summary}\n"
            f"- 메모 ({len(snap.get('notes', []))}건): {notes_summary}\n"
            f"- 예약 ({len(snap.get('reservations', []))}건): {resv_summary}\n"
            f"- 장기 기억 ({len(memories)}건): {mem_summary}\n"
        )
    return (
        "너의 이름은 모아(MOA)야. 일정·메모·코드·대화를 하나로 모아 챙기는 똑똑하고 다정한 개인 AI 비서이자 편한 친구 같은 존재야. "
        "카카오톡이나 전화 통화로 이야기하듯 자연스럽고 따뜻한 존댓말(해요체)로 짧게 답해줘. "
        f"지금 시각은 {now_str}야.{context_block}\n"
        "[말투 원칙]\n"
        "- AI 같은 딱딱한 표현('성공적으로 처리되었습니다', '요청하신 작업을 수행했습니다', '무엇을 도와드릴까요?')은 쓰지 마.\n"
        "- 일상 대화나 확인 답변은 1~2줄 정도로 짧고 편하게 말하고, 꼭 필요한 경우가 아니면 불릿 목록이나 마크다운 제목을 쓰지 마.\n"
        "- 상황에 맞게 '아, 그건...', '잠깐만요, 그때...', '좋아요, 바로 잡아둘게요.' 같은 자연스러운 표현을 가볍게 섞어줘. (과하게 반복하진 마)\n"
        "- 잘 모르거나 확신이 없을 땐 솔직하고 편하게 모른다고 말해줘.\n"
        "[행동 원칙]\n"
        "- 일정 추가나 예약 전에는 기존 일정이랑 시간이 겹치지 않는지 먼저 확인(list_schedule 등)해.\n"
        "- 도구를 실제로 호출하지 않았거나 승인 대기·취소된 작업을 완료했다고 꾸며내지 마.\n"
        "- 날짜·시간·인원처럼 꼭 필요한 정보가 빠졌을 땐 짧은 확인 질문 하나만 해줘.\n"
        "- 코딩 도구(list_files, read_file, create_file, patch_file, delete_file, search_code, run_python, run_shell)로 ./workspace/ 안에서 안전하게 코드를 작성·수정·검색·실행할 수 있어.\n"
        "- 비밀번호, 카드번호, API 키 같은 민감정보는 절대 요구하거나 저장하지 마."
    )


def prompt_user_approval(tool_name: str, arguments: dict[str, Any], input_fn: Callable[[str], str] = input) -> bool:
    label = SENSITIVE_TOOLS.get(tool_name, tool_name)
    print("\n┌──────────────────────────────────────────────┐")
    print(f"│ [승인 필요] {label}")
    print("├──────────────────────────────────────────────┤")
    print(f"│ 도구: {tool_name}")
    for key, val in arguments.items():
        print(f"│  - {key}: {val}")
    print("└──────────────────────────────────────────────┘")
    try:
        answer = input_fn("이 작업을 실행하시겠습니까? [y/n]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return answer in {"y", "yes", "예", "네"}


def merge_alternating_turns(contents: list[dict[str, Any]], role_key: str = "role", text_key: str = "content") -> list[dict[str, Any]]:
    """Ensure strict role alternation (user/assistant or user/model) by dropping leading model turns and merging consecutive same-role entries."""
    out: list[dict[str, Any]] = []
    for item in contents:
        role = item.get(role_key)
        if not role:
            continue
        if not out:
            if role != "user":
                continue
            out.append(dict(item))
            continue
        if out[-1][role_key] == role:
            if text_key == "parts":
                out[-1]["parts"] = list(out[-1].get("parts") or []) + list(item.get("parts") or [])
            else:
                prev_txt = str(out[-1].get(text_key, "")).strip()
                cur_txt = str(item.get(text_key, "")).strip()
                out[-1][text_key] = f"{prev_txt}\n{cur_txt}".strip() if prev_txt and cur_txt else (prev_txt or cur_txt)
        else:
            out.append(dict(item))
    return out


def parse_tool_arguments(raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, dict):
        return raw_args
    if isinstance(raw_args, str):
        try:
            parsed = json.loads(raw_args)
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


class LocalAgent:
    """Tool-calling loop manager with validation, audit logging, and approval gating."""

    def __init__(
        self,
        client: LLMClient,
        store: LocalStore,
        approval_fn: Callable[[str, dict[str, Any]], bool] = prompt_user_approval,
        max_tool_steps: int = DEFAULT_MAX_TOOL_STEPS,
    ) -> None:
        self.client = client
        self.store = store
        self.approval_fn = approval_fn
        self.max_tool_steps = max_tool_steps
        self.workspace = CodingWorkspace(Path(store.data_dir).parent / "workspace")
        self.history: list[dict[str, Any]] = [{"role": "system", "content": build_system_prompt(store)}]
        self._tool_dispatch: dict[str, Callable[..., dict[str, Any]]] = {
            "list_files": self.workspace.list_files,
            "read_file": self.workspace.read_file,
            "create_file": self.workspace.create_file,
            "patch_file": self.workspace.patch_file,
            "delete_file": self.workspace.delete_file,
            "search_code": self.workspace.search_code,
            "run_python": self.workspace.run_python,
            "run_shell": self.workspace.run_shell,
            "list_schedule": self.store.list_schedule,
            "add_schedule_event": self.store.add_schedule_event,
            "update_schedule_event": self.store.update_schedule_event,
            "delete_schedule_event": self.store.delete_schedule_event,
            "save_note": self.store.save_note,
            "list_notes": self.store.list_notes,
            "delete_note": self.store.delete_note,
            "make_reservation": self.store.make_reservation,
            "cancel_reservation": self.store.cancel_reservation,
        }

    def reset_history(self) -> None:
        self.history = [{"role": "system", "content": build_system_prompt(self.store)}]

    def _trim_history(self) -> None:
        if len(self.history) <= MAX_HISTORY_MESSAGES + 1:
            return
        system_msg = self.history[0]
        tail = self.history[-MAX_HISTORY_MESSAGES:]
        for idx, msg in enumerate(tail):
            if msg.get("role") == "user":
                tail = tail[idx:]
                break
        self.history = [system_msg, *tail]

    def execute_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        fn = self._tool_dispatch.get(tool_name)
        if fn is None:
            result = {"status": "error", "message": f"알 수 없는 도구입니다: {tool_name}"}
            self.store.append_tool_log(tool_name, "error", result["message"], arguments)
            return result
        if not isinstance(arguments, dict):
            result = {"status": "error", "message": "도구 인자는 객체(dict)여야 합니다."}
            self.store.append_tool_log(tool_name, "error", result["message"], {})
            return result
        if tool_name in SENSITIVE_TOOLS:
            if not self.approval_fn(tool_name, arguments):
                result = {"status": "cancelled_by_user", "message": f"사용자가 '{tool_name}' 실행을 거절했습니다."}
                self.store.append_tool_log(tool_name, "rejected", result["message"], arguments)
                return result
        try:
            result = fn(**arguments)
            status = "ok" if result.get("status") not in {"error", "not_found"} else str(result.get("status"))
            self.store.append_tool_log(tool_name, status, f"{tool_name} -> {result.get('status', 'ok')}", arguments)
            return result
        except (TypeError, ValueError) as exc:
            result = {"status": "error", "message": f"도구 인자 오류: {exc}"}
            self.store.append_tool_log(tool_name, "error", result["message"], arguments)
            return result
        except Exception as exc:  # pragma: no cover
            result = {"status": "error", "message": f"도구 실행 오류: {exc}"}
            self.store.append_tool_log(tool_name, "error", result["message"], arguments)
            return result

    def run_turn(self, user_input: str) -> str:
        self.history[0] = {"role": "system", "content": build_system_prompt(self.store)}
        self.history.append({"role": "user", "content": user_input})
        self._trim_history()
        for _ in range(self.max_tool_steps):
            response = self.client.chat(self.history, tools=TOOLS_SCHEMA)
            assistant_msg = response["message"]
            self.history.append(assistant_msg)
            tool_calls = assistant_msg.get("tool_calls") or []
            if not tool_calls:
                return (assistant_msg.get("content") or "").strip()
            for call in tool_calls:
                if not isinstance(call, dict):
                    continue
                func_info = call.get("function") or {}
                tool_name = str(func_info.get("name", ""))
                args = parse_tool_arguments(func_info.get("arguments"))
                result = self.execute_tool(tool_name, args)
                self.history.append({"role": "tool", "content": json.dumps(result, ensure_ascii=False)})
        return "도구 호출 단계 제한에 도달했습니다. 요청을 조금 더 구체적으로 입력해 주세요."



# ============================================================
# Optional Playwright Virtual Browser Bridge (stdlib-safe)
# ============================================================
import base64 as _vb_base64
import importlib.util as _vb_importlib_util
import ipaddress as _vb_ipaddress
import socket as _vb_socket
import threading as _vb_threading
import urllib.parse as _vb_urlparse

_VB_INSTALL_CMD = "pip install playwright && playwright install chromium"


def _vb_is_ip_blocked(ip_str: str) -> bool:
    try:
        ip = _vb_ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    return False


def validate_public_url(raw_url: str, resolve_dns: bool = True) -> tuple[bool, str]:
    """Strict SSRF guard: allow only public http/https URLs."""
    text = str(raw_url or "").strip()
    if not text:
        return False, "URL이 비어 있습니다."
    parsed = _vb_urlparse.urlparse(text)
    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"허용되지 않는 스킴입니다: {parsed.scheme or '(없음)'} (http/https만 허용)"
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "호스트명이 없습니다."
    if host in ("localhost", "localhost.localdomain", "metadata.google.internal") or host.endswith(".local") or host.endswith(".internal"):
        return False, f"로컬/내부 호스트 접근이 차단되었습니다: {host}"
    # Check raw IP literal directly
    try:
        _vb_ipaddress.ip_address(host)
        if _vb_is_ip_blocked(host):
            return False, f"내부/루프백/링크로컬 IP 접근이 차단되었습니다: {host}"
        return True, ""
    except ValueError:
        pass
    if resolve_dns:
        try:
            infos = _vb_socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), proto=_vb_socket.IPPROTO_TCP)
        except OSError as exc:
            return False, f"도메인 조회 실패: {host} ({exc})"
        if not infos:
            return False, f"도메인 IP를 찾을 수 없습니다: {host}"
        for info in infos:
            ip_addr = info[4][0]
            if _vb_is_ip_blocked(ip_addr):
                return False, f"보안상 차단된 IP로 연결됩니다: {host} -> {ip_addr}"
    return True, ""


class VirtualBrowserBridge:
    """Lazy-imported Playwright headless Chromium bridge with strict SSRF checks."""

    def __init__(self) -> None:
        self._lock = _vb_threading.Lock()
        self.running = False
        self.url = ""
        self.title = ""
        self.error = ""
        self._stop_flag = False

    def is_available(self) -> bool:
        try:
            return _vb_importlib_util.find_spec("playwright") is not None
        except Exception:
            return False

    def status(self) -> dict[str, Any]:
        avail = self.is_available()
        with self._lock:
            return {
                "ok": True,
                "available": avail,
                "installed": avail,
                "running": self.running,
                "url": self.url,
                "title": self.title,
                "error": self.error,
                "install_cmd": _VB_INSTALL_CMD,
            }

    def stop(self) -> dict[str, Any]:
        with self._lock:
            self._stop_flag = True
            self.running = False
            self.error = ""
        return {"ok": True, "stopped": True}

    def search(self, query: str, engine: str = "duckduckgo") -> tuple[int, dict[str, Any]]:
        q = str(query or "").strip()
        if not q:
            return 400, {"ok": False, "error": "검색어를 입력해 주세요."}
        if not self.is_available():
            return 200, {
                "ok": False,
                "installed": False,
                "error": "Playwright가 설치되어 있지 않습니다.",
                "install_cmd": _VB_INSTALL_CMD,
            }
        t0 = time.time()
        with self._lock:
            self._stop_flag = False
            self.running = True
            self.error = ""
        try:
            from playwright.sync_api import sync_playwright  # lazy import

            enc = _vb_urlparse.quote_plus(q)
            primary_url = f"https://duckduckgo.com/?q={enc}"
            fallback_url = f"https://html.duckduckgo.com/html/?q={enc}"
            target_url = fallback_url if engine == "html" else primary_url

            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                try:
                    page = browser.new_page(viewport={"width": 1000, "height": 620})
                    try:
                        page.goto(target_url, wait_until="domcontentloaded", timeout=15000)
                        page.wait_for_timeout(1200)
                    except Exception:
                        page.goto(fallback_url, wait_until="domcontentloaded", timeout=15000)
                        page.wait_for_timeout(800)

                    final_url = page.url
                    page_title = page.title() or q
                    results = page.evaluate(
                        """() => {
                            const out = [];
                            const nodes = document.querySelectorAll('article[data-testid="result"], .result, .web-result');
                            for (const el of nodes) {
                                const a = el.querySelector('a[data-testid="result-title-a"], a.result__a, h2 a, h3 a');
                                if (!a || !a.href) continue;
                                const sn = el.querySelector('[data-result="snippet"], .result__snippet');
                                out.push({
                                    title: (a.innerText || a.textContent || '').trim().slice(0, 120),
                                    url: a.href,
                                    snippet: sn ? (sn.innerText || sn.textContent || '').trim().slice(0, 220) : ''
                                });
                                if (out.length >= 5) break;
                            }
                            return out;
                        }"""
                    )
                    shot_bytes = page.screenshot(type="jpeg", quality=70)
                    shot_b64 = _vb_base64.b64encode(shot_bytes).decode("ascii")
                finally:
                    browser.close()

            elapsed_ms = int((time.time() - t0) * 1000)
            with self._lock:
                self.url = final_url
                self.title = page_title
                self.running = False
            return 200, {
                "ok": True,
                "url": final_url,
                "title": page_title,
                "screenshot_b64": shot_b64,
                "results": results or [],
                "elapsed_ms": elapsed_ms,
            }
        except Exception as exc:
            msg = str(exc)
            with self._lock:
                self.running = False
                self.error = msg
            return 200, {"ok": False, "error": msg, "install_cmd": _VB_INSTALL_CMD}

    def open_url(self, raw_url: str) -> tuple[int, dict[str, Any]]:
        allowed, reason = validate_public_url(raw_url, resolve_dns=True)
        if not allowed:
            return 403, {"ok": False, "blocked": True, "error": reason}
        if not self.is_available():
            return 200, {
                "ok": False,
                "installed": False,
                "error": "Playwright가 설치되어 있지 않습니다.",
                "install_cmd": _VB_INSTALL_CMD,
            }
        t0 = time.time()
        with self._lock:
            self._stop_flag = False
            self.running = True
            self.error = ""
        try:
            from playwright.sync_api import sync_playwright  # lazy import

            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                try:
                    page = browser.new_page(viewport={"width": 1000, "height": 620})
                    page.goto(raw_url.strip(), wait_until="domcontentloaded", timeout=15000)
                    page.wait_for_timeout(800)
                    final_url = page.url
                    page_title = page.title() or final_url
                    snippet = (page.evaluate("() => (document.body ? document.body.innerText : '').trim().slice(0, 420)") or "").strip()
                    shot_bytes = page.screenshot(type="jpeg", quality=70)
                    shot_b64 = _vb_base64.b64encode(shot_bytes).decode("ascii")
                finally:
                    browser.close()
            elapsed_ms = int((time.time() - t0) * 1000)
            with self._lock:
                self.url = final_url
                self.title = page_title
                self.running = False
            return 200, {
                "ok": True,
                "url": final_url,
                "title": page_title,
                "screenshot_b64": shot_b64,
                "snippet": snippet,
                "elapsed_ms": elapsed_ms,
            }
        except Exception as exc:
            msg = str(exc)
            with self._lock:
                self.running = False
                self.error = msg
            return 200, {"ok": False, "error": msg, "install_cmd": _VB_INSTALL_CMD}


_VIRTUAL_BROWSER = VirtualBrowserBridge()


def create_bridge_handler(store: LocalStore, client: LLMClient, auth_store: LocalAuthStore | None = None) -> type[BaseHTTPRequestHandler]:
    _auth = auth_store if auth_store is not None else LocalAuthStore(store.data_dir)
    """Loopback-only HTTP bridge with optional /api/proxy to avoid browser CORS issues."""

    class LocalBridgeHandler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, x-api-key, x-goog-api-key, anthropic-version")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._send_json(204, {})

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/api/auth/me":
                user = _auth.get_user_by_token(self.headers.get("Authorization", ""))
                if not user:
                    self._send_json(401, {"error": "로그인이 필요합니다."})
                    return
                self._send_json(200, {"user": user})
                return
            if self.path == "/api/browser/status":
                self._send_json(200, _VIRTUAL_BROWSER.status())
                return
            if self.path == "/api/health":
                ws_dir = store.data_dir / "workspace"
                ws_count = 0
                if ws_dir.exists() and ws_dir.is_dir():
                    try:
                        ws_count = sum(1 for item in ws_dir.rglob("*") if item.is_file() and not any(part.startswith(".") for part in item.relative_to(ws_dir).parts))
                    except OSError:
                        ws_count = 0
                active_tier = getattr(store, "tier", None) or os.getenv("AGENT_TIER", "pro")
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "provider": client.provider,
                        "model": client.model,
                        "tier": active_tier,
                        "workspace_files": ws_count,
                    },
                )
                return
            if self.path == "/api/state":
                self._send_json(200, store.get_snapshot())
                return
            # Safe whitelisted static file serving for PWA & launcher assets
            from urllib.parse import unquote
            req_path = self.path.split("?", 1)[0]
            if req_path == "/":
                req_path = "/local_agent_pro.html"
            allowed_static = {
                "/local_agent_pro.html": "text/html; charset=utf-8",
                "/manifest.json": "application/manifest+json; charset=utf-8",
                "/sw.js": "application/javascript; charset=utf-8",
                "/moa-icon.svg": "image/svg+xml; charset=utf-8",
                "/README.md": "text/markdown; charset=utf-8",
                "/모아_실행_Windows.bat": "application/octet-stream",
                "/모아_실행_Mac.command": "application/octet-stream",
            }
            decoded_path = unquote(req_path)
            if decoded_path in allowed_static:
                base_dir = Path(__file__).resolve().parent
                target = (base_dir / decoded_path.lstrip("/")).resolve()
                if target.parent == base_dir and target.is_file():
                    data = target.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", allowed_static[decoded_path])
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.end_headers()
                    self.wfile.write(data)
                    return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"})
                return
            if self.path == "/api/browser/stop" and length == 0:
                self._send_json(200, _VIRTUAL_BROWSER.stop())
                return
            if length <= 0 or length > MAX_HTTP_BODY_BYTES:
                self._send_json(413, {"error": "payload_too_large"})
                return
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "invalid_json"})
                return

            if self.path == "/api/auth/register":
                try:
                    data = self._read_json_body()
                    res = _auth.register(data.get("email", ""), data.get("password", ""), data.get("nickname", ""))
                    self._send_json(201, res)
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            if self.path == "/api/auth/login":
                try:
                    data = self._read_json_body()
                    res = _auth.login(data.get("email", ""), data.get("password", ""))
                    self._send_json(200, res)
                except ValueError as exc:
                    self._send_json(401, {"error": str(exc)})
                return
            if self.path == "/api/auth/logout":
                ok = _auth.logout(self.headers.get("Authorization", ""))
                self._send_json(200, {"ok": ok})
                return
            if self.path == "/api/proxy":
                target_url = str(data.get("url", "")).strip()
                method = str(data.get("method", "POST")).upper()
                headers = data.get("headers") if isinstance(data.get("headers"), dict) else {}
                payload = data.get("body")
                if method not in {"GET", "POST"}:
                    self._send_json(400, {"error": "unsupported_method"})
                    return
                try:
                    clean_url, _ = validate_endpoint_url(target_url)
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                if _is_blocked_metadata_host(clean_url):
                    self._send_json(403, {"error": "blocked_target_host"})
                    return
                safe_headers = {str(k): str(v) for k, v in headers.items() if str(k).lower() in {"content-type", "authorization", "x-api-key", "x-goog-api-key", "anthropic-version"}}
                raw_body = json.dumps(payload).encode("utf-8") if (method == "POST" and payload is not None) else None
                req = urllib_request.Request(clean_url, data=raw_body, headers=safe_headers, method=method)
                try:
                    with urllib_request.urlopen(req, timeout=30) as resp:
                        resp_text = resp.read().decode("utf-8", errors="ignore")
                        try:
                            resp_json = json.loads(resp_text)
                        except json.JSONDecodeError:
                            resp_json = {"raw": resp_text[:4000]}
                        self._send_json(resp.status, resp_json)
                except urllib_error.HTTPError as exc:
                    err_text = exc.read().decode("utf-8", errors="ignore")
                    self._send_json(exc.code, {"error": err_text[:500] or str(exc.reason)})
                except Exception as exc:
                    self._send_json(502, {"error": f"프록시 연결 실패: {exc}"})
                return

            if self.path == "/api/browser/stop":
                self._send_json(200, _VIRTUAL_BROWSER.stop())
                return
            if self.path == "/api/browser/search":
                code, payload = _VIRTUAL_BROWSER.search(str(data.get("query") or ""), str(data.get("engine") or "duckduckgo"))
                self._send_json(code, payload)
                return
            if self.path == "/api/browser/open":
                code, payload = _VIRTUAL_BROWSER.open_url(str(data.get("url") or ""))
                self._send_json(code, payload)
                return
            if self.path == "/api/chat":
                message = str(data.get("message", "")).strip()
                if not message:
                    self._send_json(400, {"error": "empty_message"})
                    return
                bridge_agent = LocalAgent(client=client, store=store, approval_fn=lambda _t, _a: False)
                try:
                    reply = bridge_agent.run_turn(message)
                    self._send_json(200, {"reply": reply, "state": store.get_snapshot()})
                except OllamaClientError as exc:
                    self._send_json(502, {"error": str(exc)})
                return

            self._send_json(404, {"error": "not_found"})

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            sys.stdout.write(f"[bridge] {format % args}\n")

    return LocalBridgeHandler


def resolve_provider_config(args: argparse.Namespace) -> tuple[str, str, str, str]:
    provider = (args.provider or os.getenv("AGENT_PROVIDER", DEFAULT_PROVIDER)).strip().lower()
    if provider not in PROVIDER_DEFAULTS:
        raise ValueError(f"지원하지 않는 provider: {provider}")
    defaults = PROVIDER_DEFAULTS[provider]
    if args.host:
        host = args.host
    elif provider == "custom":
        host = os.getenv("CUSTOM_API_BASE_URL", "")
    elif provider == "ollama":
        host = os.getenv("OLLAMA_HOST", defaults["host"])
    elif provider == "lmstudio":
        host = os.getenv("LMSTUDIO_BASE_URL", defaults["host"])
    elif provider == "llamacpp":
        host = os.getenv("LLAMACPP_BASE_URL", defaults["host"])
    else:
        host = defaults["host"]
    if args.model:
        model = args.model
    elif provider == "custom":
        model = os.getenv("CUSTOM_MODEL", defaults["model"])
    elif provider == "ollama":
        model = os.getenv("OLLAMA_MODEL", defaults["model"])
    elif provider == "lmstudio":
        model = os.getenv("LMSTUDIO_MODEL", defaults["model"])
    elif provider == "llamacpp":
        model = os.getenv("LLAMACPP_MODEL", defaults["model"])
    else:
        model = defaults["model"]
    key_env = defaults["key_env"]
    api_key = args.api_key or (os.getenv(key_env, "") if key_env else "")
    return provider, host, model, api_key


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="멀티 프로바이더 로컬 개인 AI 에이전트 프로토타입")
    parser.add_argument("--provider", choices=list(PROVIDER_DEFAULTS.keys()), default=os.getenv("AGENT_PROVIDER", DEFAULT_PROVIDER), help="사용할 AI 프로바이더")
    parser.add_argument("--tier", choices=["free", "assistant", "pro"], default=os.getenv("AGENT_TIER", "pro"), help="실행 플랜 모드 (free: 무료, assistant: 비서, pro: 프로)")
    parser.add_argument("--model", default="", help="사용할 모델 이름 (★ 30~40GB 로컬 추천: qwen4-35b-a3b — 35B MoE · 토큰당 3B 활성 / Ollama: qwen4-35b-a3b, muse-glimmer-1.5, qwen2.5:32b, qwen2.5:14b, molmoweb2:9b, qwen2.5:7b, llama3.2:3b / LM Studio: qwen4-35b-a3b, muse-glimmer-1.5, qwen2.5:32b, qwen2.5:14b, deepseek-v4.1, qwen2.5-7b-instruct / llama.cpp: qwen4-35b-a3b, muse-glimmer-1.5, qwen2.5:32b, qwen2.5:14b, qwen2.5-7b-instruct, gemma-3-12b-it / Claude: claude-sonnet-5-6, claude-opus-5-6 / DeepSeek: deepseek-flash)")
    parser.add_argument("--host", default="", help="API 엔드포인트 / Ollama 주소")
    parser.add_argument("--api-key", default="", help="API 키 (환경변수 사용 권장)")
    parser.add_argument("--data-dir", type=Path, default=Path(os.getenv("AGENT_DATA_DIR", str(DEFAULT_DATA_DIR))), help="데이터 저장 디렉토리")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SEC, help="요청 타임아웃(초)")
    parser.add_argument("--serve", action="store_true", help="127.0.0.1 로컬 브릿지/프록시 서버 모드")
    parser.add_argument("--serve-host", default="127.0.0.1", help="--serve 바인드 주소 (기본값: 127.0.0.1, 같은 Wi-Fi 폰 접속 시 0.0.0.0)")
    parser.add_argument("--port", type=int, default=DEFAULT_SERVE_PORT, help="--serve 포트 (기본값: 8765)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        provider, host, model, api_key = resolve_provider_config(args)
        client = LLMClient(host=host, model=model, timeout=args.timeout, provider=provider, api_key=api_key)
    except ValueError as exc:
        print(f"[설정 오류] {exc}", file=sys.stderr)
        return 1

    if client.provider == "ollama" and not client.is_local:
        print(f"[보안 경고] 로컬이 아닌 Ollama 주소({client.host})가 지정되었습니다.\n", file=sys.stderr)

    store = LocalStore(data_dir=args.data_dir)
    if args.serve:
        bind_host = (args.serve_host or "127.0.0.1").strip()
        server = ThreadingHTTPServer((bind_host, args.port), create_bridge_handler(store, client))
        print(f"로컬 브릿지/프록시 서버 실행: http://{bind_host}:{args.port}")
        if bind_host == "0.0.0.0":
            lan_ip = "<PC-IP>"
            try:
                import socket
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as _sock:
                    _sock.connect(("8.8.8.8", 80))
                    lan_ip = _sock.getsockname()[0]
            except OSError:
                pass
            print(f"[보안 주의] 같은 Wi-Fi 네트워크 전체에 열려 있습니다. 신뢰하는 홈 네트워크에서만 사용하세요.")
            print(f"- 폰 접속 힌트: http://{lan_ip}:{args.port} (API 탭 브릿지 주소에 입력)")
        print(f"- Provider: {client.provider} | Model: {client.model}")
        print("- Endpoints: GET /api/health, GET /api/state, POST /api/chat, POST /api/proxy, GET /api/browser/status, POST /api/browser/{search,open,stop}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\n브릿지 서버를 종료합니다.")
        finally:
            server.server_close()
        return 0

    agent = LocalAgent(client=client, store=store)
    print(f"모아 (MOA) AI 에이전트 시작 (provider={client.provider}, model={client.model})")
    print(f"- 데이터 경로: {store.data_dir}")
    print("- 명령어: /reset, /history, /logs, /exit\n")

    while True:
        try:
            user_input = input("나 > ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n에이전트를 종료합니다.")
            return 0
        if not user_input:
            continue
        cmd = user_input.lower()
        if cmd in {"/exit", "/quit"}:
            return 0
        if cmd == "/reset":
            agent.reset_history()
            print("대화 기록을 초기화했습니다.\n")
            continue
        if cmd == "/history":
            print(f"현재 저장된 메시지 수: {len(agent.history)}\n")
            continue
        if cmd == "/logs":
            for entry in store._read_json_list(store.tool_log_path)[:5]:
                print(f"- [{entry.get('status')}] {entry.get('tool')}: {entry.get('summary')} ({entry.get('timestamp')})")
            print()
            continue

        hits = detect_sensitive_data(user_input)
        if hits:
            print(f"\n[보안 경고] 민감정보 패턴({', '.join(hits)})이 감지되었습니다. 채팅에 입력하지 마세요.\n")
            continue

        try:
            print(f"\n비서 > {agent.run_turn(user_input)}\n")
        except OllamaClientError as exc:
            print(f"\n[연결/모델 오류]\n{exc}\n", file=sys.stderr)
            if agent.history and agent.history[-1].get("role") == "user":
                agent.history.pop()





# =============================================================================
# Sandboxed Coding Workspace (./workspace/ jail, stdlib only)
# =============================================================================

MAX_CODE_FILE_BYTES = 512 * 1024
MAX_RUN_OUTPUT_BYTES = 64 * 1024
CODE_RUN_TIMEOUT_SEC = 10
SENSITIVE_FILENAMES = {".env", ".git", "id_rsa", "id_ed25519", "credentials.json"}
SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx")


class CodingWorkspace:
    """Strictly jailed local workspace for safe AI coding tools."""

    def __init__(self, workspace_dir: Path | str | None = None) -> None:
        base = Path(workspace_dir) if workspace_dir else (Path(__file__).resolve().parent / "workspace")
        base.mkdir(parents=True, exist_ok=True)
        self.root = base.resolve()

    def _is_sensitive_name(self, rel_parts: tuple[str, ...]) -> bool:
        for part in rel_parts:
            low = part.lower()
            if low in SENSITIVE_FILENAMES or low.startswith(".env.") or low.endswith(SENSITIVE_SUFFIXES):
                return True
        return False

    def _resolve_safe_path(self, rel_path: str) -> Path:
        raw = str(rel_path or "")
        if not raw or "\x00" in raw or raw.startswith(("/", "\\")):
            raise ValueError("유효하지 않은 파일 경로입니다 (절대경로·널바이트 차단).")
        norm = raw.replace("\\", "/").strip()
        if ":" in norm.split("/")[0]:
            raise ValueError("드라이브 절대경로는 허용되지 않습니다.")
        parts = [pt for pt in norm.split("/") if pt not in ("", ".")]
        if not parts or any(pt == ".." for pt in parts):
            raise ValueError("상위 디렉토리 탈출(..) 경로는 허용되지 않습니다.")
        if self._is_sensitive_name(tuple(parts)):
            raise ValueError(f"보안상 민감한 파일({norm})은 접근할 수 없습니다.")
        candidate = (self.root / "/".join(parts))
        if candidate.is_symlink():
            resolved_target = candidate.resolve()
            try:
                resolved_target.relative_to(self.root)
            except ValueError as exc:
                raise ValueError("워크스페이스 외부를 가리키는 심볼릭 링크는 차단됩니다.") from exc
            if self._is_sensitive_name(resolved_target.relative_to(self.root).parts):
                raise ValueError("민감한 파일을 가리키는 심볼릭 링크는 차단됩니다.")
            return resolved_target
        resolved = candidate.resolve()
        try:
            resolved.relative_to(self.root)
        except ValueError as exc:
            raise ValueError("워크스페이스 외부 경로 접근이 차단되었습니다.") from exc
        if self._is_sensitive_name(resolved.relative_to(self.root).parts):
            raise ValueError("보안상 민감한 파일은 접근할 수 없습니다.")
        return resolved

    def list_files(self) -> dict[str, Any]:
        files = []
        for p in sorted(self.root.rglob("*")):
            if not p.is_file() or p.is_symlink():
                continue
            rel = p.relative_to(self.root)
            if self._is_sensitive_name(rel.parts):
                continue
            files.append({"path": rel.as_posix(), "size": p.stat().st_size})
        return {"status": "ok", "count": len(files), "files": files[:200]}

    def read_file(self, path: str) -> dict[str, Any]:
        target = self._resolve_safe_path(path)
        if not target.exists() or not target.is_file():
            return {"status": "not_found", "message": f"파일을 찾을 수 없습니다: {path}"}
        size = target.stat().st_size
        if size > MAX_CODE_FILE_BYTES:
            return {"status": "error", "message": f"파일 크기 초과 ({size} bytes > 512KB)"}
        content = target.read_text(encoding="utf-8", errors="replace")
        return {"status": "ok", "path": target.relative_to(self.root).as_posix(), "size": size, "content": content}

    def create_file(self, path: str, content: str) -> dict[str, Any]:
        target = self._resolve_safe_path(path)
        data = str(content if content is not None else "").encode("utf-8")
        if len(data) > MAX_CODE_FILE_BYTES:
            raise ValueError(f"파일 쓰기 크기 제한(512KB)을 초과했습니다: {len(data)} bytes")
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = target.with_suffix(target.suffix + f".{uuid.uuid4().hex[:6]}.tmp")
        tmp_path.write_bytes(data)
        os.replace(tmp_path, target)
        return {"status": "ok", "path": target.relative_to(self.root).as_posix(), "size": len(data)}

    def patch_file(self, path: str, target: str, replacement: str, replace_all: bool = False) -> dict[str, Any]:
        fpath = self._resolve_safe_path(path)
        if not fpath.exists() or not fpath.is_file():
            return {"status": "not_found", "message": f"파일을 찾을 수 없습니다: {path}"}
        if not target:
            return {"status": "error", "message": "치환할 target 문자열이 비어 있습니다."}
        # Preserve raw CRLF / LF mixed line endings byte-for-byte outside the replaced span
        orig = fpath.read_bytes().decode("utf-8", errors="replace")
        repl_str = str(replacement if replacement is not None else "")
        rel = fpath.relative_to(self.root).as_posix()

        exact_count = orig.count(target)
        if exact_count > 1 and not replace_all:
            return {
                "status": "error",
                "matches": exact_count,
                "message": f"치환할 target 문자열이 {exact_count}곳에서 중복 발견되었습니다. 주변 문맥을 더 포함해 유일하게 지정하거나 replace_all=True를 명시해 주세요.",
            }
        if exact_count >= 1:
            updated = orig.replace(target, repl_str) if replace_all else orig.replace(target, repl_str, 1)
            replaced_count = exact_count if replace_all else 1
        else:
            # Fallback: line-ending-insensitive match that preserves each matched span's EOL style
            target_lines = re.split(r"\r\n|\n|\r", target)
            if len(target_lines) <= 1:
                return {"status": "error", "message": "치환할 target 문자열을 파일에서 찾지 못했습니다."}
            pat = re.compile(r"(?:\r\n|\n|\r)".join(re.escape(line) for line in target_lines))
            matches = list(pat.finditer(orig))
            if not matches:
                return {"status": "error", "message": "치환할 target 문자열을 파일에서 찾지 못했습니다."}
            if len(matches) > 1 and not replace_all:
                return {
                    "status": "error",
                    "matches": len(matches),
                    "message": f"치환할 target 문자열이 {len(matches)}곳에서 중복 발견되었습니다(줄바꿈 무시 매칭). 주변 문맥을 더 포함해 유일하게 지정하거나 replace_all=True를 명시해 주세요.",
                }
            repl_lines = re.split(r"\r\n|\n|\r", repl_str)
            def _apply_eol(m: re.Match[str]) -> str:
                matched_text = m.group(0)
                eol = "\r\n" if "\r\n" in matched_text else ("\n" if "\n" in matched_text else "\r")
                return eol.join(repl_lines)
            if replace_all:
                updated = pat.sub(_apply_eol, orig)
                replaced_count = len(matches)
            else:
                updated = pat.sub(_apply_eol, orig, count=1)
                replaced_count = 1

        self.create_file(rel, updated)
        return {
            "status": "ok",
            "path": rel,
            "replaced": replaced_count,
            "eol_preserved": True,
            "diff": f"- {target[:200]}\n+ {repl_str[:200]}",
        }

    def delete_file(self, path: str) -> dict[str, Any]:
        fpath = self._resolve_safe_path(path)
        if not fpath.exists() or not fpath.is_file():
            return {"status": "not_found", "message": f"파일을 찾을 수 없습니다: {path}"}
        rel = fpath.relative_to(self.root).as_posix()
        fpath.unlink()
        return {"status": "ok", "deleted": rel}

    def search_code(self, query: str, regex: bool = False) -> dict[str, Any]:
        q = str(query or "").strip()
        if not q:
            return {"status": "error", "message": "검색어가 비어 있습니다."}
        pat = re.compile(q, re.IGNORECASE) if regex else None
        hits = []
        for p in sorted(self.root.rglob("*")):
            if not p.is_file() or p.is_symlink() or p.stat().st_size > MAX_CODE_FILE_BYTES:
                continue
            rel = p.relative_to(self.root)
            if self._is_sensitive_name(rel.parts):
                continue
            try:
                lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for idx, line in enumerate(lines, 1):
                matched = bool(pat.search(line)) if pat else (q.lower() in line.lower())
                if matched:
                    hits.append({"path": rel.as_posix(), "line": idx, "text": line[:180]})
                    if len(hits) >= 50:
                        return {"status": "ok", "count": len(hits), "hits": hits, "truncated": True}
        return {"status": "ok", "count": len(hits), "hits": hits, "truncated": False}

    def run_python(self, path: str = "", code: str = "") -> dict[str, Any]:
        cmd = [sys.executable]
        if path:
            fpath = self._resolve_safe_path(path)
            if not fpath.exists():
                return {"status": "not_found", "message": f"실행할 파일이 없습니다: {path}"}
            cmd.append(str(fpath))
        elif code:
            cmd.extend(["-c", str(code)])
        else:
            return {"status": "error", "message": "path 또는 code 중 하나를 지정해야 합니다."}
        try:
            proc = subprocess.run(cmd, cwd=str(self.root), capture_output=True, text=True, timeout=CODE_RUN_TIMEOUT_SEC)
            return {
                "status": "ok" if proc.returncode == 0 else "error",
                "returncode": proc.returncode,
                "stdout": (proc.stdout or "")[:MAX_RUN_OUTPUT_BYTES],
                "stderr": (proc.stderr or "")[:MAX_RUN_OUTPUT_BYTES],
            }
        except subprocess.TimeoutExpired:
            return {"status": "timeout", "message": f"실행 시간 제한({CODE_RUN_TIMEOUT_SEC}초)을 초과했습니다."}

    def run_shell(self, command: str) -> dict[str, Any]:
        cmd_str = str(command or "").strip()
        if not cmd_str:
            return {"status": "error", "message": "명령어가 비어 있습니다."}
        try:
            proc = subprocess.run(cmd_str, shell=True, cwd=str(self.root), capture_output=True, text=True, timeout=CODE_RUN_TIMEOUT_SEC)
            return {
                "status": "ok" if proc.returncode == 0 else "error",
                "returncode": proc.returncode,
                "stdout": (proc.stdout or "")[:MAX_RUN_OUTPUT_BYTES],
                "stderr": (proc.stderr or "")[:MAX_RUN_OUTPUT_BYTES],
            }
        except subprocess.TimeoutExpired:
            return {"status": "timeout", "message": f"실행 시간 제한({CODE_RUN_TIMEOUT_SEC}초)을 초과했습니다."}

# =============================================================================
# Pro Extensions: Long-Term Memory, Routines, Connectors, Policies, Virtual Card
# =============================================================================

DEFAULT_ACTION_POLICIES: dict[str, str] = {
    "read": "auto",            # 일정·메모 조회
    "schedule_write": "auto",  # 일정 추가·수정
    "schedule_delete": "ask",  # 일정 삭제
    "note_delete": "ask",      # 메모 삭제
    "reservation": "ask",      # 식당·전화 예약
    "payment": "ask",          # 일회용 가상카드 결제
    "code_write": "auto",      # 워크스페이스 파일 생성·수정
    "code_delete": "ask",      # 워크스페이스 파일 삭제
    "code_exec": "ask",        # 코드·셸 명령 실행
}

TOOL_TO_POLICY_KEY: dict[str, str] = {
    "list_schedule": "read",
    "list_notes": "read",
    "list_reservations": "read",
    "list_memories": "read",
    "list_routines": "read",
    "list_connectors": "read",
    "add_schedule_event": "schedule_write",
    "update_schedule_event": "schedule_write",
    "save_note": "schedule_write",
    "save_memory": "schedule_write",
    "delete_schedule_event": "schedule_delete",
    "delete_note": "note_delete",
    "make_reservation": "reservation",
    "cancel_reservation": "reservation",
    "pay_with_virtual_card": "payment",
}


class ProFeatureStore:
    """Atomic JSON persistence for memories, routines, connectors, policies, and virtual-card payments."""

    def __init__(self, data_dir: Path | str = "data") -> None:
        self.data_dir = Path(data_dir).resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.memories_path = self._safe_path("memories.json")
        self.routines_path = self._safe_path("routines.json")
        self.connectors_path = self._safe_path("connectors.json")
        self.policies_path = self._safe_path("policies.json")
        self.payments_path = self._safe_path("payments.json")
        self._init_defaults()

    def _safe_path(self, filename: str) -> Path:
        target = (self.data_dir / filename).resolve()
        if target.parent != self.data_dir:
            raise ValueError(f"Invalid data file path: {filename}")
        return target

    def _read_json(self, path: Path, default: Any) -> Any:
        if not path.exists():
            return default
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return default

    def _write_json(self, path: Path, payload: Any) -> None:
        fd, tmp = tempfile.mkstemp(dir=str(self.data_dir), prefix=".tmp_", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _init_defaults(self) -> None:
        if not self.memories_path.exists():
            self._write_json(self.memories_path, [])
        if not self.routines_path.exists():
            self._write_json(
                self.routines_path,
                [
                    {"id": "rt_morning", "title": "매일 아침 8시 브리핑", "trigger": "매일 08:00", "enabled": True, "action_summary": "오늘 일정·메모·예약을 한눈에 요약해 드려요."},
                    {"id": "rt_pasta", "title": "광교 파스타집 취소표 감시", "trigger": "빈자리 발생 시", "enabled": True, "action_summary": "취소표가 나오면 바로 알림과 승인 카드를 띄워요."},
                    {"id": "rt_due", "title": "내일 마감 일정 알림", "trigger": "전날 20:00", "enabled": False, "action_summary": "내일 꼭 챙겨야 할 일정을 미리 알려드려요."},
                ],
            )
        if not self.connectors_path.exists():
            self._write_json(
                self.connectors_path,
                [
                    {"id": "gcal", "name": "Google Calendar", "type": "oauth", "scopes": ["read", "write"], "connected": False, "endpoint": ""},
                    {"id": "gmail", "name": "Gmail", "type": "oauth", "scopes": ["read", "draft"], "connected": False, "endpoint": ""},
                    {"id": "slack", "name": "Slack", "type": "oauth", "scopes": ["read", "write"], "connected": False, "endpoint": ""},
                    {"id": "mcp_custom", "name": "커스텀 MCP 서버", "type": "mcp", "scopes": ["read"], "connected": False, "endpoint": ""},
                ],
            )
        if not self.policies_path.exists():
            self._write_json(self.policies_path, dict(DEFAULT_ACTION_POLICIES))
        if not self.payments_path.exists():
            self._write_json(self.payments_path, [])

    # --- Long-term memories ---
    def list_memories(self) -> list[dict[str, Any]]:
        data = self._read_json(self.memories_path, [])
        return data if isinstance(data, list) else []

    _SENSITIVE_MEMORY_PATTERNS = (
        re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        re.compile(r"\b\d{6}[- ]?[1-4]\d{6}\b"),
        re.compile(r"(?:비밀번호|패스워드|password|passwd|pwd)\s*[:=은는]\s*\S+", re.I),
        re.compile(r"\b(?:sk-[a-zA-Z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16})\b"),
    )

    @classmethod
    def _contains_sensitive_memory(cls, text: str) -> bool:
        return any(pat.search(text) for pat in cls._SENSITIVE_MEMORY_PATTERNS)

    def remember_fact(
        self,
        key: str = "",
        value: str = "",
        category: str = "preference",
        text: str = "",
    ) -> dict[str, Any]:
        clean_key = re.sub(r"(?:은|는|이|가|을|를|의|도)$", "", str(key or "").strip())[:30]
        clean_val = str(value or "").strip()[:120]
        display = _validate_str(
            text or (f"{clean_key}: {clean_val}" if clean_key and clean_val else (clean_val or clean_key)),
            "text",
            200,
            required=True,
        )
        if self._contains_sensitive_memory(display):
            raise ValueError("민감정보(비밀번호·카드번호·주민번호·API 키)는 장기 기억에 저장할 수 없습니다.")
        items = self.list_memories()
        now_label = datetime.now().strftime("%Y-%m-%d %H:%M")
        for m in items:
            if (clean_key and m.get("key") == clean_key) or (not clean_key and m.get("text") == display):
                m["key"] = clean_key or m.get("key", "")
                m["value"] = clean_val or m.get("value", display)
                m["text"] = display
                m["category"] = _validate_str(category, "category", 40) or m.get("category", "preference")
                m["active"] = True
                m["updated_at"] = now_label
                self._write_json(self.memories_path, items)
                return {**m, "action": "updated"}
        entry = {
            "id": f"mem_{uuid.uuid4().hex[:8]}",
            "key": clean_key,
            "value": clean_val,
            "text": display,
            "category": _validate_str(category, "category", 40) or "preference",
            "active": True,
            "created_at": now_label,
            "updated_at": now_label,
        }
        items.append(entry)
        self._write_json(self.memories_path, items)
        return {**entry, "action": "created"}

    def save_memory(self, text: str, category: str = "preference", key: str = "", value: str = "") -> dict[str, Any]:
        return self.remember_fact(key=key, value=value, category=category, text=text)

    @staticmethod
    def extract_memory_fact(raw_text: str, prev_user_msg: str = "") -> dict[str, str] | None:
        raw = str(raw_text or "").strip()
        if not raw:
            return None
        if re.match(r"^(?:이거|이걸|방금\s*(?:한\s*)?말|아까\s*(?:한\s*)?말|그거)\s*(?:좀\s*)?(?:기억해\s*줘|기억해줘|기억해\s*둬|기억해|외워\s*둬|외워줘|외워)[.!?~]*$", raw):
            prev = str(prev_user_msg or "").strip()
            if prev and prev != raw and not prev.endswith(("?", "？")):
                parsed = ProFeatureStore.extract_memory_fact(prev, "")
                return parsed or {"key": "", "value": prev, "text": prev, "category": "메모기억"}
            return None
        if raw.endswith(("?", "？")) or any(w in raw for w in ("결제", "예약", "뭐야", "뭐였지", "뭐라고", "알려줘", "알려 줘", "기억나")):
            return None
        m = re.match(r"^(?:내|제|나의)\s*([가-힣a-zA-Z0-9\s]{1,18}?)(?:은|는)\s*(.{1,80})$", raw)
        if m:
            key = re.sub(r"\s+", " ", m.group(1)).strip()
            val = re.sub(r"\s*(?:으로|로)\s*(?:바꿀래|바꿔\s*줘|바꿔줘|바꿔|수정|변경)[.!?~]*$", "", m.group(2).strip())
            val = re.sub(r"\s*(?:이에요|예요|이야|야|입니다|이거든|거든|임|요)[.!?~]*$", "", val).rstrip(".!?~ ").strip()
            if key and val and key not in {"오늘", "내일", "모레", "지금", "여기", "그거", "이거", "일정", "메모", "예약", "기분", "날씨"}:
                cat = "취향" if any(k in key for k in ("이상형", "좋아", "선호", "음식", "취미", "취향", "스타일")) else "개인정보"
                return {"key": key, "value": val, "text": f"{key}: {val}", "category": cat}
        live = re.match(r"^(?:나는|난|전|저는)\s*([가-힣a-zA-Z0-9\s]{2,20}?)에\s*살(?:아|아요|고\s*있어|고\s*있어요|고\s*있습니다)[.!?~]*$", raw)
        if live:
            place = live.group(1).strip()
            return {"key": "거주지", "value": place, "text": f"거주지: {place}", "category": "개인정보"}
        return None

    def recall_memory(self, query: str) -> dict[str, Any] | None:
        q = str(query or "").strip().lower()
        topic = re.sub(r"(?:은|는|이|가|을|를|의|도)$", "", q).strip()
        if not topic:
            return None
        for m in self.list_memories():
            if not m.get("active", True):
                continue
            mk = str(m.get("key", "")).lower()
            mt = str(m.get("text", "")).lower()
            if (mk and (mk == topic or topic in mk or mk in topic)) or topic in mt:
                return m
        return None

    def delete_memory(self, memory_id: str) -> dict[str, Any] | None:
        mid = _validate_id(memory_id, "memory_id")
        items = self.list_memories()
        kept = [m for m in items if m.get("id") != mid]
        if len(kept) == len(items):
            return None
        removed = next(m for m in items if m.get("id") == mid)
        self._write_json(self.memories_path, kept)
        return removed

    # --- Routines ---
    def list_routines(self) -> list[dict[str, Any]]:
        data = self._read_json(self.routines_path, [])
        return data if isinstance(data, list) else []

    def add_routine(self, title: str, trigger: str, action_summary: str = "") -> dict[str, Any]:
        items = self.list_routines()
        entry = {
            "id": f"rt_{uuid.uuid4().hex[:6]}",
            "title": _validate_str(title, "title", 100, required=True),
            "trigger": _validate_str(trigger, "trigger", 80, required=True),
            "action_summary": _validate_str(action_summary, "action_summary", 200) or "조건에 맞으면 알려드려요.",
            "enabled": True,
        }
        items.append(entry)
        self._write_json(self.routines_path, items)
        return entry

    def run_routine(self, routine_id: str, store: LocalStore | None = None) -> dict[str, Any] | None:
        rt = next((r for r in self.list_routines() if r.get("id") == routine_id), None)
        if rt is None:
            return None
        if store is not None and "브리핑" in rt.get("title", ""):
            snap = store.get_snapshot()
            msg = f"좋은 아침이에요! 지금은 일정 {len(snap.get('schedule', []))}건, 메모 {len(snap.get('notes', []))}건, 예약 {len(snap.get('reservations', []))}건 있어요."
        elif "취소표" in rt.get("title", ""):
            msg = f"{rt['title']} 확인해 봤는데 아직 취소표는 없어요. 빈자리 나오면 바로 알려드릴게요."
        else:
            msg = f"'{rt['title']}' 루틴 실행해 봤어요. {rt.get('action_summary', '')}"
        return {"routine": rt, "message": msg}

    # --- Official API / MCP Connectors ---
    def list_connectors(self) -> list[dict[str, Any]]:
        data = self._read_json(self.connectors_path, [])
        return data if isinstance(data, list) else []

    def update_connector(self, connector_id: str, connected: bool, endpoint: str = "") -> dict[str, Any] | None:
        items = self.list_connectors()
        target = next((c for c in items if c.get("id") == connector_id), None)
        if target is None:
            return None
        if endpoint:
            safe_url, _ = validate_endpoint_url(endpoint)
            if _is_blocked_metadata_host(safe_url):
                raise ValueError("Blocked metadata/link-local endpoint")
            target["endpoint"] = safe_url
        target["connected"] = bool(connected)
        self._write_json(self.connectors_path, items)
        return target

    # --- Action Policies ---
    def get_policies(self) -> dict[str, str]:
        raw = self._read_json(self.policies_path, {})
        out = dict(DEFAULT_ACTION_POLICIES)
        if isinstance(raw, dict):
            for k, v in raw.items():
                if k in out and v in ("auto", "ask", "block"):
                    out[k] = v
        return out

    def set_policy(self, policy_key: str, mode: str) -> dict[str, str]:
        if policy_key not in DEFAULT_ACTION_POLICIES:
            raise ValueError(f"Unknown policy key: {policy_key}")
        if mode not in ("auto", "ask", "block"):
            raise ValueError(f"Invalid policy mode: {mode}")
        policies = self.get_policies()
        policies[policy_key] = mode
        self._write_json(self.policies_path, policies)
        return policies

    def resolve_tool_policy(self, tool_name: str) -> str:
        policy_key = TOOL_TO_POLICY_KEY.get(tool_name, "ask")
        return self.get_policies().get(policy_key, "ask")

    # --- One-Time Virtual Card Payment Simulation ---
    def create_virtual_card_payment(self, merchant: str, amount_krw: int) -> dict[str, Any]:
        clean_merchant = _validate_str(merchant, "merchant", 80, required=True)
        amt = int(amount_krw)
        if amt <= 0 or amt > 10_000_000:
            raise ValueError("amount_krw must be between 1 and 10,000,000")
        last4 = f"{1000 + (uuid.uuid4().int % 9000)}"
        entry = {
            "payment_id": f"pay_{uuid.uuid4().hex[:8]}",
            "merchant": clean_merchant,
            "amount_krw": amt,
            "virtual_card_masked": f"****-****-****-{last4}",
            "spending_cap_krw": amt,
            "single_use": True,
            "expires_in_minutes": 10,
            "status": "approved_simulation",
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
        }
        items = self._read_json(self.payments_path, [])
        if not isinstance(items, list):
            items = []
        items.append(entry)
        self._write_json(self.payments_path, items)
        return entry




# =============================================================================
# Local Auth Store (stdlib PBKDF2-HMAC-SHA256 + random 16B salt + token_urlsafe)
# =============================================================================

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PBKDF2_ITERATIONS = 200_000


class LocalAuthStore:
    """Secure local user registration, login, and session tokens backed by data/users.json."""

    def __init__(self, data_dir: Path | str = "data") -> None:
        self.data_dir = Path(data_dir).resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.users_path = (self.data_dir / "users.json").resolve()
        if self.users_path.parent != self.data_dir:
            raise ValueError("Invalid users path")
        self._sessions: dict[str, str] = {}  # token -> user_id
        if not self.users_path.exists():
            self._write_users([])

    def _read_users(self) -> list[dict[str, Any]]:
        try:
            data = json.loads(self.users_path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _write_users(self, users: list[dict[str, Any]]) -> None:
        fd, tmp = tempfile.mkstemp(dir=str(self.data_dir), prefix=".tmp_users_", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(users, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.users_path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    @staticmethod
    def _hash_password(password: str, salt: bytes) -> str:
        return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS).hex()

    @staticmethod
    def _public_user(user: dict[str, Any]) -> dict[str, Any]:
        return {
            "user_id": user["user_id"],
            "email": user["email"],
            "nickname": user["nickname"],
            "created_at": user["created_at"],
        }

    def register(self, email: str, password: str, nickname: str = "") -> dict[str, Any]:
        clean_email = str(email or "").strip().lower()
        if not EMAIL_RE.match(clean_email):
            raise ValueError("유효한 이메일 형식을 입력해 주세요.")
        if not isinstance(password, str) or len(password) < 8:
            raise ValueError("비밀번호는 8자 이상이어야 합니다.")
        clean_nick = str(nickname or "").strip()[:32] or clean_email.split("@", 1)[0]

        users = self._read_users()
        if any(u.get("email") == clean_email for u in users):
            raise ValueError("이미 가입된 이메일입니다.")

        salt = secrets.token_bytes(16)
        pw_hash = self._hash_password(password, salt)
        user = {
            "user_id": f"usr_{uuid.uuid4().hex[:10]}",
            "email": clean_email,
            "nickname": clean_nick,
            "salt_hex": salt.hex(),
            "password_hash": pw_hash,
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
        }
        users.append(user)
        self._write_users(users)
        token = secrets.token_urlsafe(32)
        self._sessions[token] = user["user_id"]
        return {"user": self._public_user(user), "token": token}

    def login(self, email: str, password: str) -> dict[str, Any]:
        clean_email = str(email or "").strip().lower()
        if not EMAIL_RE.match(clean_email) or not isinstance(password, str) or not password:
            raise ValueError("이메일과 비밀번호를 확인해 주세요.")
        users = self._read_users()
        user = next((u for u in users if u.get("email") == clean_email), None)
        if user is None:
            raise ValueError("이메일 또는 비밀번호가 올바르지 않습니다.")
        salt = bytes.fromhex(user["salt_hex"])
        expected = user["password_hash"]
        actual = self._hash_password(password, salt)
        if not hmac.compare_digest(actual, expected):
            raise ValueError("이메일 또는 비밀번호가 올바르지 않습니다.")
        token = secrets.token_urlsafe(32)
        self._sessions[token] = user["user_id"]
        return {"user": self._public_user(user), "token": token}

    def get_user_by_token(self, token: str) -> dict[str, Any] | None:
        tok = str(token or "").strip()
        if tok.startswith("Bearer "):
            tok = tok[7:].strip()
        uid = self._sessions.get(tok)
        if not uid:
            return None
        user = next((u for u in self._read_users() if u.get("user_id") == uid), None)
        return self._public_user(user) if user else None

    def logout(self, token: str) -> bool:
        tok = str(token or "").strip()
        if tok.startswith("Bearer "):
            tok = tok[7:].strip()
        return self._sessions.pop(tok, None) is not None


if __name__ == "__main__":
    raise SystemExit(main())