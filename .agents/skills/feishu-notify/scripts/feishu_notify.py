#!/usr/bin/env python3
"""Feishu (飞书) interactive card notifier with turn/task timing and subagent aggregation.

Designed for Antigravity workspace hooks (`.agents/hooks.json`) and agent CLI (`send`).
Uses Python standard library only.
"""

from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import hmac
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, TypeVar

T = TypeVar("T")

CST_TZ = timezone(timedelta(hours=8))
DEDUP_TTL_SECONDS = 600.0
SUBAGENT_TTL_SECONDS = 7200.0
CONVERSATION_TTL_SECONDS = 86400.0
MAX_MARKDOWN_CHARS = 3000

STATUS_STYLE: dict[str, tuple[str, str, str]] = {
    "success": ("green", "✅", "✅ 成功"),
    "info": ("blue", "ℹ️", "ℹ️ 信息汇总"),
    "warning": ("orange", "⚠️", "⚠️ 部分完成 / 警告"),
    "error": ("red", "❌", "❌ 失败 / 阻塞"),
}

FEISHU_HOOK_PATH_RE = re.compile(r"/hook/[^/\s?#]+", re.IGNORECASE)
DURATION_NUM_RE = re.compile(r"^\d+(?:\.\d+)?$")


def normalize_text(text: str) -> str:
    return " ".join(text.split())


def hash_prompt(text: str) -> str:
    return hashlib.sha256(normalize_text(text).encode("utf-8")).hexdigest()


def format_duration(seconds: float) -> str:
    if seconds < 1:
        return "< 1 秒"
    total = int(round(seconds))
    if total < 1:
        return "< 1 秒"
    if total < 60:
        return f"{total} 秒"
    minutes, rem_sec = divmod(total, 60)
    if minutes < 60:
        return f"{minutes} 分 {rem_sec:02d} 秒"
    hours, rem_min = divmod(minutes, 60)
    return f"{hours} 小时 {rem_min:02d} 分 {rem_sec:02d} 秒"


def parse_duration_arg(raw: str | None) -> str | None:
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if DURATION_NUM_RE.fullmatch(cleaned):
        return format_duration(float(cleaned))
    return cleaned


def resolve_workspace_root(
    cwd: str | None = None,
    workspace_paths: list[str] | None = None,
) -> Path:
    if workspace_paths:
        for candidate in workspace_paths:
            if isinstance(candidate, str) and candidate.strip():
                return Path(candidate).expanduser().resolve()

    start = Path(cwd).expanduser().resolve() if cwd and cwd.strip() else Path.cwd().resolve()
    for path in (start, *start.parents):
        if (path / ".git").exists() or (path / ".agents").exists():
            return path

    script_parents = Path(__file__).resolve().parents
    if len(script_parents) >= 5:
        repo_candidate = script_parents[4]
        if (repo_candidate / ".git").exists() or (repo_candidate / ".agents").exists():
            return repo_candidate

    return start


def get_state_path(workspace_root: Path) -> Path:
    override = os.environ.get("FEISHU_NOTIFY_STATE_FILE", "").strip()
    if override:
        return Path(override).expanduser()
    digest = hashlib.sha256(str(workspace_root.resolve()).encode("utf-8")).hexdigest()[:12]
    return Path(f"/tmp/feishu_notify_state_{digest}.json")


def _prune_state(state: dict[str, Any], now_ts: float) -> dict[str, Any]:
    convs = state.get("conversations")
    if not isinstance(convs, dict):
        convs = {}
    pruned_convs: dict[str, Any] = {}
    for conv_id, entry in convs.items():
        if not isinstance(conv_id, str) or not isinstance(entry, dict):
            continue
        updated_at = float(entry.get("updated_at") or entry.get("turn_started_at") or now_ts)
        if (now_ts - updated_at) <= CONVERSATION_TTL_SECONDS:
            pruned_convs[conv_id] = entry
    state["conversations"] = pruned_convs

    subagents = state.get("dispatched_subagents")
    if not isinstance(subagents, list):
        subagents = []
    pruned_subagents = [
        item
        for item in subagents
        if isinstance(item, dict)
        and (now_ts - float(item.get("created_at") or 0.0)) <= SUBAGENT_TTL_SECONDS
    ]
    state["dispatched_subagents"] = pruned_subagents[-200:]
    return state


def locked_state_update(
    state_path: Path,
    mutator: Callable[[dict[str, Any]], T],
    now_ts: float | None = None,
) -> T:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = state_path.with_name(f"{state_path.name}.lock")
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        raw_state: dict[str, Any] = {}
        try:
            if state_path.exists():
                parsed = json.loads(state_path.read_text(encoding="utf-8"))
                if isinstance(parsed, dict):
                    raw_state = parsed
        except Exception:
            raw_state = {}

        effective_now = time.time() if now_ts is None else now_ts
        state = _prune_state(raw_state, effective_now)
        result = mutator(state)

        tmp_fd, tmp_name = tempfile.mkstemp(
            prefix=f".{state_path.name}.",
            dir=str(state_path.parent),
        )
        try:
            with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
                json.dump(state, fh, ensure_ascii=False)
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, state_path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return result
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


def gen_sign(timestamp: str, secret: str) -> str:
    """Compute Feishu custom bot webhook v2 HMAC-SHA256 signature."""
    string_to_sign = f"{timestamp}\n{secret}"
    hmac_code = hmac.new(string_to_sign.encode("utf-8"), digestmod=hashlib.sha256).digest()
    return base64.b64encode(hmac_code).decode("utf-8")


def scrub_secret_text(text: str, webhook_url: str = "", secret: str = "") -> str:
    msg = text
    needles: set[str] = set()
    for raw in (webhook_url, secret):
        cleaned = raw.strip()
        if len(cleaned) >= 4:
            needles.add(cleaned)
            encoded = urllib.parse.quote(cleaned, safe="")
            if len(encoded) >= 4:
                needles.add(encoded)

    if webhook_url.strip():
        try:
            parsed = urllib.parse.urlparse(webhook_url.strip())
            for seg in parsed.path.split("/"):
                if len(seg) >= 8:
                    needles.add(seg)
            for _, val in urllib.parse.parse_qsl(parsed.query):
                if len(val) >= 6:
                    needles.add(val)
        except Exception:
            pass

    for needle in sorted(needles, key=len, reverse=True):
        if needle in msg:
            msg = msg.replace(needle, "[REDACTED]")

    msg = FEISHU_HOOK_PATH_RE.sub("/hook/[REDACTED]", msg)
    return msg


def _compact_cwd(cwd: str) -> str:
    cleaned = cwd.strip()
    if not cleaned:
        return "NodeCheck"
    parts = [p for p in Path(cleaned).parts if p not in ("/", "")]
    if len(parts) >= 2:
        return "/".join(parts[-2:])
    return parts[-1] if parts else cleaned


def _truncate_text(text: str, limit: int) -> str:
    cleaned = text.strip()
    if len(cleaned) <= limit:
        return cleaned
    return f"{cleaned[: max(0, limit - 3)].rstrip()}..."


def build_feishu_card_payload(
    title: str,
    status: str,
    summary: str,
    duration_text: str,
    details: str = "",
    cwd: str = "",
    project_name: str = "NodeCheck",
    secret: str = "",
    now_ts: float | None = None,
) -> dict[str, Any]:
    template, emoji, result_label = STATUS_STYLE.get(status, ("blue", "ℹ️", "ℹ️ 信息汇总"))
    clean_title = title.strip() or "任务执行通知"
    clean_project = project_name.strip() or "NodeCheck"

    if clean_project.lower() in clean_title.lower():
        header_text = f"{emoji} {clean_title}"
    else:
        header_text = f"{emoji} {clean_project} · {clean_title}"

    effective_now = time.time() if now_ts is None else now_ts
    now_str = datetime.fromtimestamp(effective_now, tz=CST_TZ).strftime(
        "%Y-%m-%d %H:%M:%S (UTC+8)"
    )

    body_sections: list[str] = []
    if summary.strip():
        body_sections.append(f"**执行摘要**\n{summary.strip()}")
    if details.strip():
        body_sections.append(f"**变更与验证明细**\n{details.strip()}")
    body_markdown = _truncate_text("\n\n".join(body_sections) or "任务已结束。", MAX_MARKDOWN_CHARS)

    cwd_display = _compact_cwd(cwd)
    payload: dict[str, Any] = {
        "msg_type": "interactive",
        "card": {
            "config": {"wide_screen_mode": True},
            "header": {
                "template": template,
                "title": {"tag": "plain_text", "content": header_text},
            },
            "elements": [
                {
                    "tag": "div",
                    "fields": [
                        {
                            "is_short": True,
                            "text": {"tag": "lark_md", "content": f"**任务名称**\n{clean_title}"},
                        },
                        {
                            "is_short": True,
                            "text": {
                                "tag": "lark_md",
                                "content": f"**执行耗时**\n{duration_text or '未计时'}",
                            },
                        },
                        {
                            "is_short": True,
                            "text": {
                                "tag": "lark_md",
                                "content": f"**执行结果**\n{result_label}",
                            },
                        },
                        {
                            "is_short": True,
                            "text": {"tag": "lark_md", "content": f"**所属项目**\n{clean_project}"},
                        },
                    ],
                },
                {"tag": "hr"},
                {"tag": "markdown", "content": body_markdown},
                {
                    "tag": "note",
                    "elements": [
                        {
                            "tag": "plain_text",
                            "content": f"工作目录：{cwd_display} · 完成时间：{now_str}",
                        }
                    ],
                },
            ],
        },
    }

    cleaned_secret = secret.strip()
    if cleaned_secret:
        ts = str(int(effective_now))
        payload["timestamp"] = ts
        payload["sign"] = gen_sign(ts, cleaned_secret)

    return payload


def send_feishu_card(
    title: str,
    status: str,
    summary: str,
    duration_text: str,
    details: str = "",
    cwd: str = "",
    project_name: str = "NodeCheck",
    timeout: float = 8.0,
    webhook_url: str | None = None,
    secret: str | None = None,
    now_ts: float | None = None,
) -> tuple[bool, str]:
    resolved_url = (
        os.environ.get("FEISHU_WEBHOOK_URL", "") if webhook_url is None else webhook_url
    ).strip()
    if not resolved_url:
        return False, "FEISHU_WEBHOOK_URL is not set"

    resolved_secret = (
        os.environ.get("FEISHU_SECRET", "") if secret is None else secret
    ).strip()

    payload = build_feishu_card_payload(
        title=title,
        status=status,
        summary=summary,
        duration_text=duration_text,
        details=details,
        cwd=cwd,
        project_name=project_name,
        secret=resolved_secret,
        now_ts=now_ts,
    )

    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        resolved_url,
        data=data,
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp_text = resp.read().decode("utf-8", errors="replace")
            resp_json = json.loads(resp_text)
            code = resp_json.get("code", resp_json.get("StatusCode", -1))
            if code == 0:
                return True, "ok"
            return False, scrub_secret_text(
                f"Feishu API error: {resp_text}",
                webhook_url=resolved_url,
                secret=resolved_secret,
            )
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return False, scrub_secret_text(
            f"HTTP {exc.code}: {body}",
            webhook_url=resolved_url,
            secret=resolved_secret,
        )
    except Exception as exc:
        return False, scrub_secret_text(
            str(exc),
            webhook_url=resolved_url,
            secret=resolved_secret,
        )
