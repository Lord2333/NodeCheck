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
CLI_ESCAPE_RE = re.compile(
    r"(```)|(?<!`)(`[^`\n]+`)(?!`)|\\\\([nrt])|\\r\\n|\\n|\\t"
)


def normalize_text(text: str) -> str:
    return " ".join(text.split())


def unescape_cli_text(text: str) -> str:
    """Convert literal CLI escape sequences (\\n, \\r\\n, \\t) into real whitespace.

    Preserves literal escapes inside single-backtick inline code spans (e.g. `\\n`)
    and honors explicit double-backslash escapes (\\\\n -> \\n), while allowing fenced
    code blocks passed on a single CLI line (```bash\\ncmd\\n```) to expand newlines.
    """
    normalized = text.replace("\r\n", "\n")

    def _replace(match: re.Match[str]) -> str:
        if match.group(1) is not None:
            return match.group(1)
        if match.group(2) is not None:
            return match.group(2)
        if match.group(3) is not None:
            return f"\\{match.group(3)}"
        token = match.group(0)
        if token in ("\\r\\n", "\\n"):
            return "\n"
        if token == "\\t":
            return "\t"
        return token

    return CLI_ESCAPE_RE.sub(_replace, normalized)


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
    script_parents = Path(__file__).resolve().parents
    script_repo: Path | None = None
    if len(script_parents) >= 5:
        repo_candidate = script_parents[4]
        if (repo_candidate / ".git").exists() or (repo_candidate / ".agents").exists():
            script_repo = repo_candidate.resolve()

    if workspace_paths:
        candidates = [
            Path(c).expanduser().resolve()
            for c in workspace_paths
            if isinstance(c, str) and c.strip()
        ]
        if candidates:
            if script_repo and script_repo in candidates:
                return script_repo
            for cand in candidates:
                if (cand / ".agents").exists() or (cand / ".git").exists():
                    return cand
            return candidates[0]

    start = Path(cwd).expanduser().resolve() if cwd and cwd.strip() else Path.cwd().resolve()
    for path in (start, *start.parents):
        if (path / ".git").exists() or (path / ".agents").exists():
            return path

    if script_repo is not None:
        return script_repo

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

    safe_title = scrub_secret_text(title, webhook_url=resolved_url, secret=resolved_secret)
    safe_summary = scrub_secret_text(summary, webhook_url=resolved_url, secret=resolved_secret)
    safe_details = scrub_secret_text(details, webhook_url=resolved_url, secret=resolved_secret)
    safe_cwd = scrub_secret_text(cwd, webhook_url=resolved_url, secret=resolved_secret)

    payload = build_feishu_card_payload(
        title=safe_title,
        status=status,
        summary=safe_summary,
        duration_text=duration_text,
        details=safe_details,
        cwd=safe_cwd,
        project_name=project_name,
        secret=resolved_secret,
        now_ts=now_ts,
    )

    try:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            resolved_url,
            data=data,
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )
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


ERROR_OR_LIMIT_REASONS: set[str] = {
    "ERROR",
    "MAX_INVOCATIONS",
    "MAX_FORCED_INVOCATIONS",
    "MAX_TOKEN_BUDGET_EXCEEDED",
}

SUBSTANTIVE_TOOLS: set[str] = {
    "run_command",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
    "invoke_subagent",
    "swarm",
    "send_message",
}


def _id_variants(conv_id: str) -> set[str]:
    cleaned = conv_id.strip()
    if not cleaned:
        return set()
    variants = {cleaned}
    if "/" in cleaned:
        tail = cleaned.rsplit("/", 1)[-1].strip()
        if tail:
            variants.add(tail)
    return variants


def _is_known_parent(state: dict[str, Any], target_id: str) -> bool:
    target_variants = _id_variants(target_id)
    if not target_variants:
        return False
    for item in state.get("dispatched_subagents", []):
        if isinstance(item, dict):
            parent_id = str(item.get("parent_conversation_id") or "")
            if target_variants & _id_variants(parent_id):
                return True
    for cid, entry in state.get("conversations", {}).items():
        if isinstance(entry, dict) and entry.get("subagent_dispatched"):
            if target_variants & _id_variants(str(cid)):
                return True
    return False


def _is_conversation_subagent(
    state: dict[str, Any],
    conv_id: str,
    last_user_input: str,
    now_ts: float,
) -> bool:
    variants = _id_variants(conv_id)
    convs = state.get("conversations", {})
    for cid, entry in convs.items():
        if isinstance(entry, dict) and entry.get("is_subagent"):
            if variants & _id_variants(str(cid)):
                return True
    return _matches_dispatched_subagent(state, conv_id, last_user_input, now_ts)


def _matches_dispatched_subagent(
    state: dict[str, Any],
    conv_id: str,
    last_user_input: str,
    now_ts: float,
) -> bool:
    norm_input = normalize_text(last_user_input)
    if not norm_input:
        return False
    conv_variants = _id_variants(conv_id)
    input_hash = hashlib.sha256(norm_input.encode("utf-8")).hexdigest()
    for item in state.get("dispatched_subagents", []):
        if not isinstance(item, dict):
            continue
        created_at = float(item.get("created_at") or 0.0)
        if (now_ts - created_at) > SUBAGENT_TTL_SECONDS:
            continue
        parent_id = str(item.get("parent_conversation_id") or "").strip()
        parent_variants = _id_variants(parent_id)
        if conv_variants and parent_variants and (conv_variants & parent_variants):
            continue
        if item.get("prompt_hash") == input_hash:
            return True
        prefix = str(item.get("prompt_prefix") or "")
        if len(prefix) >= 40 and prefix in norm_input:
            return True
        if prefix:
            if parent_variants and any(pv in norm_input for pv in parent_variants) and prefix in norm_input:
                return True
            if "<SYSTEM_MESSAGE>" in last_user_input and f"content={prefix}" in norm_input:
                return True
        require_all = item.get("require_all")
        if (
            isinstance(require_all, list)
            and require_all
            and all(isinstance(part, str) and part and part in norm_input for part in require_all)
        ):
            return True
    return False


def _record_subagent_prompt(
    state: dict[str, Any],
    parent_conv_id: str,
    prompt_text: str,
    role: str,
    now_ts: float,
    require_all: list[str] | None = None,
) -> None:
    norm = normalize_text(prompt_text)
    cleaned_parts = [normalize_text(p) for p in (require_all or []) if normalize_text(p)]
    if not norm and not cleaned_parts:
        return
    entries = state.setdefault("dispatched_subagents", [])
    entry: dict[str, Any] = {
        "prompt_hash": hashlib.sha256(norm.encode("utf-8")).hexdigest() if norm else "",
        "prompt_prefix": norm[:200],
        "parent_conversation_id": parent_conv_id,
        "role": role,
        "created_at": now_ts,
    }
    if cleaned_parts:
        entry["require_all"] = cleaned_parts
    entries.append(entry)


def handle_pre_invocation(
    payload: dict[str, Any],
    now_ts: float | None = None,
) -> dict[str, Any]:
    effective_now = time.time() if now_ts is None else now_ts
    conv_id = str(payload.get("conversationId") or "").strip()
    invocation_num = payload.get("invocationNum")
    last_input = str(payload.get("lastUserInput") or "")
    cwd = str(payload.get("cwd") or "")
    raw_ws = payload.get("workspacePaths")
    workspace_paths = raw_ws if isinstance(raw_ws, list) else None

    ws_root = resolve_workspace_root(cwd=cwd, workspace_paths=workspace_paths)
    state_path = get_state_path(ws_root)

    def mutate(state: dict[str, Any]) -> None:
        convs = state.setdefault("conversations", {})
        key = conv_id or "__default__"
        conv = convs.setdefault(key, {})
        if _is_conversation_subagent(state, conv_id, last_input, effective_now):
            conv["is_subagent"] = True

        is_wakeup = bool(conv.get("awaiting_wakeup")) and (
            not last_input.strip()
            or "<SYSTEM_MESSAGE>" in last_input
            or hash_prompt(last_input) == conv.get("turn_input_hash")
        )

        if is_wakeup and invocation_num == 0:
            conv["awaiting_wakeup"] = False
        elif invocation_num == 0 or "turn_started_at" not in conv:
            conv["turn_started_at"] = effective_now
            conv["task_started_at"] = effective_now
            conv["tool_count"] = 0
            conv["subagent_dispatched"] = False
            conv["turn_notified"] = False
            conv["consumed_by_stop"] = True
            conv["last_sent_at"] = 0.0
            conv["sent_task_keys"] = []
            conv["awaiting_wakeup"] = False
            conv["turn_input_hash"] = hash_prompt(last_input)
            conv["is_subagent"] = bool(conv.get("is_subagent", False))

        conv["updated_at"] = effective_now

    locked_state_update(state_path, mutate, now_ts=effective_now)
    return {"injectSteps": [], "terminationBehavior": ""}


def handle_post_tool(
    payload: dict[str, Any],
    now_ts: float | None = None,
) -> dict[str, Any]:
    effective_now = time.time() if now_ts is None else now_ts
    conv_id = str(payload.get("conversationId") or "").strip()
    last_input = str(payload.get("lastUserInput") or "")
    cwd = str(payload.get("cwd") or "")
    raw_ws = payload.get("workspacePaths")
    workspace_paths = raw_ws if isinstance(raw_ws, list) else None
    tool_call = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    tool_name = str(tool_call.get("name") or "").strip()
    args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else {}

    ws_root = resolve_workspace_root(cwd=cwd, workspace_paths=workspace_paths)
    state_path = get_state_path(ws_root)

    def mutate(state: dict[str, Any]) -> None:
        convs = state.setdefault("conversations", {})
        key = conv_id or "__default__"
        conv = convs.setdefault(key, {})
        if _is_conversation_subagent(state, conv_id, last_input, effective_now):
            conv["is_subagent"] = True
        if tool_name in SUBSTANTIVE_TOOLS:
            conv["tool_count"] = int(conv.get("tool_count") or 0) + 1

        if tool_name == "invoke_subagent":
            conv["subagent_dispatched"] = True
            subagents = args.get("Subagents")
            if isinstance(subagents, list):
                for item in subagents:
                    if isinstance(item, dict):
                        _record_subagent_prompt(
                            state,
                            parent_conv_id=conv_id,
                            prompt_text=str(item.get("Prompt") or ""),
                            role=str(item.get("Role") or ""),
                            now_ts=effective_now,
                        )
        elif tool_name == "swarm" and str(args.get("action") or "").strip().lower() == "add":
            conv["subagent_dispatched"] = True
            brief = str(args.get("brief") or "")
            role = str(args.get("name") or "swarm-worker")
            tasks = args.get("tasks")
            _record_subagent_prompt(
                state,
                parent_conv_id=conv_id,
                prompt_text=brief,
                role=role,
                now_ts=effective_now,
            )
            if isinstance(tasks, list):
                for task_item in tasks:
                    if isinstance(task_item, str) and task_item.strip():
                        _record_subagent_prompt(
                            state,
                            parent_conv_id=conv_id,
                            prompt_text=f"{brief} {task_item}",
                            role=role,
                            now_ts=effective_now,
                            require_all=[brief, task_item] if brief.strip() else [task_item],
                        )
        elif tool_name == "send_message":
            recipient = str(args.get("Recipient") or "").strip()
            caller_is_sub = bool(conv.get("is_subagent"))
            caller_variants = _id_variants(conv_id)
            recipient_variants = _id_variants(recipient)
            if (
                not caller_is_sub
                and recipient
                and not (caller_variants & recipient_variants)
                and not _is_known_parent(state, recipient)
            ):
                for rkey in recipient_variants:
                    rec_conv = convs.setdefault(rkey, {})
                    rec_conv["is_subagent"] = True
                    rec_conv["updated_at"] = effective_now

        conv["updated_at"] = effective_now

    locked_state_update(state_path, mutate, now_ts=effective_now)
    return {}


def _select_active_parent_conv_id(
    convs: dict[str, Any],
    explicit_conv_id: str,
    now_ts: float,
) -> str | None:
    if explicit_conv_id:
        return explicit_conv_id
    best_id: str | None = None
    best_updated = -1.0
    for cid, entry in convs.items():
        if not isinstance(entry, dict) or entry.get("is_subagent"):
            continue
        updated_at = float(entry.get("updated_at") or entry.get("turn_started_at") or 0.0)
        if (now_ts - updated_at) <= DEDUP_TTL_SECONDS and updated_at > best_updated:
            best_updated = updated_at
            best_id = cid
    return best_id


def handle_send(
    args: argparse.Namespace,
    sender: Callable[..., tuple[bool, str]] | None = None,
    now_ts: float | None = None,
) -> int:
    effective_now = time.time() if now_ts is None else now_ts
    ws_root = resolve_workspace_root(cwd=args.cwd)
    state_path = get_state_path(ws_root)
    explicit_conv_id = str(getattr(args, "conversation_id", "") or "").strip()
    task_key = str(getattr(args, "task_key", "") or "").strip()
    explicit_duration = parse_duration_arg(getattr(args, "duration", None))

    def read_context(state: dict[str, Any]) -> tuple[bool, str | None, str]:
        convs = state.setdefault("conversations", {})
        target_id = _select_active_parent_conv_id(convs, explicit_conv_id, effective_now)
        conv = convs.get(target_id, {}) if target_id else {}

        if task_key and isinstance(conv.get("sent_task_keys"), list) and task_key in conv["sent_task_keys"]:
            return True, target_id, explicit_duration or "未计时"

        if explicit_duration:
            return False, target_id, explicit_duration

        started_at = conv.get("task_started_at") or conv.get("turn_started_at")
        if isinstance(started_at, (int, float)) and not isinstance(started_at, bool):
            return False, target_id, format_duration(max(0.0, effective_now - float(started_at)))
        return False, target_id, "未计时（手动触发）"

    already_sent, target_conv_id, duration_text = locked_state_update(
        state_path,
        read_context,
        now_ts=effective_now,
    )
    if already_sent:
        print(f"Feishu notification skipped (duplicate task-key: {task_key}).")
        return 0

    clean_title = normalize_text(unescape_cli_text(args.title))
    clean_summary = unescape_cli_text(args.summary)
    clean_details = unescape_cli_text(args.details)

    sender_fn = sender or send_feishu_card
    ok, msg = sender_fn(
        title=clean_title,
        status=args.status,
        summary=clean_summary,
        duration_text=duration_text,
        details=clean_details,
        cwd=args.cwd or str(ws_root),
        project_name=ws_root.name or "NodeCheck",
        timeout=args.timeout,
        now_ts=effective_now,
    )

    if ok:
        def record_sent(state: dict[str, Any]) -> None:
            convs = state.setdefault("conversations", {})
            key = target_conv_id or "__default__"
            conv = convs.setdefault(key, {})
            conv["last_sent_at"] = effective_now
            conv["consumed_by_stop"] = False
            conv["turn_notified"] = True
            conv["task_started_at"] = effective_now
            conv["updated_at"] = effective_now
            if task_key:
                keys = conv.setdefault("sent_task_keys", [])
                if isinstance(keys, list) and task_key not in keys:
                    keys.append(task_key)

        locked_state_update(state_path, record_sent, now_ts=effective_now)
        print("Feishu notification sent successfully.")
        return 0

    print(f"Failed to send Feishu notification: {msg}", file=sys.stderr)
    return 1


def handle_stop(
    payload: dict[str, Any],
    sender: Callable[..., tuple[bool, str]] | None = None,
    now_ts: float | None = None,
) -> dict[str, str]:
    effective_now = time.time() if now_ts is None else now_ts
    reason = str(payload.get("terminationReason") or "UNKNOWN")
    if reason == "USER_CANCELED":
        return {"decision": "stop"}

    conv_id = str(payload.get("conversationId") or "").strip()
    last_input = str(payload.get("lastUserInput") or "")
    cwd = str(payload.get("cwd") or "")
    err = str(payload.get("error") or "").strip()
    fully_idle = payload.get("fullyIdle")
    raw_ws = payload.get("workspacePaths")
    workspace_paths = raw_ws if isinstance(raw_ws, list) else None

    ws_root = resolve_workspace_root(cwd=cwd, workspace_paths=workspace_paths)
    state_path = get_state_path(ws_root)

    def decide_and_mark(state: dict[str, Any]) -> tuple[bool, str]:
        convs = state.setdefault("conversations", {})
        key = conv_id or "__default__"
        conv = convs.setdefault(key, {})
        conv["updated_at"] = effective_now

        is_sub = _is_conversation_subagent(state, conv_id, last_input, effective_now)
        if is_sub:
            conv["is_subagent"] = True
            return False, "0 秒"

        if reason not in ERROR_OR_LIMIT_REASONS:
            if fully_idle is False:
                conv["awaiting_wakeup"] = True
                return False, "0 秒"

            conv["awaiting_wakeup"] = False
            last_sent_at = float(conv.get("last_sent_at") or 0.0)
            consumed = bool(conv.get("consumed_by_stop", True))
            within_ttl = (effective_now - last_sent_at) < DEDUP_TTL_SECONDS
            if conv.get("turn_notified") or (not consumed and within_ttl):
                conv["consumed_by_stop"] = True
                return False, "0 秒"

            if int(conv.get("tool_count") or 0) == 0:
                return False, "0 秒"
        else:
            conv["awaiting_wakeup"] = False

        started_at = conv.get("task_started_at") or conv.get("turn_started_at")
        dur = (
            format_duration(max(0.0, effective_now - float(started_at)))
            if isinstance(started_at, (int, float)) and not isinstance(started_at, bool)
            else "未计时"
        )
        return True, dur

    should_send, duration_text = locked_state_update(
        state_path, decide_and_mark, now_ts=effective_now
    )
    if not should_send:
        return {"decision": "stop"}

    env_url = os.environ.get("FEISHU_WEBHOOK_URL", "")
    env_secret = os.environ.get("FEISHU_SECRET", "")
    clean_prompt = scrub_secret_text(normalize_text(last_input), webhook_url=env_url, secret=env_secret)
    short_prompt = _truncate_text(clean_prompt, 42) if clean_prompt else ""
    if reason == "NO_TOOL_CALL":
        status = "info"
        title = short_prompt or "任务已结束"
        summary = "任务执行已结束（Stop Hook 兜底推送）。"
    elif reason == "ERROR":
        status = "error"
        title = f"任务执行出错：{short_prompt}" if short_prompt else "任务执行出错"
        summary = "任务执行过程中发生异常中断。"
    elif reason in ERROR_OR_LIMIT_REASONS:
        status = "warning"
        title = f"任务中止 ({reason})"
        summary = f"任务因达到限制而中止：`{reason}`。"
    else:
        status = "info"
        title = f"任务结束 ({reason})"
        summary = f"任务结束状态：`{reason}`。"

    detail_lines = [f"- **结束状态**：`{reason}`"]
    if clean_prompt:
        detail_lines.append(f"- **任务指令**：{_truncate_text(clean_prompt, 300)}")
    if err:
        safe_err = scrub_secret_text(err, webhook_url=env_url, secret=env_secret)
        detail_lines.append(f"- **错误信息**：`{_truncate_text(safe_err, 400)}`")

    sender_fn = sender or send_feishu_card
    ok, msg = sender_fn(
        title=scrub_secret_text(title, webhook_url=env_url, secret=env_secret),
        status=status,
        summary=summary,
        duration_text=duration_text,
        details="\n".join(detail_lines),
        cwd=cwd or str(ws_root),
        project_name=ws_root.name or "NodeCheck",
        timeout=6.0,
        now_ts=effective_now,
    )

    if ok:
        def mark_sent(state: dict[str, Any]) -> None:
            convs = state.setdefault("conversations", {})
            key = conv_id or "__default__"
            conv = convs.setdefault(key, {})
            conv["last_sent_at"] = effective_now
            conv["consumed_by_stop"] = True
            conv["turn_notified"] = True
            conv["updated_at"] = effective_now

        locked_state_update(state_path, mark_sent, now_ts=effective_now)
    else:
        safe_msg = scrub_secret_text(msg, webhook_url=env_url, secret=env_secret)
        print(f"[hook-stop] Feishu notify skipped/failed: {safe_msg}", file=sys.stderr)

    return {"decision": "stop"}


def _read_stdin_json() -> dict[str, Any]:
    raw = sys.stdin.read()
    if not raw.strip():
        return {}
    parsed = json.loads(raw)
    return parsed if isinstance(parsed, dict) else {}


def _scrub_exc(exc: Exception) -> str:
    return scrub_secret_text(
        str(exc),
        webhook_url=os.environ.get("FEISHU_WEBHOOK_URL", ""),
        secret=os.environ.get("FEISHU_SECRET", ""),
    )


def _cmd_hook_pre_invocation(_args: argparse.Namespace) -> int:
    fallback = {"injectSteps": [], "terminationBehavior": ""}
    try:
        out = handle_pre_invocation(_read_stdin_json())
    except Exception as exc:
        print(f"[hook-pre-invocation] ignored error: {_scrub_exc(exc)}", file=sys.stderr)
        out = fallback
    print(json.dumps(out, ensure_ascii=False))
    return 0


def _cmd_hook_post_tool(_args: argparse.Namespace) -> int:
    try:
        out = handle_post_tool(_read_stdin_json())
    except Exception as exc:
        print(f"[hook-post-tool] ignored error: {_scrub_exc(exc)}", file=sys.stderr)
        out = {}
    print(json.dumps(out, ensure_ascii=False))
    return 0


def _cmd_hook_stop(_args: argparse.Namespace) -> int:
    try:
        out = handle_stop(_read_stdin_json())
    except Exception as exc:
        print(f"[hook-stop] ignored error: {_scrub_exc(exc)}", file=sys.stderr)
        out = {"decision": "stop"}
    print(json.dumps(out, ensure_ascii=False))
    return 0


def build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="NodeCheck Feishu Task Notifier")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_send = subparsers.add_parser("send", help="Send a rich AI-summarized Feishu card")
    p_send.add_argument("--title", required=True, help="Task name / card title")
    p_send.add_argument(
        "--status",
        choices=["success", "info", "warning", "error"],
        default="success",
        help="Execution result status",
    )
    p_send.add_argument("--summary", required=True, help="Markdown summary of results")
    p_send.add_argument("--details", default="", help="Optional details / subagent results / checks")
    p_send.add_argument("--cwd", default="", help="Optional working directory")
    p_send.add_argument("--conversation-id", default="", help="Optional conversation UUID")
    p_send.add_argument("--duration", default="", help="Optional explicit duration (seconds or text)")
    p_send.add_argument("--task-key", default="", help="Optional per-task deduplication key")
    p_send.add_argument("--timeout", type=float, default=8.0, help="HTTP timeout in seconds")
    p_send.set_defaults(func=handle_send)

    p_pre = subparsers.add_parser("hook-pre-invocation", help="PreInvocation hook handler")
    p_pre.set_defaults(func=_cmd_hook_pre_invocation)

    p_post = subparsers.add_parser("hook-post-tool", help="PostToolUse hook handler")
    p_post.set_defaults(func=_cmd_hook_post_tool)

    p_stop = subparsers.add_parser("hook-stop", help="Stop hook handler")
    p_stop.set_defaults(func=_cmd_hook_stop)

    return parser


def main() -> int:
    parser = build_cli_parser()
    args = parser.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
