from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import feishu_notify  # noqa: E402


class Task1CoreUtilsTests(unittest.TestCase):
    def test_format_duration_variants(self) -> None:
        self.assertEqual(feishu_notify.format_duration(0.4), "< 1 秒")
        self.assertEqual(feishu_notify.format_duration(-3.0), "< 1 秒")
        self.assertEqual(feishu_notify.format_duration(42), "42 秒")
        self.assertEqual(feishu_notify.format_duration(125), "2 分 05 秒")
        self.assertEqual(feishu_notify.format_duration(3665), "1 小时 01 分 05 秒")

    def test_parse_duration_arg(self) -> None:
        self.assertEqual(feishu_notify.parse_duration_arg("95"), "1 分 35 秒")
        self.assertEqual(feishu_notify.parse_duration_arg("约 2 分钟"), "约 2 分钟")
        self.assertIsNone(feishu_notify.parse_duration_arg(""))
        self.assertIsNone(feishu_notify.parse_duration_arg("   "))
        self.assertIsNone(feishu_notify.parse_duration_arg(None))

    def test_build_feishu_card_payload_fields_and_signature(self) -> None:
        now_ts = 1765281600.0  # 2025-12-09 20:00:00 UTC+8
        secret = "feishu_secret_demo_123"
        payload = feishu_notify.build_feishu_card_payload(
            title="完成飞书通知模块开发",
            status="success",
            summary="已完成脚本与 Hook 配置",
            duration_text="1 分 24 秒",
            details="- 新增 `.agents/hooks.json`\n- 单元测试 100% 通过",
            cwd="/home/antigravity/Lord2333/NodeCheck",
            project_name="NodeCheck",
            secret=secret,
            now_ts=now_ts,
        )

        self.assertEqual(payload["msg_type"], "interactive")
        card = payload["card"]
        self.assertTrue(card["config"]["wide_screen_mode"])
        self.assertEqual(card["header"]["template"], "green")
        self.assertEqual(
            card["header"]["title"]["content"],
            "✅ NodeCheck · 完成飞书通知模块开发",
        )

        fields_elem = card["elements"][0]
        self.assertEqual(fields_elem["tag"], "div")
        field_texts = [f["text"]["content"] for f in fields_elem["fields"]]
        joined_fields = "\n".join(field_texts)
        self.assertIn("**任务名称**\n完成飞书通知模块开发", joined_fields)
        self.assertIn("**执行耗时**\n1 分 24 秒", joined_fields)
        self.assertIn("**执行结果**\n✅ 成功", joined_fields)
        self.assertIn("**所属项目**\nNodeCheck", joined_fields)

        body_elem = next(el for el in card["elements"] if el.get("tag") == "markdown")
        self.assertIn("已完成脚本与 Hook 配置", body_elem["content"])
        self.assertIn("新增 `.agents/hooks.json`", body_elem["content"])

        note_elem = next(el for el in card["elements"] if el.get("tag") == "note")
        note_text = note_elem["elements"][0]["content"]
        self.assertIn("Lord2333/NodeCheck", note_text)
        self.assertIn("(UTC+8)", note_text)

        # Independent HMAC-SHA256 verification
        ts = payload["timestamp"]
        self.assertEqual(ts, str(int(now_ts)))
        expected_sig = base64.b64encode(
            hmac.new(f"{ts}\n{secret}".encode("utf-8"), digestmod=hashlib.sha256).digest()
        ).decode("utf-8")
        self.assertEqual(payload["sign"], expected_sig)

    def test_scrub_secret_text_redacts_webhook_and_secret(self) -> None:
        webhook_url = "https://open.feishu.cn/open-apis/bot/v2/hook/abc123secretHookToken"
        secret = "my_super_secret_hmac_key"
        raw = (
            f"POST {webhook_url} failed: token=abc123secretHookToken, "
            f"sign_secret={secret}, extra=/hook/otherSecretPath"
        )
        scrubbed = feishu_notify.scrub_secret_text(raw, webhook_url=webhook_url, secret=secret)
        self.assertNotIn(webhook_url, scrubbed)
        self.assertNotIn("abc123secretHookToken", scrubbed)
        self.assertNotIn(secret, scrubbed)
        self.assertNotIn("otherSecretPath", scrubbed)
        self.assertIn("[REDACTED]", scrubbed)

    def test_resolve_workspace_root_walks_up_from_subdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / ".git").mkdir()
            sub = root / "apps" / "worker" / "src"
            sub.mkdir(parents=True)

            resolved = feishu_notify.resolve_workspace_root(cwd=str(sub))
            self.assertEqual(resolved, root)

            # Explicit workspace_paths wins
            other = root / "other_ws"
            other.mkdir()
            self.assertEqual(
                feishu_notify.resolve_workspace_root(cwd=str(sub), workspace_paths=[str(other)]),
                other.resolve(),
            )

    def test_locked_state_update_recovers_from_corrupt_json_and_prunes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "state.json"
            state_path.write_text("{corrupt json", encoding="utf-8")

            def mutate(state: dict) -> str:
                state.setdefault("conversations", {})["c1"] = {
                    "turn_started_at": 100.0,
                    "updated_at": 100.0,
                }
                return "ok"

            result = feishu_notify.locked_state_update(state_path, mutate)
            self.assertEqual(result, "ok")
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["conversations"]["c1"]["turn_started_at"], 100.0)


class Task2LifecycleAndSubagentTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        (self.root / ".git").mkdir()
        self.state_path = self.root / "state.json"
        self._old_env = feishu_notify.os.environ.get("FEISHU_NOTIFY_STATE_FILE")
        feishu_notify.os.environ["FEISHU_NOTIFY_STATE_FILE"] = str(self.state_path)
        self.addCleanup(self._restore_env)

    def _restore_env(self) -> None:
        if self._old_env is None:
            feishu_notify.os.environ.pop("FEISHU_NOTIFY_STATE_FILE", None)
        else:
            feishu_notify.os.environ["FEISHU_NOTIFY_STATE_FILE"] = self._old_env

    def _common_hook(self, conv_id: str, prompt: str) -> dict:
        return {
            "conversationId": conv_id,
            "workspacePaths": [str(self.root)],
            "cwd": str(self.root),
            "lastUserInput": prompt,
        }

    def test_parent_turn_timing_and_send_dedup(self) -> None:
        sent_calls: list[dict] = []

        def fake_sender(**kwargs: object) -> tuple[bool, str]:
            sent_calls.append(dict(kwargs))
            return True, "ok"

        t0 = 1000.0
        res = feishu_notify.handle_pre_invocation(
            {**self._common_hook("parent_1", "实现通知功能"), "invocationNum": 0},
            now_ts=t0,
        )
        self.assertEqual(res, {"injectSteps": [], "terminationBehavior": ""})

        post_res = feishu_notify.handle_post_tool(
            {
                **self._common_hook("parent_1", "实现通知功能"),
                "toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm test"}},
            },
            now_ts=t0 + 10.0,
        )
        self.assertEqual(post_res, {})

        args = feishu_notify.build_cli_parser().parse_args(
            [
                "send",
                "--title",
                "完成通知功能",
                "--status",
                "success",
                "--summary",
                "全部测试通过",
                "--details",
                "- 修改 2 个文件",
                "--cwd",
                str(self.root),
            ]
        )
        rc = feishu_notify.handle_send(args, sender=fake_sender, now_ts=t0 + 65.0)
        self.assertEqual(rc, 0)
        self.assertEqual(len(sent_calls), 1)
        self.assertEqual(sent_calls[0]["duration_text"], "1 分 05 秒")
        self.assertEqual(sent_calls[0]["title"], "完成通知功能")

        stop_res = feishu_notify.handle_stop(
            {
                **self._common_hook("parent_1", "实现通知功能"),
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": True,
            },
            sender=fake_sender,
            now_ts=t0 + 66.0,
        )
        self.assertEqual(stop_res, {"decision": "stop"})
        self.assertEqual(len(sent_calls), 1)

    def test_subagent_suppression_and_parent_aggregation(self) -> None:
        sent_calls: list[dict] = []

        def fake_sender(**kwargs: object) -> tuple[bool, str]:
            sent_calls.append(dict(kwargs))
            return True, "ok"

        t0 = 2000.0
        feishu_notify.handle_pre_invocation(
            {**self._common_hook("parent_1", "执行 Task 1"), "invocationNum": 0},
            now_ts=t0,
        )

        prompt_a = "Inspect worker routes and notification channels in NodeCheck repo"
        prompt_b = "Inspect web frontend Notifications page and API client in NodeCheck repo"
        feishu_notify.handle_post_tool(
            {
                **self._common_hook("parent_1", "执行 Task 1"),
                "toolCall": {
                    "name": "invoke_subagent",
                    "args": {
                        "Subagents": [
                            {"Role": "Backend Reader", "Prompt": prompt_a},
                            {"Role": "Frontend Reader", "Prompt": prompt_b},
                        ]
                    },
                },
            },
            now_ts=t0 + 5.0,
        )

        # Parent pauses waiting for subagents -> fullyIdle=False must NOT push
        feishu_notify.handle_stop(
            {
                **self._common_hook("parent_1", "执行 Task 1"),
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": False,
            },
            sender=fake_sender,
            now_ts=t0 + 6.0,
        )
        self.assertEqual(len(sent_calls), 0)

        # Subagent A & B run and stop -> both must be suppressed
        for sub_id, sub_prompt, dt in (("sub_a", prompt_a, 20.0), ("sub_b", prompt_b, 35.0)):
            feishu_notify.handle_pre_invocation(
                {**self._common_hook(sub_id, sub_prompt), "invocationNum": 0},
                now_ts=t0 + 7.0,
            )
            feishu_notify.handle_post_tool(
                {
                    **self._common_hook(sub_id, sub_prompt),
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}},
                },
                now_ts=t0 + dt - 2.0,
            )
            feishu_notify.handle_stop(
                {
                    **self._common_hook(sub_id, sub_prompt),
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": True,
                },
                sender=fake_sender,
                now_ts=t0 + dt,
            )
        self.assertEqual(len(sent_calls), 0)

        # Both subagents finished -> Parent sends ONE unified summary card
        args = feishu_notify.build_cli_parser().parse_args(
            [
                "send",
                "--title",
                "Task 1 调研完成",
                "--status",
                "success",
                "--summary",
                "2 个子代理已完成前后端调研并汇总",
                "--details",
                "- Backend Reader: ...\n- Frontend Reader: ...",
                "--task-key",
                "task1",
                "--cwd",
                str(self.root),
            ]
        )
        rc = feishu_notify.handle_send(args, sender=fake_sender, now_ts=t0 + 48.0)
        self.assertEqual(rc, 0)
        self.assertEqual(len(sent_calls), 1)
        self.assertEqual(sent_calls[0]["duration_text"], "48 秒")

        # Parent completes turn -> no duplicate
        feishu_notify.handle_stop(
            {
                **self._common_hook("parent_1", "执行 Task 1"),
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": True,
            },
            sender=fake_sender,
            now_ts=t0 + 49.0,
        )
        self.assertEqual(len(sent_calls), 1)

    def test_swarm_workers_with_tasks_remain_suppressed(self) -> None:
        sent_calls: list[dict] = []

        def fake_sender(**kwargs: object) -> tuple[bool, str]:
            sent_calls.append(dict(kwargs))
            return True, "ok"

        t0 = 2500.0
        feishu_notify.handle_pre_invocation(
            {**self._common_hook("coord_1", "Run swarm"), "invocationNum": 0},
            now_ts=t0,
        )
        feishu_notify.handle_post_tool(
            {
                **self._common_hook("coord_1", "Run swarm"),
                "toolCall": {
                    "name": "swarm",
                    "args": {
                        "action": "add",
                        "name": "worker",
                        "brief": "Audit module",
                        "tasks": ["apps/worker/src/notifications", "apps/web/src/pages"],
                    },
                },
            },
            now_ts=t0 + 3.0,
        )
        feishu_notify.handle_pre_invocation(
            {
                **self._common_hook("w_1", "Audit module\nTarget: apps/worker/src/notifications"),
                "invocationNum": 0,
            },
            now_ts=t0 + 5.0,
        )
        feishu_notify.handle_post_tool(
            {
                **self._common_hook("w_1", "Audit module\nTarget: apps/worker/src/notifications"),
                "toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}},
            },
            now_ts=t0 + 8.0,
        )
        feishu_notify.handle_stop(
            {
                **self._common_hook("w_1", "Audit module\nTarget: apps/worker/src/notifications"),
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": True,
            },
            sender=fake_sender,
            now_ts=t0 + 15.0,
        )
        self.assertEqual(len(sent_calls), 0)

    def test_resumed_subagent_via_send_message_remains_suppressed(self) -> None:
        sent_calls: list[dict] = []

        def fake_sender(**kwargs: object) -> tuple[bool, str]:
            sent_calls.append(dict(kwargs))
            return True, "ok"

        t0 = 3000.0
        feishu_notify.handle_pre_invocation(
            {**self._common_hook("parent_1", "主任务"), "invocationNum": 0},
            now_ts=t0,
        )
        feishu_notify.handle_post_tool(
            {
                **self._common_hook("parent_1", "主任务"),
                "toolCall": {
                    "name": "send_message",
                    "args": {"Recipient": "sub_1", "Message": "继续补跑另一个检查"},
                },
            },
            now_ts=t0 + 5.0,
        )

        # Resumed subagent gets a brand new prompt unrelated to invoke_subagent
        feishu_notify.handle_pre_invocation(
            {**self._common_hook("sub_1", "继续补跑另一个检查"), "invocationNum": 0},
            now_ts=t0 + 6.0,
        )
        feishu_notify.handle_post_tool(
            {
                **self._common_hook("sub_1", "继续补跑另一个检查"),
                "toolCall": {"name": "run_command", "args": {"CommandLine": "echo hi"}},
            },
            now_ts=t0 + 10.0,
        )
        feishu_notify.handle_stop(
            {
                **self._common_hook("sub_1", "继续补跑另一个检查"),
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": True,
            },
            sender=fake_sender,
            now_ts=t0 + 12.0,
        )
        self.assertEqual(len(sent_calls), 0)

    def test_multi_task_turn_resets_task_timer_and_dedups_task_key(self) -> None:
        sent_calls: list[dict] = []

        def fake_sender(**kwargs: object) -> tuple[bool, str]:
            sent_calls.append(dict(kwargs))
            return True, "ok"

        t0 = 4000.0
        feishu_notify.handle_pre_invocation(
            {**self._common_hook("parent_1", "连续执行 Task1 和 Task2"), "invocationNum": 0},
            now_ts=t0,
        )

        parser = feishu_notify.build_cli_parser()
        args1 = parser.parse_args(
            [
                "send",
                "--title",
                "Task 1",
                "--status",
                "success",
                "--summary",
                "Task 1 完成",
                "--task-key",
                "task1",
                "--cwd",
                str(self.root),
            ]
        )
        feishu_notify.handle_send(args1, sender=fake_sender, now_ts=t0 + 30.0)
        # Duplicate task1 key should skip
        feishu_notify.handle_send(args1, sender=fake_sender, now_ts=t0 + 32.0)

        args2 = parser.parse_args(
            [
                "send",
                "--title",
                "Task 2",
                "--status",
                "success",
                "--summary",
                "Task 2 完成",
                "--task-key",
                "task2",
                "--cwd",
                str(self.root),
            ]
        )
        feishu_notify.handle_send(args2, sender=fake_sender, now_ts=t0 + 80.0)

        self.assertEqual(len(sent_calls), 2)
        self.assertEqual(sent_calls[0]["duration_text"], "30 秒")
        self.assertEqual(sent_calls[1]["duration_text"], "50 秒")

    def test_trivial_qa_skipped_while_error_or_limit_triggers_fallback(self) -> None:
        sent_calls: list[dict] = []

        def fake_sender(**kwargs: object) -> tuple[bool, str]:
            sent_calls.append(dict(kwargs))
            return True, "ok"

        t0 = 5000.0
        # 1) Zero-tool normal Q&A -> skipped
        feishu_notify.handle_pre_invocation(
            {**self._common_hook("parent_qa", "NodeCheck 用什么数据库？"), "invocationNum": 0},
            now_ts=t0,
        )
        feishu_notify.handle_stop(
            {
                **self._common_hook("parent_qa", "NodeCheck 用什么数据库？"),
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": True,
            },
            sender=fake_sender,
            now_ts=t0 + 3.0,
        )
        self.assertEqual(len(sent_calls), 0)

        # 2) ERROR / MAX_INVOCATIONS -> fallback sent even with tool_count=0 and fullyIdle=False
        feishu_notify.handle_pre_invocation(
            {**self._common_hook("parent_err", "执行全量迁移"), "invocationNum": 0},
            now_ts=t0 + 100.0,
        )
        feishu_notify.handle_stop(
            {
                **self._common_hook("parent_err", "执行全量迁移"),
                "terminationReason": "ERROR",
                "error": "D1 connection reset",
                "fullyIdle": False,
            },
            sender=fake_sender,
            now_ts=t0 + 145.0,
        )
        self.assertEqual(len(sent_calls), 1)
        self.assertEqual(sent_calls[0]["status"], "error")
        self.assertEqual(sent_calls[0]["duration_text"], "45 秒")
        self.assertIn("D1 connection reset", sent_calls[0]["details"])

    def test_corrupt_stdin_state_or_missing_webhook_fails_open(self) -> None:
        import os
        import subprocess

        script_path = SCRIPTS_DIR / "feishu_notify.py"
        self.state_path.write_text("NOT_JSON", encoding="utf-8")
        env = os.environ.copy()
        env.pop("FEISHU_WEBHOOK_URL", None)
        env.pop("FEISHU_SECRET", None)
        env["FEISHU_NOTIFY_STATE_FILE"] = str(self.state_path)

        for subcmd, expected_key in (
            ("hook-pre-invocation", "terminationBehavior"),
            ("hook-post-tool", None),
            ("hook-stop", "decision"),
        ):
            proc = subprocess.run(
                [sys.executable, "-I", "-B", str(script_path), subcmd],
                input="{broken stdin json",
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"{subcmd} stderr: {proc.stderr}")
            out_json = json.loads(proc.stdout.strip())
            self.assertIsInstance(out_json, dict)
            if expected_key:
                self.assertIn(expected_key, out_json)


class ReviewFixRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        (self.root / ".git").mkdir()
        (self.root / ".agents").mkdir()
        self.state_path = self.root / "state.json"
        self._old_state = feishu_notify.os.environ.get("FEISHU_NOTIFY_STATE_FILE")
        self._old_url = feishu_notify.os.environ.get("FEISHU_WEBHOOK_URL")
        self._old_secret = feishu_notify.os.environ.get("FEISHU_SECRET")
        feishu_notify.os.environ["FEISHU_NOTIFY_STATE_FILE"] = str(self.state_path)
        self.addCleanup(self._restore_env)

    def _restore_env(self) -> None:
        for key, old in (
            ("FEISHU_NOTIFY_STATE_FILE", self._old_state),
            ("FEISHU_WEBHOOK_URL", self._old_url),
            ("FEISHU_SECRET", self._old_secret),
        ):
            if old is None:
                feishu_notify.os.environ.pop(key, None)
            else:
                feishu_notify.os.environ[key] = old

    def _common_hook(self, conv_id: str, prompt: str) -> dict:
        return {
            "conversationId": conv_id,
            "workspacePaths": [str(self.root)],
            "cwd": str(self.root),
            "lastUserInput": prompt,
        }

    def test_subagent_send_message_to_parent_does_not_poison_parent_and_path_recipient_marked(self) -> None:
        sent_calls: list[dict] = []

        def fake_sender(**kwargs: object) -> tuple[bool, str]:
            sent_calls.append(dict(kwargs))
            return True, "ok"

        t0 = 10000.0
        parent_full = "v1/default/devbox/parent_uuid_123"
        parent_short = "parent_uuid_123"
        prompt_sub = "Inspect NodeCheck notification channels implementation thoroughly"

        feishu_notify.handle_pre_invocation(
            {**self._common_hook(parent_full, "Main task"), "invocationNum": 0},
            now_ts=t0,
        )
        feishu_notify.handle_post_tool(
            {
                **self._common_hook(parent_full, "Main task"),
                "toolCall": {
                    "name": "invoke_subagent",
                    "args": {"Subagents": [{"Role": "Reader", "Prompt": prompt_sub}]},
                },
            },
            now_ts=t0 + 2.0,
        )

        # Subagent runs and sends message back to parent (both short and full IDs)
        feishu_notify.handle_pre_invocation(
            {**self._common_hook("sub_1", prompt_sub), "invocationNum": 0},
            now_ts=t0 + 5.0,
        )
        feishu_notify.handle_post_tool(
            {
                **self._common_hook("sub_1", prompt_sub),
                "toolCall": {
                    "name": "send_message",
                    "args": {"Recipient": parent_short, "Message": "findings ready"},
                },
            },
            now_ts=t0 + 10.0,
        )
        feishu_notify.handle_stop(
            {
                **self._common_hook("sub_1", prompt_sub),
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": True,
            },
            sender=fake_sender,
            now_ts=t0 + 11.0,
        )
        self.assertEqual(len(sent_calls), 0)

        # Also test parent resuming sub_2 via path-formatted Recipient
        feishu_notify.handle_post_tool(
            {
                **self._common_hook(parent_full, "Main task"),
                "toolCall": {
                    "name": "send_message",
                    "args": {"Recipient": "v1/default/devbox/sub_2", "Message": "check more"},
                },
            },
            now_ts=t0 + 15.0,
        )
        feishu_notify.handle_pre_invocation(
            {**self._common_hook("sub_2", "check more"), "invocationNum": 0},
            now_ts=t0 + 16.0,
        )
        feishu_notify.handle_post_tool(
            {
                **self._common_hook("sub_2", "check more"),
                "toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}},
            },
            now_ts=t0 + 18.0,
        )
        feishu_notify.handle_stop(
            {
                **self._common_hook("sub_2", "check more"),
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": True,
            },
            sender=fake_sender,
            now_ts=t0 + 20.0,
        )
        self.assertEqual(len(sent_calls), 0)

        # Parent must still be recognized as active non-subagent parent with original timer!
        args = feishu_notify.build_cli_parser().parse_args(
            [
                "send",
                "--title",
                "Parent summary",
                "--status",
                "success",
                "--summary",
                "Subagents done",
                "--cwd",
                str(self.root),
            ]
        )
        rc = feishu_notify.handle_send(args, sender=fake_sender, now_ts=t0 + 30.0)
        self.assertEqual(rc, 0)
        self.assertEqual(len(sent_calls), 1)
        self.assertEqual(sent_calls[0]["duration_text"], "30 秒")

    def test_turn2_stop_fallback_not_suppressed_by_turn1_send_within_ttl(self) -> None:
        sent_calls: list[dict] = []

        def fake_sender(**kwargs: object) -> tuple[bool, str]:
            sent_calls.append(dict(kwargs))
            return True, "ok"

        t0 = 20000.0
        # Turn 1: sends notification + Stop
        feishu_notify.handle_pre_invocation(
            {**self._common_hook("parent_1", "Turn 1 task"), "invocationNum": 0},
            now_ts=t0,
        )
        feishu_notify.handle_post_tool(
            {
                **self._common_hook("parent_1", "Turn 1 task"),
                "toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}},
            },
            now_ts=t0 + 5.0,
        )
        args = feishu_notify.build_cli_parser().parse_args(
            [
                "send",
                "--title",
                "Turn 1",
                "--status",
                "success",
                "--summary",
                "Turn 1 done",
                "--cwd",
                str(self.root),
            ]
        )
        feishu_notify.handle_send(args, sender=fake_sender, now_ts=t0 + 20.0)
        feishu_notify.handle_stop(
            {
                **self._common_hook("parent_1", "Turn 1 task"),
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": True,
            },
            sender=fake_sender,
            now_ts=t0 + 21.0,
        )
        self.assertEqual(len(sent_calls), 1)

        # Turn 2 within 600s TTL: runs substantive tool, forgets send -> Stop MUST fallback!
        feishu_notify.handle_pre_invocation(
            {**self._common_hook("parent_1", "Turn 2 task"), "invocationNum": 0},
            now_ts=t0 + 100.0,
        )
        feishu_notify.handle_post_tool(
            {
                **self._common_hook("parent_1", "Turn 2 task"),
                "toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm test"}},
            },
            now_ts=t0 + 110.0,
        )
        feishu_notify.handle_stop(
            {
                **self._common_hook("parent_1", "Turn 2 task"),
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": True,
            },
            sender=fake_sender,
            now_ts=t0 + 130.0,
        )
        self.assertEqual(len(sent_calls), 2)
        self.assertEqual(sent_calls[1]["duration_text"], "30 秒")

    def test_parent_wakeup_after_fully_idle_false_preserves_timer_and_tools(self) -> None:
        sent_calls: list[dict] = []

        def fake_sender(**kwargs: object) -> tuple[bool, str]:
            sent_calls.append(dict(kwargs))
            return True, "ok"

        t0 = 30000.0
        feishu_notify.handle_pre_invocation(
            {**self._common_hook("parent_w", "Run Task 1 with subagents"), "invocationNum": 0},
            now_ts=t0,
        )
        feishu_notify.handle_post_tool(
            {
                **self._common_hook("parent_w", "Run Task 1 with subagents"),
                "toolCall": {
                    "name": "invoke_subagent",
                    "args": {"Subagents": [{"Role": "Worker", "Prompt": "Do research on X"}]},
                },
            },
            now_ts=t0 + 3.0,
        )
        feishu_notify.handle_stop(
            {
                **self._common_hook("parent_w", "Run Task 1 with subagents"),
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": False,
            },
            sender=fake_sender,
            now_ts=t0 + 5.0,
        )

        # Woken up at t0+60s by subagent message (invocationNum resets to 0 in Antigravity!)
        feishu_notify.handle_pre_invocation(
            {
                **self._common_hook(
                    "parent_w",
                    "<SYSTEM_MESSAGE>\n[Message] sender=sub_w content=done\n</SYSTEM_MESSAGE>",
                ),
                "invocationNum": 0,
            },
            now_ts=t0 + 60.0,
        )

        # Even if parent finishes without extra tool calls and misses send, Stop fallback fires with full 75s duration
        feishu_notify.handle_stop(
            {
                **self._common_hook(
                    "parent_w",
                    "<SYSTEM_MESSAGE>\n[Message] sender=sub_w content=done\n</SYSTEM_MESSAGE>",
                ),
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": True,
            },
            sender=fake_sender,
            now_ts=t0 + 75.0,
        )
        self.assertEqual(len(sent_calls), 1)
        self.assertEqual(sent_calls[0]["duration_text"], "1 分 15 秒")

    def test_short_subagent_prompt_inside_system_message_is_suppressed(self) -> None:
        sent_calls: list[dict] = []

        def fake_sender(**kwargs: object) -> tuple[bool, str]:
            sent_calls.append(dict(kwargs))
            return True, "ok"

        t0 = 40000.0
        feishu_notify.handle_pre_invocation(
            {**self._common_hook("parent_short_id", "Main prompt"), "invocationNum": 0},
            now_ts=t0,
        )
        feishu_notify.handle_post_tool(
            {
                **self._common_hook("parent_short_id", "Main prompt"),
                "toolCall": {
                    "name": "invoke_subagent",
                    "args": {"Subagents": [{"Role": "Checker", "Prompt": "Check logs"}]},
                },
            },
            now_ts=t0 + 2.0,
        )
        wrapped = (
            "<SYSTEM_MESSAGE>\n"
            "[Message] timestamp=2026-12-09T13:00:00Z sender=v1/default/ws/parent_short_id "
            "priority=HIGH content=Check logs\n</SYSTEM_MESSAGE>"
        )
        feishu_notify.handle_pre_invocation(
            {**self._common_hook("sub_short", wrapped), "invocationNum": 0},
            now_ts=t0 + 4.0,
        )
        feishu_notify.handle_post_tool(
            {
                **self._common_hook("sub_short", wrapped),
                "toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}},
            },
            now_ts=t0 + 6.0,
        )
        feishu_notify.handle_stop(
            {
                **self._common_hook("sub_short", wrapped),
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": True,
            },
            sender=fake_sender,
            now_ts=t0 + 10.0,
        )
        self.assertEqual(len(sent_calls), 0)

    def test_multi_workspace_paths_prefers_repo_root_matching_send(self) -> None:
        outer = self.root / "outer"
        repo = outer / "Lord2333" / "NodeCheck"
        sub = repo / "apps" / "worker"
        sub.mkdir(parents=True)
        (repo / ".git").mkdir()
        (repo / ".agents").mkdir()

        resolved_hook = feishu_notify.resolve_workspace_root(
            cwd=str(outer),
            workspace_paths=[str(outer), str(repo)],
        )
        resolved_send = feishu_notify.resolve_workspace_root(cwd=str(sub))
        self.assertEqual(resolved_hook, repo.resolve())
        self.assertEqual(resolved_send, repo.resolve())

    def test_malformed_webhook_url_and_secret_scrubbed_in_card_and_hook_errors(self) -> None:
        bad_url = "not-a-valid-url-with-secret-XYZ123"
        sec = "sec_ABC999"
        ok, msg = feishu_notify.send_feishu_card(
            title="Test",
            status="info",
            summary="Summary",
            duration_text="1 秒",
            webhook_url=bad_url,
            secret=sec,
            now_ts=50000.0,
        )
        self.assertFalse(ok)
        self.assertNotIn("XYZ123", msg)
        self.assertNotIn(sec, msg)

        # Verify Stop card scrubs webhook URL / secret from error & lastUserInput
        captured: list[dict] = []

        def fake_sender(**kwargs: object) -> tuple[bool, str]:
            captured.append(dict(kwargs))
            return True, "ok"

        feishu_notify.os.environ["FEISHU_WEBHOOK_URL"] = (
            "https://open.feishu.cn/open-apis/bot/v2/hook/secretHook999"
        )
        feishu_notify.os.environ["FEISHU_SECRET"] = sec
        feishu_notify.handle_stop(
            {
                **self._common_hook("parent_leak", "Task using secretHook999"),
                "terminationReason": "ERROR",
                "error": f"Failed calling https://open.feishu.cn/open-apis/bot/v2/hook/secretHook999 with {sec}",
                "fullyIdle": True,
            },
            sender=fake_sender,
            now_ts=50010.0,
        )
        self.assertEqual(len(captured), 1)
        self.assertNotIn("secretHook999", captured[0]["details"])
        self.assertNotIn(sec, captured[0]["details"])
        self.assertNotIn("secretHook999", captured[0]["title"])

    def test_unescape_cli_text_handles_newlines_tabs_inline_code_and_fences(self) -> None:
        self.assertEqual(
            feishu_notify.unescape_cli_text(r"- 第一项\n- 第二项\r\n\t- 子项"),
            "- 第一项\n- 第二项\n\t- 子项",
        )
        # Preserve literal escape sequences inside inline backtick code spans
        self.assertEqual(
            feishu_notify.unescape_cli_text(r"- 修复 `\n` 与 `\r\n` 转义兼容\n- 验证通过"),
            "- 修复 `\\n` 与 `\\r\\n` 转义兼容\n- 验证通过",
        )
        # Convert literal \n inside fenced code blocks passed on a single CLI line
        self.assertEqual(
            feishu_notify.unescape_cli_text(r"```bash\npnpm test\n```"),
            "```bash\npnpm test\n```",
        )
        # Support explicit double-backslash escape \\n outside backticks
        self.assertEqual(
            feishu_notify.unescape_cli_text(r"显示字面量 \\n\n下一行"),
            "显示字面量 \\n\n下一行",
        )
        # Normalize real CRLF while preserving real newlines
        self.assertEqual(
            feishu_notify.unescape_cli_text("line1\r\nline2\nline3"),
            "line1\nline2\nline3",
        )

    def test_handle_send_unescapes_cli_newlines_in_summary_details_and_title(self) -> None:
        captured: list[dict] = []

        def fake_sender(**kwargs: object) -> tuple[bool, str]:
            captured.append(dict(kwargs))
            return True, "ok"

        args = feishu_notify.build_cli_parser().parse_args(
            [
                "send",
                "--title",
                r"标题第一行\n第二行",
                "--status",
                "success",
                "--summary",
                r"摘要第一行\n摘要第二行",
                "--details",
                r"- 条目一（含 `\n` 示例）\n- 条目二\r\n- 条目三",
                "--cwd",
                str(self.root),
            ]
        )
        rc = feishu_notify.handle_send(args, sender=fake_sender, now_ts=60000.0)
        self.assertEqual(rc, 0)
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0]["title"], "标题第一行 第二行")
        self.assertEqual(captured[0]["summary"], "摘要第一行\n摘要第二行")
        self.assertEqual(
            captured[0]["details"],
            "- 条目一（含 `\\n` 示例）\n- 条目二\n- 条目三",
        )


if __name__ == "__main__":
    unittest.main()
