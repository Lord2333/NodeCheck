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


if __name__ == "__main__":
    unittest.main()
