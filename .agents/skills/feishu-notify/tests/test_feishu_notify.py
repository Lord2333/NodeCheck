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


if __name__ == "__main__":
    unittest.main()
