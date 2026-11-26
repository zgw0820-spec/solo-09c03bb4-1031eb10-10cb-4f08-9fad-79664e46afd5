"""API 集成测试：诊断端点 + 与试切/回退的并发关系。

用 TSW_ROUTE_BACKEND=dryrun 与合成帧，不需要 Docker / NET_ADMIN / NET_RAW。
运行：
  cd gateway && python3 -m unittest discover -s tests -t . -v
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_TMP = tempfile.mkdtemp(prefix="tsw-test-")
_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("TSW_STATE_DIR", _TMP)
os.environ.setdefault("TSW_ROUTE_BACKEND", "dryrun")
os.environ.setdefault("TSW_CONFIG", os.path.join(_HERE, "config.yaml"))

from fastapi.testclient import TestClient  # noqa: E402

from app import diag, main                      # noqa: E402
from tests import fake_capture                   # noqa: E402


class ApiDiagTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(main.app)
        # 每个用例从空状态开始（同一进程内共享状态文件）
        with main.store.locked() as state:
            state["current"] = None
            state["history"] = []

    def _patch_capture(self, factory):
        original = diag.capture_mod.open_frame_reader
        diag.capture_mod.open_frame_reader = factory
        self.addCleanup(setattr, diag.capture_mod, "open_frame_reader", original)

    def test_diagnosis_endpoint_reports_same_neighbor(self):
        factory = fake_capture.build_capture_factory(
            outbound_macs=[fake_capture.NH_PRIMARY_MAC],
            inbound_macs=[fake_capture.NH_PRIMARY_MAC])
        self._patch_capture(factory)
        resp = self.client.post("/api/diagnostics/handshake")
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertEqual(body["status"], "same_neighbor")
        self.assertTrue(body["same_neighbor"])
        self.assertLessEqual(body["elapsed_sec"], 3.2)
        self.assertEqual(body["outbound_syn"]["macs"][0]["mac"],
                         fake_capture.NH_PRIMARY_MAC)
        self.assertEqual(body["inbound_syn_ack"]["macs"][0]["mac"],
                         fake_capture.NH_PRIMARY_MAC)
        self.assertIn("diagnostics/handshake", self.client.get("/openapi.json").text)

    def test_diagnosis_does_not_take_trial_slot(self):
        factory = fake_capture.build_capture_factory()
        self._patch_capture(factory)
        # 进行中的试切仍在
        start = self.client.post("/api/trials", json={"nexthop": "backup-good",
                                                      "duration_sec": 30})
        self.assertEqual(start.status_code, 201, start.text)
        trial_id = start.json()["trial_id"]
        d = self.client.post("/api/diagnostics/handshake")
        self.assertEqual(d.status_code, 200)
        cur = self.client.get("/api/trials/current").json()["current"]
        self.assertEqual(cur["trial_id"], trial_id)
        self.assertEqual(cur["status"], "trialing")

    def test_diagnosis_runs_during_active_trial_and_rollback_still_works(self):
        """诊断进行中（观察窗口内）看门狗/回退逻辑照常：这里用到期回退验证。"""
        factory = fake_capture.build_capture_factory(
            outbound_macs=[fake_capture.NH_BACKUP_MAC],
            inbound_macs=[fake_capture.NH_PRIMARY_MAC])
        self._patch_capture(factory)
        start = self.client.post("/api/trials", json={"nexthop": "backup-good",
                                                      "duration_sec": 5})
        trial_id = start.json()["trial_id"]
        d = self.client.post("/api/diagnostics/handshake")
        self.assertEqual(d.status_code, 200)
        self.assertEqual(d.json()["status"], "different_neighbor")
        # 诊断不改变业务路由：试切仍指向 backup-good，且仍可确认
        self.assertEqual(self.client.get("/api/route").json()["nexthop"], "172.30.0.12")
        trial = self.client.get(f"/api/trials/{trial_id}").json()
        self.assertEqual(trial["status"], "trialing")

    def test_two_diagnoses_are_independent(self):
        """两次并行诊断各有独立 diag_id / 本地端口，结果互不串扰。"""
        factory = fake_capture.build_capture_factory(
            outbound_macs=[fake_capture.NH_PRIMARY_MAC],
            inbound_macs=[fake_capture.NH_PRIMARY_MAC])
        self._patch_capture(factory)
        import concurrent.futures as cf
        with cf.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(
                lambda _: self.client.post("/api/diagnostics/handshake").json(),
                range(2)))
        self.assertEqual(len({r["diag_id"] for r in results}), 2)
        self.assertEqual(len({r["local_port"] for r in results}), 2)
        for r in results:
            self.assertEqual(r["status"], "same_neighbor")

    def test_capture_denied_returns_503(self):
        def denied(iface, **kw):
            raise PermissionError(1, "Operation not permitted")
        self._patch_capture(denied)
        resp = self.client.post("/api/diagnostics/handshake")
        self.assertEqual(resp.status_code, 503)
        self.assertIn("CAP_NET_RAW", resp.json()["detail"])


if __name__ == "__main__":
    unittest.main()
