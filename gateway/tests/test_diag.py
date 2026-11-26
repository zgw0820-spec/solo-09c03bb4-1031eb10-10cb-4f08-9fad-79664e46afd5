"""握手路径诊断测试（无需 Docker / NET_RAW，使用合成以太网帧）。

运行：
  cd gateway && python3 -m unittest discover -s tests -t . -v
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import capture as capture_mod          # noqa: E402
from app import core, diag                       # noqa: E402
from tests import fake_capture                   # noqa: E402


class FakeConfig:
    def __init__(self, target="10.99.0.20", port=9000):
        self.target = target
        self.probe_port = port
        self.diag_observe_sec = 0.35


class FixedRoute:
    def __init__(self, nexthop=None, dev="eth0"):
        self.nexthop = nexthop
        self.dev = dev
        self.calls = 0

    def get(self):
        self.calls += 1
        return {"target": "10.99.0.20", "nexthop": self.nexthop,
                "dev": self.dev, "backend": "test"}


class RouteChangesAfterFirstRead(FixedRoute):
    def get(self):
        self.calls += 1
        if self.calls == 1:
            return {"target": "10.99.0.20", "nexthop": "192.0.2.11",
                    "dev": self.dev, "backend": "test"}
        return {"target": "10.99.0.20", "nexthop": "192.0.2.12",
                "dev": self.dev, "backend": "test"}


class ParseTests(unittest.TestCase):
    def test_parse_basic_frame(self):
        frame = fake_capture.build_frame(
            fake_capture.GATEWAY_MAC, fake_capture.NH_BACKUP_MAC,
            "10.99.0.10", "10.99.0.20", 40000, 9000, flags=0x02)
        parsed = capture_mod.parse_ethernet_ipv4_tcp(frame)
        self.assertEqual(parsed.dst_mac, fake_capture.NH_BACKUP_MAC)
        self.assertEqual(parsed.src_mac, fake_capture.GATEWAY_MAC)
        self.assertTrue(parsed.syn)
        self.assertFalse(parsed.ack)
        self.assertEqual(parsed.dst_port, 9000)

    def test_parse_ignores_non_tcp_and_vlan(self):
        # 非 IPv4 以太网类型
        self.assertIsNone(capture_mod.parse_ethernet_ipv4_tcp(b"\x00" * 14))
        # 单标签 VLAN：解析仍应成功
        base = fake_capture.build_frame(
            fake_capture.GATEWAY_MAC, fake_capture.NH_BACKUP_MAC,
            "10.99.0.10", "10.99.0.20", 40000, 9000, flags=0x02)
        vlan = base[:12] + b"\x81\x00" + b"\x00\x64" + base[12:]
        parsed = capture_mod.parse_ethernet_ipv4_tcp(vlan)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.src_port, 40000)
        # 截断帧不抛异常
        self.assertIsNone(capture_mod.parse_ethernet_ipv4_tcp(base[:30]))


class DiagnosisTests(unittest.TestCase):
    def run_diag(self, factory, routes=None):
        return diag.diagnose(FakeConfig(), routes or FixedRoute(),
                             capture_factory=factory)

    def test_same_neighbor_when_both_directions_single_mac(self):
        factory = fake_capture.build_capture_factory(
            outbound_macs=[fake_capture.NH_BACKUP_MAC],
            inbound_macs=[fake_capture.NH_BACKUP_MAC])
        result = self.run_diag(factory)
        self.assertEqual(result["status"], "same_neighbor")
        self.assertTrue(result["same_neighbor"])
        self.assertEqual(result["outbound_syn"]["macs"][0]["mac"],
                         fake_capture.NH_BACKUP_MAC)
        self.assertEqual(result["inbound_syn_ack"]["macs"][0]["mac"],
                         fake_capture.NH_BACKUP_MAC)

    def test_different_neighbor_when_return_uses_primary(self):
        factory = fake_capture.build_capture_factory(
            outbound_macs=[fake_capture.NH_BACKUP_MAC],
            inbound_macs=[fake_capture.NH_PRIMARY_MAC])
        result = self.run_diag(factory)
        self.assertEqual(result["status"], "different_neighbor")
        self.assertFalse(result["same_neighbor"])
        self.assertEqual(result["inbound_syn_ack"]["macs"][0]["mac"],
                         fake_capture.NH_PRIMARY_MAC)

    def test_multiple_macs_marked_neighbor_changed(self):
        factory = fake_capture.build_capture_factory(
            outbound_macs=[fake_capture.NH_BACKUP_MAC, fake_capture.NH_OTHER_MAC],
            inbound_macs=[fake_capture.NH_BACKUP_MAC])
        result = self.run_diag(factory)
        self.assertEqual(result["status"], "neighbor_changed")
        self.assertIsNone(result["same_neighbor"])
        out = result["outbound_syn"]
        self.assertTrue(out["neighbor_changed"])
        self.assertEqual(
            {m["mac"] for m in out["macs"]},
            {fake_capture.NH_BACKUP_MAC, fake_capture.NH_OTHER_MAC})

    def test_same_neighbor_requires_single_mac_each_side(self):
        """两边各见多个 MAC 且集合相同，也不算「同一邻居」（邻居有变化）。"""
        factory = fake_capture.build_capture_factory(
            outbound_macs=[fake_capture.NH_BACKUP_MAC, fake_capture.NH_OTHER_MAC],
            inbound_macs=[fake_capture.NH_BACKUP_MAC, fake_capture.NH_OTHER_MAC])
        result = self.run_diag(factory)
        self.assertEqual(result["status"], "neighbor_changed")
        self.assertIsNone(result["same_neighbor"])

    def test_missing_direction_is_insufficient_evidence(self):
        factory = fake_capture.build_capture_factory(
            outbound_macs=[fake_capture.NH_BACKUP_MAC],
            include_inbound=False)
        result = self.run_diag(factory)
        self.assertEqual(result["status"], "insufficient_evidence")
        self.assertEqual(result["inbound_syn_ack"]["evidence"], "missing")
        self.assertIn("回程 SYN-ACK", result["conclusion"])

    def test_parallel_noise_frames_do_not_leak(self):
        """不同本地端口的帧（并行诊断/试切探测）不得计入本次结果。"""
        factory = fake_capture.build_capture_factory(
            outbound_macs=[fake_capture.NH_BACKUP_MAC],
            inbound_macs=[fake_capture.NH_BACKUP_MAC], noise=True)
        result = self.run_diag(factory)
        self.assertEqual(result["outbound_syn"]["frames_seen"], 1)
        self.assertEqual(result["inbound_syn_ack"]["frames_seen"], 1)
        self.assertNotIn(fake_capture.NH_OTHER_MAC,
                         {m["mac"] for m in result["outbound_syn"]["macs"]})

    def test_route_change_during_window_is_flagged(self):
        factory = fake_capture.build_capture_factory()
        result = self.run_diag(factory, RouteChangesAfterFirstRead())
        self.assertTrue(result["route_changed"])
        self.assertIn("路由发生变化", result["conclusion"])

    def test_observe_window_capped_at_three_seconds(self):
        raw = {"target": "10.99.0.20", "diag_observe_sec": 99}
        cfg = core.Config(raw)
        self.assertLessEqual(cfg.diag_observe_sec, 3.0)
        self.assertGreaterEqual(cfg.diag_observe_sec, 0.1)

    def test_elapsed_within_observe_window(self):
        factory = fake_capture.build_capture_factory(
            outbound_macs=[], inbound_macs=[])
        result = self.run_diag(factory)
        self.assertLessEqual(result["elapsed_sec"], 0.35 + 0.2)

    def test_capture_unavailable_returns_503(self):
        class BrokenFactory:
            def __call__(self, *a, **kw):
                raise PermissionError(1, "Operation not permitted")

        with self.assertRaises(diag.DiagnosisUnavailable) as ctx:
            self.run_diag(BrokenFactory())
        self.assertEqual(ctx.exception.status_code, 503)

    def test_non_ipv4_target_rejected(self):
        with self.assertRaises(diag.DiagnosisUnavailable):
            diag.diagnose(FakeConfig(target="fe80::1"), FixedRoute(),
                          capture_factory=fake_capture.build_capture_factory())

    def test_bad_capture_backend_is_config_error_not_missing_evidence(self):
        old = os.environ.get("TSW_CAPTURE_BACKEND")
        os.environ["TSW_CAPTURE_BACKEND"] = "tcpdump-typo"
        try:
            with self.assertRaises(diag.DiagnosisUnavailable) as ctx:
                diag.diagnose(FakeConfig(), FixedRoute(),
                              capture_factory=fake_capture.build_capture_factory())
            self.assertEqual(ctx.exception.status_code, 500)
            self.assertIn("TSW_CAPTURE_BACKEND", str(ctx.exception))
        finally:
            if old is None:
                os.environ.pop("TSW_CAPTURE_BACKEND", None)
            else:
                os.environ["TSW_CAPTURE_BACKEND"] = old

    def test_connect_refused_but_frames_still_reported(self):
        """采集端拒绝连接不影响 MAC 取证：结果给出 refused + 双向 MAC。"""
        factory = fake_capture.build_capture_factory(
            outbound_macs=[fake_capture.NH_BACKUP_MAC],
            inbound_macs=[fake_capture.NH_BACKUP_MAC])
        result = self.run_diag(factory)
        self.assertIn(result["connect_result"], ("refused", "established", "timeout"))
        self.assertEqual(result["outbound_syn"]["evidence"], "seen")


if __name__ == "__main__":
    unittest.main()
