"""沙箱联调驱动：独立 API 进程 + 合成以太网帧，验证诊断端点的 HTTP 全链路。

本沙箱没有 CAP_NET_RAW，真实帧源打不开；这里在独立进程里把 capture_factory
换成合成帧源（生产代码路径不变），用于跑通「端点 → 判定 → 与试切共享状态」。

场景（第一个参数）：
  compose     模拟 docker-compose 演示：去程 SYN 交给**当前路由的下一跳**（读 dryrun
              路由表映射 MAC），回程 SYN-ACK 由采集端**直接**送回（采集端 MAC）。
  primary     去/回都经过主用下一跳（同一邻居）
  backup_diff 去程经 backup-good，回程经 primary（不同邻居）
  changed     去程见到两个 MAC（邻居有变化）
  missing     回程没抓到帧（缺证）

用法：
  TSW_STATE_DIR=/tmp/x TSW_ROUTE_BACKEND=dryrun PORT=18101 \
    PYTHONPATH=<网关目录>:<依赖目录> python3 tools/inject_fake_capture.py compose
"""
from __future__ import annotations

import json
import os
import sys
import time

_GATEWAY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("TSW_ROUTE_BACKEND", "dryrun")
os.environ.setdefault("TSW_CONFIG", os.path.join(_GATEWAY, "config.yaml"))

from app import diag  # noqa: E402
from tests import fake_capture  # noqa: E402

NEXTHOP_MAC = {
    "172.30.0.11": fake_capture.NH_PRIMARY_MAC,
    "172.30.0.12": fake_capture.NH_BACKUP_MAC,
    "172.30.0.13": fake_capture.NH_OTHER_MAC,
}


def _compose_factory(iface, *, local_port, local_ip, target, target_port,
                     diag_token=None):
    """按当前 dryrun 路由表决定去程目的 MAC；回程固定为采集端直达。"""
    sim_path = os.path.join(os.environ.get("TSW_STATE_DIR", "/state"),
                            "dryrun_route.json")
    try:
        with open(sim_path, encoding="utf-8") as f:
            nexthop = json.load(f).get("nexthop")
    except (FileNotFoundError, json.JSONDecodeError):
        nexthop = None
    out_mac = NEXTHOP_MAC.get(nexthop, fake_capture.NH_PRIMARY_MAC)
    now = time.monotonic()
    frames = [
        (now + 0.001, fake_capture.build_frame(
            fake_capture.GATEWAY_MAC, out_mac, local_ip, target,
            local_port, target_port, flags=0x02)),
        (now + 0.002, fake_capture.build_frame(
            fake_capture.COLLECTOR_MAC, fake_capture.GATEWAY_MAC, target,
            local_ip, target_port, local_port, flags=0x12)),
        # 并行的试切探测（不同本地端口）：必须被丢弃
        (now + 0.003, fake_capture.build_frame(
            fake_capture.GATEWAY_MAC, out_mac, local_ip, target,
            local_port + 1, target_port, flags=0x02)),
    ]
    return fake_capture.FakeFrameReader(frames)


SCENARIOS = {
    "compose": _compose_factory,
    "primary": fake_capture.build_capture_factory(
        outbound_macs=[fake_capture.NH_PRIMARY_MAC],
        inbound_macs=[fake_capture.NH_PRIMARY_MAC]),
    "backup_diff": fake_capture.build_capture_factory(
        outbound_macs=[fake_capture.NH_BACKUP_MAC],
        inbound_macs=[fake_capture.NH_PRIMARY_MAC]),
    "changed": fake_capture.build_capture_factory(
        outbound_macs=[fake_capture.NH_BACKUP_MAC, fake_capture.NH_OTHER_MAC],
        inbound_macs=[fake_capture.NH_BACKUP_MAC]),
    "missing": fake_capture.build_capture_factory(
        outbound_macs=[fake_capture.NH_BACKUP_MAC], include_inbound=False),
}


def install() -> str:
    scenario = sys.argv[1] if len(sys.argv) > 1 else "compose"
    if scenario not in SCENARIOS:
        raise SystemExit(f"未知场景 {scenario!r}，可选：{sorted(SCENARIOS)}")
    diag.capture_mod.open_frame_reader = SCENARIOS[scenario]
    print(f"[inject] capture scenario = {scenario}", flush=True)
    return scenario


install()

if __name__ == "__main__":
    import uvicorn
    from app.main import app
    port = int(os.environ.get("PORT", "18101"))
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
