"""经真实回环抓包走一遍「SYN/SYN-ACK → MAC 提取 → 判定」的端到端验证。

本沙箱没有 CAP_NET_RAW，无法在本机执行；在有 Docker 的环境里这样跑：

  docker compose up -d --build
  docker compose exec gateway python3 -m tools.loopback_smoke

它在本机回环上起临时 TCP 服务端，用真实 AF_PACKET 抓包（loopback 帧的
源/目的 MAC 均为 00:00:00:00:00:00），确认解析与「同一邻居」判定链路可用。
"""
from __future__ import annotations

import socket
import threading

from app import diag


class LoopbackConfig:
    target = "127.0.0.1"
    probe_port = 0            # 由 main 填入实际端口
    diag_observe_sec = 1.0


def main() -> int:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)

    def serve():
        conn, _ = server.accept()
        conn.close()

    threading.Thread(target=serve, daemon=True).start()

    cfg = LoopbackConfig()
    cfg.probe_port = server.getsockname()[1]

    class LoopbackRoute:
        def get(self):
            return {"target": "127.0.0.1", "nexthop": None, "dev": "lo",
                    "backend": "loopback"}

    try:
        result = diag.diagnose(cfg, LoopbackRoute())
    except diag.DiagnosisUnavailable as exc:
        print(f"UNAVAILABLE: {exc}")
        print("RESULT: FAIL（抓包不可用：容器需要 CAP_NET_RAW）")
        return 2
    finally:
        server.close()

    print("status          :", result["status"])
    print("connect_result  :", result["connect_result"])
    print("outbound dst_mac:", [m["mac"] for m in result["outbound_syn"]["macs"]])
    print("inbound  src_mac:", [m["mac"] for m in result["inbound_syn_ack"]["macs"]])
    print("elapsed_sec     :", result["elapsed_sec"])

    ok = (result["outbound_syn"]["evidence"] == "seen"
          and result["inbound_syn_ack"]["evidence"] == "seen")
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
