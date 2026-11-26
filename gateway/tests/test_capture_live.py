"""AF_PACKET 帧源接入的 smoke 测试（真实抓包，需容器内 CAP_NET_RAW）。

在本沙箱（无 NET_RAW、无 Docker）中会 skip；在 `docker compose run ...`
或容器内执行判断「抓包后端能否打开、能解析真实回环帧」。

运行（容器内）：
  docker compose exec gateway python3 -m unittest tests.test_capture_live -v
"""
from __future__ import annotations

import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import capture as capture_mod  # noqa: E402


def _can_open_afpacket() -> bool:
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        s.close()
        return True
    except (PermissionError, OSError):
        return False


@unittest.skipUnless(_can_open_afpacket(), "需要 CAP_NET_RAW（容器内运行）")
class LiveCaptureTests(unittest.TestCase):
    def test_loopback_handshake_frames_are_parsed(self):
        """在本机回环上抓一次 TCP 握手，确认能解析出 IPv4/TCP 与 MAC。"""
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        reader = capture_mod.AFPacketReader("lo")
        seen: list[capture_mod.TcpFrame] = []

        def serve():
            conn, _ = server.accept()
            conn.close()

        t = threading.Thread(target=serve, daemon=True)
        t.start()

        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        local = ("127.0.0.1", port)
        client.connect(local)
        client.close()
        t.join(timeout=2)
        server.close()

        import time
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and not any(f.syn for f in seen):
            raw = reader.recv(0.05)
            if raw:
                parsed = capture_mod.parse_ethernet_ipv4_tcp(raw)
                if parsed:
                    seen.append(parsed)
        reader.close()
        self.assertTrue(any(f.syn and not f.ack for f in seen),
                        "未在 lo 上看到 SYN 帧（回环可能不走 AF_PACKET）")
