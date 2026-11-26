"""测试用假抓包：不依赖 CAP_NET_RAW，按诊断的绑定端口合成以太网帧。

在测试中直接作为 capture_factory 注入 app.diag.diagnose()，
验证网关侧「去程 SYN 目的 MAC / 回程 SYN-ACK 源 MAC」的解析与判定逻辑；
真实以太网帧抓取由 app.capture.AFPacketReader 在容器内提供。
"""
from __future__ import annotations

import socket
import time

# 伪造的邻居 MAC（与 docker-compose.yml 中固定的 MAC 一致，便于对照）
GATEWAY_MAC = "02:42:ac:1e:00:10"
NH_PRIMARY_MAC = "02:42:ac:1e:00:0b"
NH_BACKUP_MAC = "02:42:ac:1e:00:0c"
NH_OTHER_MAC = "02:42:ac:1e:00:0d"
COLLECTOR_MAC = "02:42:ac:1e:00:64"

ETH_P_IP = 0x0800


def _mac_bytes(mac: str) -> bytes:
    return bytes(int(x, 16) for x in mac.split(":"))


def build_frame(src_mac: str, dst_mac: str, src_ip: str, dst_ip: str,
                src_port: int, dst_port: int, flags: int) -> bytes:
    """构造 Ethernet / IPv4 / TCP 帧；只用于测试路径。"""
    tcp = (
        src_port.to_bytes(2, "big") + dst_port.to_bytes(2, "big")
        + (0).to_bytes(4, "big") + (0).to_bytes(4, "big")
        + bytes([0x50, flags]) + (64240).to_bytes(2, "big")
        + (0).to_bytes(2, "big") + (0).to_bytes(2, "big")
    )
    ip = bytearray(20)
    ip[0] = 0x45
    ip[2:4] = (20 + len(tcp)).to_bytes(2, "big")
    ip[8] = 64
    ip[9] = 6
    ip[12:16] = socket.inet_aton(src_ip)
    ip[16:20] = socket.inet_aton(dst_ip)
    return _mac_bytes(dst_mac) + _mac_bytes(src_mac) + \
        ETH_P_IP.to_bytes(2, "big") + bytes(ip) + tcp


class FakeFrameReader:
    """按 host:port 的假帧源；recv() 在超时内逐帧返回，超时返回 None。"""

    backend = "fake"

    def __init__(self, frames: list[tuple[float, bytes]]):
        self.frames = sorted(frames, key=lambda x: x[0])
        self.closed = False
        self._next = 0

    def add(self, frame: bytes, at: float | None = None) -> None:
        self.frames.append((at or time.monotonic(), frame))
        self.frames.sort(key=lambda x: x[0])

    def recv(self, timeout: float) -> bytes | None:
        now = time.monotonic()
        if self._next < len(self.frames) and self.frames[self._next][0] <= now:
            _, frame = self.frames[self._next]
            self._next += 1
            return frame
        time.sleep(timeout)
        return None

    def close(self) -> None:
        self.closed = True


def build_capture_factory(*, inbound_macs: list[str] | None = None,
                          outbound_macs: list[str] | None = None,
                          include_inbound: bool = True,
                          include_outbound: bool = True,
                          noise: bool = True):
    """返回一个 capture_factory，每次诊断调用时按绑定端口生成帧。

    - outbound_macs: 去程 SYN 帧的目的 MAC 列表（每个 MAC 各一帧）
    - inbound_macs: 回程 SYN-ACK 帧的源 MAC 列表（每个 MAC 各一帧）
    - noise: 同时注入不匹配四元组的帧（模拟并行诊断的另一端口）
    """
    out_macs = outbound_macs if outbound_macs is not None else [NH_BACKUP_MAC]
    in_macs = inbound_macs if inbound_macs is not None else [NH_BACKUP_MAC]

    def factory(iface, *, local_port, local_ip, target, target_port, diag_token=None):
        now = time.monotonic()
        frames: list[tuple[float, bytes]] = []
        if include_outbound:
            for i, mac in enumerate(out_macs):
                frames.append((now + 0.001 + i * 0.001, build_frame(
                    GATEWAY_MAC, mac, local_ip, target, local_port, target_port,
                    flags=0x02)))
        if include_inbound:
            for i, mac in enumerate(in_macs):
                frames.append((now + 0.002 + i * 0.001, build_frame(
                    mac, GATEWAY_MAC, target, local_ip, target_port, local_port,
                    flags=0x12)))
        if noise:
            # 另一个诊断（不同本地端口）/ 试切探测：四元组不同，必须被丢弃
            frames.append((now + 0.003, build_frame(
                GATEWAY_MAC, NH_OTHER_MAC, local_ip, target,
                local_port + 1, target_port, flags=0x02)))
            frames.append((now + 0.004, build_frame(
                GATEWAY_MAC, NH_OTHER_MAC, local_ip, target,
                local_port + 1, target_port, flags=0x02)))
        return FakeFrameReader(frames)

    return factory
