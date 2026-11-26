"""以太网帧抓取与 IPv4/TCP 解析（握手路径诊断用）。

诊断需要在网关的**实际以太网帧**上看出：
  - 去程 SYN 帧的目的 MAC（报文被交给了哪个二层邻居）；
  - 回程 SYN-ACK 帧的源 MAC（回包由哪个二层邻居送回）。

这里只做最小必要的抓包：在业务路由所在的接口上打开 AF_PACKET
（需要 CAP_NET_RAW），逐帧解析 Ethernet / IPv4 / TCP。四元组过滤由
app.diag 完成——诊断会先绑定一个独占的本地端口，因此并行的试切探测、
其他诊断不会被误计入本次结果。
"""
from __future__ import annotations

import os
import select
import socket
from dataclasses import dataclass

ETH_P_ALL = 0x0003
ETH_P_IP = 0x0800
VLAN_TPIDS = (0x8100, 0x88A8, 0x9100)


@dataclass(frozen=True)
class TcpFrame:
    """从以太网帧中解析出的一个 IPv4/TCP 报文（只保留诊断需要的字段）。"""

    src_mac: str
    dst_mac: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    syn: bool
    ack: bool


def format_mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def parse_ethernet_ipv4_tcp(frame: bytes) -> TcpFrame | None:
    """解析 Ethernet(+802.1Q) / IPv4 / TCP；不是 IPv4 TCP 时返回 None。

    不做校验和验证：抓包只用于识别方向与 MAC，校验和由协议栈负责。
    """
    if len(frame) < 14:
        return None
    dst_mac = format_mac(frame[0:6])
    src_mac = format_mac(frame[6:12])
    ethertype = int.from_bytes(frame[12:14], "big")
    offset = 14

    # 兼容单/双 VLAN 标签（Docker bridge 一般不带，现场交换机可能带）
    while ethertype in VLAN_TPIDS:
        if len(frame) < offset + 4:
            return None
        ethertype = int.from_bytes(frame[offset + 2:offset + 4], "big")
        offset += 4

    if ethertype != ETH_P_IP or len(frame) < offset + 20:
        return None

    version_ihl = frame[offset]
    if version_ihl >> 4 != 4:
        return None
    ihl = (version_ihl & 0x0F) * 4
    if ihl < 20 or len(frame) < offset + ihl:
        return None

    total_len = int.from_bytes(frame[offset + 2:offset + 4], "big")
    if total_len < ihl + 20:
        return None

    frag_field = int.from_bytes(frame[offset + 6:offset + 8], "big")
    if frag_field & 0x1FFF:  # 非首分片没有 TCP 头，忽略
        return None
    if frame[offset + 9] != 6:  # 只关心 TCP
        return None

    src_ip = socket.inet_ntoa(frame[offset + 12:offset + 16])
    dst_ip = socket.inet_ntoa(frame[offset + 16:offset + 20])

    tcp_offset = offset + ihl
    if len(frame) < tcp_offset + 20:
        return None
    src_port = int.from_bytes(frame[tcp_offset:tcp_offset + 2], "big")
    dst_port = int.from_bytes(frame[tcp_offset + 2:tcp_offset + 4], "big")
    data_offset = (frame[tcp_offset + 12] >> 4) * 4
    if data_offset < 20 or len(frame) < tcp_offset + data_offset:
        return None
    flags = frame[tcp_offset + 13]

    return TcpFrame(
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        syn=bool(flags & 0x02),
        ack=bool(flags & 0x10),
    )


class FrameReader:
    """帧来源抽象；测试可注入假实现，生产使用 AF_PACKET。"""

    backend = "unknown"

    def recv(self, timeout: float) -> bytes | None:  # pragma: no cover - 接口定义
        raise NotImplementedError

    def close(self) -> None:  # pragma: no cover - 接口定义
        raise NotImplementedError


class AFPacketReader(FrameReader):
    """在指定接口上抓取实际以太网帧（含本机发出的帧）。"""

    backend = "afpacket"
    RCVBUF_BYTES = 4 * 1024 * 1024

    def __init__(self, iface: str):
        self.iface = iface
        self.sock = socket.socket(
            socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL)
        )
        try:
            try:
                self.sock.setsockopt(
                    socket.SOL_SOCKET, socket.SO_RCVBUF, self.RCVBUF_BYTES
                )
            except OSError:
                pass  # 缓冲区调不大也能工作，只是在繁忙链路上更容易丢帧
            self.sock.bind((iface, 0))
            self.sock.setblocking(False)
        except Exception:
            self.sock.close()
            raise

    def recv(self, timeout: float) -> bytes | None:
        try:
            readable, _, _ = select.select([self.sock], [], [], max(0.0, timeout))
        except (InterruptedError, OSError):
            return None
        if not readable:
            return None
        try:
            return self.sock.recv(65535)
        except (BlockingIOError, InterruptedError):
            return None

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


SUPPORTED_BACKENDS = ("afpacket",)


def capture_backend_name() -> str:
    return os.environ.get("TSW_CAPTURE_BACKEND", "afpacket")


def check_capture_backend() -> str:
    """校验配置的抓包后端；写错时立即报错而不是在诊断结果里冒充「缺证」。"""
    backend = capture_backend_name()
    if backend not in SUPPORTED_BACKENDS:
        raise ValueError(
            f"不支持的 TSW_CAPTURE_BACKEND={backend!r}（可选 {SUPPORTED_BACKENDS}）")
    return backend


def open_frame_reader(
    iface: str,
    *,
    local_port: int,
    local_ip: str | None,
    target: str,
    target_port: int,
    diag_token: str | None = None,
) -> FrameReader:
    """打开帧来源。

    生产只有一种后端：AF_PACKET 直接抓接口上的实际以太网帧。
    额外参数（本次连接的端口/地址/diag_token）只供测试注入的假帧源使用，
    真实后端只使用 iface——帧由内核协议栈按已绑定端口产生。
    """
    if check_capture_backend() == "afpacket":
        return AFPacketReader(iface)
    raise AssertionError("unreachable")  # check_capture_backend 已兜底
