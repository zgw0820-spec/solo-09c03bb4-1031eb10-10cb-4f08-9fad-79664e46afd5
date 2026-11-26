"""握手路径诊断：一次 IPv4 TCP 连接，观察去程 SYN 与回程 SYN-ACK 的二层 MAC。

值班员问的是「回包是否也经过备用设备」。判断依据必须是**实际以太网帧**：
  - 去程 SYN 帧的**目的 MAC** = 网关把请求交给了哪个二层邻居；
  - 对应 SYN-ACK 帧的**源 MAC** = 回包由哪个二层邻居送回。
只依赖路由表或 ARP 缓存无法回答回程路径，因此这里在业务出接口上抓包。

隔离原则（并行诊断 / 试切探测不串帧）：
  - 每次诊断独占一个由内核分配的本地临时端口，先绑定端口、开抓包，再发起连接；
  - 只认本连接的完整四元组：local_ip:local_port <-> target:target_port，
    并且只取 SYN / SYN-ACK 标志位正确的方向；
  - 因此同一时刻的试切 TCP 探测、另一个并行诊断，其帧不会被计入本次结果。

诊断本身**只读**业务路由（不持有状态锁、不安装/回退路由），
试切与看门狗回退在诊断期间照常执行；窗口内路由若发生变化会在结果中标注。
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import select
import socket
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import capture as capture_mod

POLL_INTERVAL_SEC = 0.02  # 抓包轮询间隔（同时用来及时推进非阻塞 connect）


class DiagnosisUnavailable(Exception):
    """诊断无法给出可信结果（路由不可读 / 抓包不可用）。"""

    def __init__(self, message: str, status_code: int = 503):
        super().__init__(message)
        self.status_code = status_code


@dataclass
class MacObservation:
    mac: str
    frames: int = 1


@dataclass
class Direction:
    label: str
    mac_attr: str                    # 取帧里的哪个 MAC：dst_mac / src_mac
    macs: dict[str, MacObservation] = field(default_factory=dict)
    frames_seen: int = 0

    def add(self, frame: capture_mod.TcpFrame) -> None:
        mac = getattr(frame, self.mac_attr)
        self.frames_seen += 1
        seen = self.macs.get(mac)
        if seen is None:
            self.macs[mac] = MacObservation(mac=mac)
        else:
            seen.frames += 1


def _iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(ts or time.time(), tz=timezone.utc).isoformat()


def _select_local_ip(target: str, target_port: int) -> str | None:
    """按当前业务路由选出本连接的源地址（UDP connect 不发包，只做路由选择）。"""
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect((target, target_port))
        return probe.getsockname()[0]
    except OSError:
        return None
    finally:
        probe.close()


def _direction_matches(frame: capture_mod.TcpFrame, *, inbound: bool,
                       local_ips: set[str], local_port: int,
                       target: str, target_port: int) -> bool:
    """是否属于本次诊断连接的方向帧。

    四元组 + 标志位双重约束：
      - 去程只认 SYN（不带 ACK）、源端口为本次独占本地端口；
      - 回程只认 SYN-ACK、目的端口为本次独占本地端口；
    这样并行诊断（另一个本地端口）、试切确认探测（系统临时端口）的帧都不会被算进来。
    """
    if inbound:
        if not (frame.syn and frame.ack):
            return False
        if frame.src_port != target_port or frame.dst_port != local_port:
            return False
        if frame.src_ip != target:
            return False
        return not local_ips or frame.dst_ip in local_ips
    if not (frame.syn and not frame.ack):
        return False
    if frame.src_port != local_port or frame.dst_port != target_port:
        return False
    if frame.dst_ip != target:
        return False
    return not local_ips or frame.src_ip in local_ips


def _match_outbound(frame: capture_mod.TcpFrame, local_ips: set[str],
                    local_port: int, target: str, target_port: int) -> bool:
    return _direction_matches(frame, inbound=False, local_ips=local_ips,
                              local_port=local_port, target=target,
                              target_port=target_port)


def _match_inbound(frame: capture_mod.TcpFrame, local_ips: set[str],
                   local_port: int, target: str, target_port: int) -> bool:
    return _direction_matches(frame, inbound=True, local_ips=local_ips,
                              local_port=local_port, target=target,
                              target_port=target_port)


def _connect_state(sock: socket.socket) -> tuple[str, str]:
    """非阻塞 connect 的当前状态；仅在 select 可写时调用。"""
    err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    if err == 0:
        return "established", "TCP 连接已建立"
    return _errno_result(err)


def diagnose(cfg, routes, *, capture_factory=None) -> dict:
    """同步执行一次握手路径诊断（FastAPI 侧用 to_thread 调用，避免阻塞事件循环）。"""
    try:
        ipaddress.IPv4Address(cfg.target)
    except ValueError as exc:
        raise DiagnosisUnavailable(f"采集端地址不是 IPv4: {cfg.target!r}", 500) from exc

    factory = capture_factory or capture_mod.open_frame_reader
    diag_token = "d" + uuid.uuid4().hex[:12]
    started_ts = time.time()
    start = time.monotonic()
    deadline = start + cfg.diag_observe_sec

    # 抓包配置错误（后端名写错等）属于部署错误，不能吞成「缺证」
    try:
        capture_backend = capture_mod.capture_backend_name()
        capture_mod.check_capture_backend()
    except ValueError as exc:
        raise DiagnosisUnavailable(str(exc), 500) from exc

    try:
        route_before = routes.get()
    except Exception as exc:  # noqa: BLE001 - 读不到路由就不能保证走业务路径
        raise DiagnosisUnavailable(f"读取通往采集端的路由失败: {exc}", 502) from exc

    dev = route_before.get("dev")
    if not dev:
        raise DiagnosisUnavailable("无法确定通往采集端的出接口", 502)

    local_ip = _select_local_ip(cfg.target, cfg.probe_port)
    local_ips = {local_ip} if local_ip else set()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setblocking(False)
    reader = None
    try:
        sock.bind(("0.0.0.0", 0))
        local_port = sock.getsockname()[1]

        try:
            reader = factory(
                dev,
                local_port=local_port,
                local_ip=local_ip,
                target=cfg.target,
                target_port=cfg.probe_port,
                diag_token=diag_token,
            )
        except OSError as exc:
            raise DiagnosisUnavailable(
                f"在 {dev} 上打开以太网抓包失败（容器需要 CAP_NET_RAW）: {exc}",
                503,
            ) from exc

        outbound = Direction("去程 SYN", "dst_mac")
        inbound = Direction("回程 SYN-ACK", "src_mac")
        capture_error = None

        try:
            err = sock.connect_ex((cfg.target, cfg.probe_port))
        except OSError as exc:
            err = exc.errno or 1
        pending = err in (0, 115, 114)  # 0 / EINPROGRESS / EALREADY
        if err == 0:
            connect_result, connect_detail = "established", "TCP 连接已建立"
        elif pending:
            connect_result, connect_detail = "pending", "连接中"
        else:
            connect_result, connect_detail = _errno_result(err)
            pending = False

        # 连接发起后内核已选定源地址：以它为准收紧四元组（UDP 选路仅供抓包前参考）
        try:
            bound_ip = sock.getsockname()[0]
        except OSError:
            bound_ip = None
        if bound_ip and bound_ip != "0.0.0.0":
            local_ip = bound_ip
            local_ips.add(bound_ip)

        while True:
            now = time.monotonic()
            if now >= deadline:
                break
            timeout = min(POLL_INTERVAL_SEC, deadline - now)
            try:
                frame_bytes = reader.recv(timeout)
            except OSError as exc:
                capture_error = f"{type(exc).__name__}: {exc}"
                break
            if frame_bytes:
                parsed = capture_mod.parse_ethernet_ipv4_tcp(frame_bytes)
                if parsed is not None:
                    if _match_outbound(parsed, local_ips, local_port,
                                       cfg.target, cfg.probe_port):
                        outbound.add(parsed)
                    if _match_inbound(parsed, local_ips, local_port,
                                      cfg.target, cfg.probe_port):
                        inbound.add(parsed)
            if pending:
                _, writable, _ = select.select([], [sock], [], 0)
                if writable:
                    connect_result, connect_detail = _connect_state(sock)
                    pending = False
        if pending:
            connect_result, connect_detail = "timeout", "观察窗口内 TCP 连接未建立（超时）"

        if capture_error and not outbound.macs and not inbound.macs:
            raise DiagnosisUnavailable(
                f"以太网抓包读取失败，无法取证: {capture_error}", 503
            )

        try:
            route_after = routes.get()
        except Exception as exc:  # noqa: BLE001 - 诊断结果仍可返回，标注即可
            route_after = None
            route_error = f"{type(exc).__name__}: {exc}"
        else:
            route_error = None
        try:
            # 用当前路由名的对应关系辅助解读（下一跳 IP -> 预置名称）
            next_hop_name = cfg.nexthop_name(route_before.get("nexthop"))
        except Exception:  # noqa: BLE001
            next_hop_name = None
    finally:
        if reader is not None:
            reader.close()
        sock.close()

    route_changed = (
        route_after is not None
        and (route_after.get("nexthop") != route_before.get("nexthop")
             or route_after.get("dev") != route_before.get("dev"))
    )

    out = _direction_report(outbound, "未观察到本连接的 SYN 帧")
    inb = _direction_report(inbound, "未观察到本连接的 SYN-ACK 帧")

    both_single = (
        out["evidence"] == "seen" and inb["evidence"] == "seen"
        and len(out["macs"]) == 1 and len(inb["macs"]) == 1
    )
    same_neighbor = None
    if both_single:
        same_neighbor = out["macs"][0]["mac"] == inb["macs"][0]["mac"]

    notes: list[str] = []
    if out["neighbor_changed"] or inb["neighbor_changed"]:
        # 有方向见到多个 MAC：邻居有变化优先报出（缺证也一并说明）
        status = "neighbor_changed"
        changed = [d["direction"] for d in (out, inb) if d["neighbor_changed"]]
        notes.append(f"邻居有变化：{'、'.join(changed)}方向在观察窗口内出现多个 MAC")
    elif out["evidence"] == "missing" or inb["evidence"] == "missing":
        status = "insufficient_evidence"
        missing = [d["direction"] for d in (out, inb) if d["evidence"] == "missing"]
        notes.append(
            f"缺证：{'、'.join(missing)}方向未抓到本连接的帧，"
            "无法判断回程是否经过同一邻居"
        )
    elif same_neighbor:
        status = "same_neighbor"
        notes.append(f"同一邻居：去程目的 MAC 与回程源 MAC 均为 {out['macs'][0]['mac']}")
    else:
        status = "different_neighbor"
        notes.append(
            "回程经过不同二层邻居："
            f"去程目的 MAC={out['macs'][0]['mac']}，"
            f"回程源 MAC={inb['macs'][0]['mac']}（回包未沿去程邻居返回）"
        )

    # 缺证与「邻居有变化」可能同时出现，两边都写清楚，避免只看 status 漏信息
    if status == "neighbor_changed":
        missing = [d["direction"] for d in (out, inb) if d["evidence"] == "missing"]
        if missing:
            notes.append(f"{'、'.join(missing)}方向未抓到帧（缺证）")
    if route_changed:
        notes.append("诊断窗口内业务路由发生变化，请结合 route_before/route_after 解读")

    conclusion = "；".join(notes)
    if connect_result not in ("established",):
        conclusion += f"；TCP 连接结果：{connect_result}"

    finished_ts = time.time()
    return {
        "diag_id": diag_token,
        "target": cfg.target,
        "target_port": cfg.probe_port,
        "started_at": _iso(started_ts),
        "finished_at": _iso(finished_ts),
        "observe_sec": cfg.diag_observe_sec,
        "elapsed_sec": round(time.monotonic() - start, 3),
        "route_before": _route_snapshot(route_before),
        "route_after": _route_snapshot(route_after),
        "route_changed": route_changed,
        "route_error": route_error,
        "route_nexthop_name": next_hop_name,
        "local_ip": local_ip,
        "local_port": local_port,
        "connect_result": connect_result,
        "connect_detail": connect_detail,
        "outbound_syn": out,
        "inbound_syn_ack": inb,
        "same_neighbor": same_neighbor,
        "status": status,
        "conclusion": conclusion,
        "capture_backend": getattr(reader, "backend", capture_backend),
        "capture_error": capture_error,
    }


def _errno_result(err: int) -> tuple[str, str]:
    name = {111: "refused", 113: "unreachable", 101: "unreachable"}.get(err, f"error_{err}")
    try:
        detail = os.strerror(err)
    except (ValueError, OSError):
        detail = f"errno {err}"
    return name, f"TCP 连接失败：{name} ({detail})"


def _direction_report(direction: Direction, missing_reason: str) -> dict:
    macs = [
        {"mac": obs.mac, "frames": obs.frames}
        for obs in direction.macs.values()
    ]
    seen = bool(macs)
    return {
        "direction": direction.label,
        "mac_field": direction.mac_attr,
        "evidence": "seen" if seen else "missing",
        "macs": macs,
        "neighbor_changed": len(macs) > 1,
        "frames_seen": direction.frames_seen,
        "missing_reason": None if seen else missing_reason,
    }


def _route_snapshot(route: dict | None) -> dict | None:
    if route is None:
        return None
    return {
        "target": route.get("target"),
        "nexthop": route.get("nexthop"),
        "dev": route.get("dev"),
        "backend": route.get("backend"),
    }


async def run_diagnosis(cfg, routes, *, capture_factory=None) -> dict:
    """异步入口：阻塞抓包放到线程池，诊断期间不阻塞试切/看门狗相关请求。"""
    return await asyncio.to_thread(
        diagnose, cfg, routes, capture_factory=capture_factory
    )
