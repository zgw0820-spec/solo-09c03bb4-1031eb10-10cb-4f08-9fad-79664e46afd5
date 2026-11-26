# 采集网关静态路由试切 API

现场采集网关的静态路由**试切**（trial switch）能力：值班员选择**预置备用下一跳**和**试用秒数**，
网关实际替换通往采集端的一条 Linux IPv4 主机路由（`/32` host route）并开始计时；凭本次试切号
发起确认后，网关经新下一跳对采集端做 TCP 探测。**确认与探测都在期限内成功才保留新路由**；
探测失败立即恢复原下一跳；到期仍未确认成功由**独立看门狗进程**自动回退——即使管理 API
已停止、或探测尚未返回。一次只允许一个试切；迟到的探测结果与旧试切号不影响当前试切。

另有**握手路径诊断**：网关经备用设备连上采集端后，值班员想知道**回包是否也从备用设备回来**。
`POST /api/diagnostics/handshake` 按**当前业务路由**对采集端发起一次 IPv4 TCP 连接、最多观察
3 秒，在网关出接口的**实际以太网帧**上取去程 SYN 的目的 MAC 与回程 SYN-ACK 的源 MAC，
据此判断去程/回程是否为同一个二层邻居。诊断只读路由、不占用试切槽位，试切与回退照常执行。

## 架构

```
┌──────────────────── gateway 容器（NET_ADMIN + NET_RAW）─────────────────────┐
│  entrypoint.sh                                                               │
│   ├─ 启动时装初始主机路由: <采集端>/32 via <主用下一跳>，并清路由缓存         │
│   ├─ python3 -m app.watchdog   ← 独立看门狗：每 0.5s 扫状态文件，到期即回退   │
│   └─ uvicorn app.main:app      ← 管理 API（FastAPI，:8000）                  │
│  两进程通过 /state/state.json（flock 互斥 + 原子写）共享试切状态             │
│  诊断在出接口上开 AF_PACKET 抓实际以太网帧（NET_RAW）                        │
└──────────────────────────────────────────────────────────────────────────────┘
        │ 172.30.0.10            fieldnet 172.30.0.0/24（Docker bridge，隔离环境）
  ┌─────┼──────────────────┬───────────────────┬───────────────────┐
  ▼     ▼                  ▼                   ▼                   ▼
collector            nh-primary         nh-backup-good       nh-backup-broken
172.30.0.100:9000    172.30.0.11        172.30.0.12          172.30.0.13
（采集端，探测目标）  ip_forward=1        ip_forward=1         ip_forward=0（不转发）
```

关键设计：

- **回退不依赖管理 API**：看门狗是独立进程（entrypoint 拉起、退出会自动重启）。
  API 进程被杀掉后，到期回退仍由看门狗执行；状态落盘，API 重启后可查结果。
- **一次一个试切**：`trialing`/`probing` 状态占用试切槽位，再发起返回 409。
- **迟到结果无效**：探测协程完成时校验「试切号一致 + 状态仍为 probing + 未超期」，
  三者任一不满足即丢弃；旧试切号确认返回 404，不影响当前试切。
- **跨进程互斥**：API 与看门狗的所有状态变更都在 `flock` 临界区内完成，
  到期回退在两个进程中是同一幂等逻辑（`expire_if_needed`），谁先抢到锁谁执行。
- **恢复原下一跳**：试切开始时用 `ip -j route get <采集端>` 记录原下一跳，
  回退时 `ip route replace` 恢复（原本无主机路由则删除试切路由）。
- **二层证据只认实际帧**：握手路径诊断不读路由表/ARP 缓存来推断回程，而是在业务出接口
  （`ip route get` 返回的 `dev`）上抓包；每次诊断先绑定**独占的本地临时端口**再发起连接，
  只认本连接的完整四元组与正确的 SYN / SYN-ACK 标志，因此并行的另一个诊断、
  试切确认探测的帧都不会串进本次结果。诊断期间不持有状态锁、不改路由。

## 试切状态机

```
POST /api/trials ──► trialing ──confirm──► probing ──探测成功且在期限内──► kept（保留新路由）
                      │  │                    │
                      │  │                    ├─探测失败────────► rolled_back / probe_failed（立即回退）
                      │  └─confirm 已超期────► rolled_back / deadline_exceeded
                      └─到期未确认（看门狗）─► rolled_back / deadline_exceeded（探测在途也回退，迟到结果丢弃）
```

## API 一览（Swagger: `http://localhost:8080/docs`）

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/trials` | 发起试切：`{"nexthop": "backup-good", "duration_sec": 60}`；进行中再发起返回 409 |
| POST | `/api/trials/{trial_id}/confirm` | 凭试切号确认，网关经新下一跳探测采集端（202 受理，异步探测） |
| GET | `/api/trials/current` | 当前进行中的试切（含剩余秒数） |
| GET | `/api/trials` | 当前试切 + 历史结果 |
| GET | `/api/trials/{trial_id}` | 试切结果与回退原因（`rollback_reason`: `probe_failed` / `deadline_exceeded`） |
| GET | `/api/route` | 当前通往采集端的路由（实测换路/回退的证据） |
| GET | `/api/config` | 预置下一跳与探测参数（含观察窗口 `diag_observe_sec`） |
| POST | `/api/diagnostics/handshake` | 握手路径诊断：一次 IPv4 TCP 连接，取去程 SYN 目的 MAC / 回程 SYN-ACK 源 MAC（最多 3 秒） |

`POST /api/trials` 在 Swagger 内置三个命名样例，可直接试出两种结局：

- **keep**：`backup-good` + 60s → 期限内 confirm → 探测成功 → `kept`，路由保留；
- **rollback_probe_failed**：`backup-broken` + 60s → confirm → 探测超时失败 → 立即回退；
- **rollback_deadline**：任意下一跳 + 15s → 不确认 → 看门狗到期自动回退。

## 握手路径诊断

值班员在备用设备上做完试切后，常会问「去程是走它，回包也经过它吗」。诊断结果给出：

| 字段 | 含义 |
|---|---|
| `outbound_syn.macs[]` | 去程 **SYN 帧的目的 MAC**：网关把请求交给了哪个二层邻居（可多个） |
| `inbound_syn_ack.macs[]` | 回程 **SYN-ACK 帧的源 MAC**：回包由哪个二层邻居送回（可多个） |
| `outbound_syn.evidence` / `inbound_syn_ack.evidence` | `seen` / `missing`；`missing` 表示该方向**未抓到本连接的帧 = 缺证** |
| `neighbor_changed` | 该方向在窗口内见到多个 MAC → **邻居有变化** |
| `same_neighbor` | 仅当两边**各只见到一个** MAC 时为 `true/false`，其余情况为 `null` |
| `status` | `same_neighbor` / `different_neighbor` / `neighbor_changed` / `insufficient_evidence` |
| `route_before` / `route_after` / `route_changed` | 诊断走当时业务路由；窗口内若被试切/回退改动会标出 |

判定规则（按优先级）：

1. 任一方向见到 >1 个 MAC → `neighbor_changed`（全部 MAC 按出现顺序列出，另一方向若缺证也会写明）；
2. 任一方向缺证 → `insufficient_evidence`（**不**给出「同一邻居」结论）；
3. 两边各 1 个 MAC → `same_neighbor` = 两个 MAC 是否相同，状态 `same_neighbor` / `different_neighbor`。

连接结果（`connect_result`：`established` / `refused` / `unreachable` / `timeout`）单独给出：
即使采集端拒绝连接，只要两侧帧都抓到，MAC 证据仍然成立（例如对端回了 RST 的场景）。

诊断与试切的关系：

- 诊断只**读**当前业务路由、**不占用试切槽位**、不改路由，试切与看门狗回退照常执行；
- 并行隔离：每次诊断独占内核分配的本地临时端口并先开抓包再连接，按完整四元组过滤，
  同一时刻的另一个诊断、试切确认的 TCP 探测都不会串进本次结果；
- 防火墙注意：容器里若加了 conntrack 规则，最好放行该临时端口的回包，否则会表现为回程缺证。

## 启动（Docker Compose）

```bash
docker compose up -d --build
# Swagger UI: http://localhost:8080/docs
docker compose exec gateway ip route get 172.30.0.100   # 初始：via 172.30.0.11
```

### 演示「经下一跳发出、采集端直接回包」（Swagger）

1. `POST /api/trials`，用内置样例 `keep`（`backup-good` + 60s）：网关把
   `172.30.0.100/32` 主机路由切到 `172.30.0.12`（nh-backup-good），试切开始计时。
2. `POST /api/diagnostics/handshake`：网关经 backup-good 对采集端发起一次 TCP 连接。
   - 去程 SYN 由网关交给下一跳 `172.30.0.12` → `outbound_syn.macs`
     为 **nh-backup-good 的 MAC**（compose 里固定为 `02:42:ac:1e:00:0c`）；
   - 采集端回包时目标 `172.30.0.100` 与网关同网段，ARP 直接解析网关地址，
     SYN-ACK 由**采集端自身**送回 → `inbound_syn_ack.macs` 为
     **collector 的 MAC**（`02:42:ac:1e:00:64`）。
   - 判定：`status=different_neighbor`、`same_neighbor=false`，即「去程经过备用设备，
     回包由采集端直接返回，没有沿备用设备回来」——这是本 compose 演示拓扑的预期现象
     （采集端与网关在同一二层网段，回程不需经过任何下一跳）。
3. `docker compose exec gateway ip neigh show 172.30.0.100` 可对照采集端的 MAC；
   `docker compose exec gateway ip neigh show` 亦可看到去程邻居的 MAC。

若要让回程**经过**下一跳，需要把采集端放到下一跳后面的另一个网段（现场拓扑即如此），
或把采集端的默认网关指到该下一跳——本 compose 的隔离网段不这样做，因此演示得到
`different_neighbor` 属预期。诊断结果本身会把两个 MAC 都列出来，供值班员判断。

演示「管理 API 已停也回退」：

```bash
# 发起一个 15s 试切后不确认，然后停掉 API 进程（看门狗仍在）
docker compose exec gateway pkill -f 'uvicorn app.main'
sleep 16
docker compose exec gateway ip route get 172.30.0.100   # 已回退 via 172.30.0.11
docker compose logs gateway | grep watchdog             # 看门狗回退日志
docker compose restart gateway                          # 恢复管理 API
```

## 本地实测结果（本沙箱无 Docker，用 dryrun 路由后端等效跑通关键流程）

沙箱没有 Docker/容器运行时，无法在此执行 `docker compose up`。为此代码内置了
`TSW_ROUTE_BACKEND=dryrun` 联调后端：路由操作打印等效 `ip` 命令并维护模拟路由表，
**状态机、看门狗、并发互斥、探测逻辑与容器内完全一致**。以下为本沙箱真实执行输出摘要：

| 流程 | 操作 | 实测结果 |
|---|---|---|
| 保留 | 发起 `backup-good`/12s → 路由切到 `192.0.2.2` → confirm → 探测成功 | `status=kept`，`probe.detail=第 1 次探测成功：TCP 127.0.0.1:19000 连接建立`，`route_nexthop=192.0.2.2`；超过期限后路由仍为 `192.0.2.2`，看门狗无动作 |
| 探测失败回退 | 停掉采集端，发起试切 → confirm | 3 次探测 `ConnectionRefusedError` → `rolled_back / probe_failed`，路由立即恢复原下一跳 |
| 到期未确认回退 | 发起 10s 试切不确认 | 看门狗日志 `auto rolled back (reason=deadline_exceeded, restored via 192.0.2.2)`，路由恢复 |
| 一次一个试切 | 进行中再次 POST /api/trials | `409 已有进行中的试切 ...，一次只允许一个试切` |
| 旧试切号 | 用已结束试切号 confirm | `404 试切号不存在或已结束`；当前试切状态不受影响 |
| API 停止仍回退 | 发起 10s 试切 → `kill` API 进程 → 等待 | API 不可达情况下看门狗按期回退，状态文件记录 `rolled_back / deadline_exceeded`；重启 API 后结果可查 |
| 迟到探测丢弃 | 探测重试 40s 跨越 8s 期限 | 到期时探测仍在进行，看门狗先回退（`deadline_exceeded`）；探测结束后结果被丢弃，记录与路由均不再变化 |
| Swagger 样例 | GET /openapi.json | `keep` / `rollback_probe_failed` / `rollback_deadline` 三个命名样例均在请求体下拉框中 |
| 握手诊断·不同邻居 | 试切到 `backup-good`（路由 `via 172.30.0.12`）后调用诊断；合成帧：去程目的 MAC=backup-good，回程源 MAC=collector | `status=different_neighbor`、`same_neighbor=false`，`outbound_syn.macs=[02:42:ac:1e:00:0c]`、`inbound_syn_ack.macs=[02:42:ac:1e:00:64]`，`elapsed_sec=3.0`；试切仍 `trialing` 未被干扰 |
| 握手诊断·同一邻居 | 合成帧两侧均为同一 MAC | `status=same_neighbor`、`same_neighbor=true` |
| 握手诊断·邻居有变化 | 去程合成两个 MAC | `status=neighbor_changed`，两个 MAC 均列出（`02:42:ac:1e:00:0c`、`02:42:ac:1e:00:0d`），`same_neighbor=null` |
| 握手诊断·缺证 | 只合成去程帧 | `status=insufficient_evidence`，`inbound_syn_ack.evidence=missing`，结论写明缺证方向 |
| 握手诊断·并行隔离 | 注入不同本地端口的干扰帧；并行两次诊断 | 两方向 `frames_seen` 均为 1；两次 `diag_id` 与 `local_port` 各不相同，结果互不影响 |
| 握手诊断·诊断不影响试切 | 试切到 `backup-good` 后调用诊断，再 confirm | 诊断前后试切均为同一 `trial_id` 且路由仍 `via 172.30.0.12`；confirm 后探测 3 次超时 → `rolled_back / probe_failed`，路由恢复 `via 172.30.0.11` |
| 握手诊断·无 NET_RAW | 本沙箱直接启动 API 调用 | HTTP 503 `在 sim0 上打开以太网抓包失败（容器需要 CAP_NET_RAW）` |

诊断相关单元/接口测试（本沙箱真实执行，21 项通过、1 项需在容器内才跑）：

```bash
cd gateway
python3 -m unittest discover -s tests -t . -v
# 沙箱联调：独立 API 进程 + 合成帧，跑通 HTTP 全链路
TSW_STATE_DIR=/tmp/x TSW_ROUTE_BACKEND=dryrun PORT=18101 \
  python3 tools/inject_fake_capture.py compose
curl -s -X POST http://127.0.0.1:18101/api/diagnostics/handshake
```

复现方式（无需 Docker）：

```bash
pip install fastapi==0.115.6 uvicorn==0.34.0 PyYAML==6.0.2
export TSW_CONFIG=<测试配置> TSW_STATE_DIR=<状态目录> TSW_ROUTE_BACKEND=dryrun
python3 -m app.watchdog &                      # 看门狗
python3 -m uvicorn app.main:app --port 18000 & # 管理 API
```

## 未完成项 / 限制

1. **未在真实 Docker 环境实跑**：本沙箱无容器运行时（无 `docker`、无 `CAP_NET_RAW`、
   无 `ip` 命令，`unshare` 也被禁止），`docker compose up`、容器内真实 `ip route` 生效、
   跨容器转发、**AF_PACKET 真实抓帧**都未实际执行。已在有 Docker 的主机上按上文步骤验证前，
   建议先 `docker compose config` 检查。compose 与 `config.yaml` 的地址/转发开关已做交叉一致性校验；
   诊断的判定逻辑用合成以太网帧覆盖（21 项测试通过，另 1 项真实抓包用例在容器内跑）。
   上容器后建议先跑 `docker compose exec gateway python3 -m tools.loopback_smoke`，
   用真实 AF_PACKET 在回环上抓一次握手，确认抓包后端可用。
2. **容器重启不保留试切现场**：容器重启会重建网络命名空间，entrypoint 重新装初始路由；
   进行中的试切状态文件虽在，但路由已复位（看门狗到期仍会尝试回退，幂等无害）。
3. **无认证鉴权**：按内网管理面假设设计，未接认证；生产暴露前应加认证/鉴权。
4. **探测为 TCP 连接探测**：判活采集端 `probe_port`；如需 ICMP 或应用层探活可替换
   `tcp_probe` 实现。
5. **无手动取消接口**：值班员只能等期限到期或确认定夺，未提供主动 abort。
6. **诊断的取证窗口有限**：只在 3 秒内抓本连接的 SYN / SYN-ACK；若对端始终不回包，
   回程必然缺证。诊断不重发、不重试（一次诊断只发一次连接），需要更长时间取证时应
   在业务侧重复调用。抓包依赖容器 `NET_RAW`，容器被去掉该权限时接口返回 503。
7. **MAC 只能回答二层邻居**：同一 MAC 可能是交换机/路由器等中间设备，除非现场已知
   MAC 与设备对应关系；结果里给出的是原始 MAC 与路由快照，不替值班员推断设备身份。
