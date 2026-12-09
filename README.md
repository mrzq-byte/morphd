# morphd

> **English Summary**: `morphd` is an SNI-adaptive traffic shaping proxy transport built on top of `XTLS/REALITY` (designed in response to [XTLS/Xray-core#7536](https://github.com/XTLS/Xray-core/issues/7536)). Rather than relying on arbitrary uniform padding, it probes the configured decoy SNI (`uTLS Chrome` over raw HTTP/2) and continuously shapes outer TLS 1.3 `ApplicationData` record lengths, TCP flight boundaries, slow-upstream TTFB cover, and directional turn-taking to match that SNI's live traffic envelope—while keeping REALITY's unauthenticated fallback intact.

**`morphd`** 是一个独立、轻量的**抗包长与时序侧信道分析传输层**（默认承载于 `XTLS/REALITY` TLS 1.3 之上，最初用于解决 [XTLS/Xray-core#7536](https://github.com/XTLS/Xray-core/issues/7536) 讨论的长期连接指纹问题）。

常规 REALITY 虽完美伪装了外层 TLS 1.3 握手并支持主动探测回落，但在握手之后，内层载荷默认以 1:1 透传写入外层 TLS 记录，导致长连接存在四类明显的侧信道指纹：
1. **固定长度泄露**：如 SSH 按键的微小包、内层 TLS ClientHello（`539B` 左右）、Go `io.Copy` 默认 `8192B` 分块（外层恒为 `8214B`）。
2. **首航与慢响应暴露**：刚建连时的首屏长度分布异于目标 HTTP/2 站点；遇到跨洋 2-RTT 上游延迟时，服务端长达 ~180 ms 静默，而真实目标站点通常在 10–30 ms 返回首字节（TTFB）。
3. **机械 1:1 乒乓交互**：交互式会话严格一收一发交替（方向翻转率远高于真实浏览器下载页）。
4. **工程级多路复用缺口**：缺乏背压流控易导致 OOM，TUN 模式下未配置分流规则易引发路由回环惊群。

`morphd` 通过实采目标 SNI 的真实 HTTP/2 流量模型，在认证连接内对以上特征进行低开销动态整形，同时为 **未认证探测流量保持零修改的 REALITY 原生回落行为**。

---

## 核心架构

```mermaid
flowchart LR
    C[Local App / TUN] -->|SOCKS5 TCP & UDP| S5[morphd client<br/>Loop Guard + Pool Singleflight]
    S5 -->|REALITY TLS 1.3| R1[Outer REALITY + CorkConn]
    R1 -->|SNI-Morph Shaper| S1[AliasSampler / Bootstrap / TTFB Cover / H2 Pacing]
    S1 <-->|Mux v1: AUTH + FlowCtrl ACK + SYN/SYNUDP| S2[morphd server]
    S2 -->|Unauthenticated Probe| FB[Transparent REALITY Fallback to Dest SNI]
    S2 -->|Authenticated Stream| NG[netguard Anti-SSRF Dialer]
    NG --> U[Target TCP / UDP Upstream]
```

### 包结构说明

| 包路径 | 职责 |
| :--- | :--- |
| `pkg/profiler` | 使用 `uTLS Chrome` 绕开高层抽象直接探测目标 SNI 的裸 HTTP/2 帧/TLS 记录分布，提取 `BootstrapC2S/S2C`、重叠加权与经验 CDF 缺口追踪采样器（`SampleRangeWithDeficit`）、控制帧尺寸、`TTFB` 与 `BurstGap` 分位数并导出 JSON。 |
| `pkg/framing` | 内层轻量二进制分帧（`FrameAUTH`、`FrameSYN`、`FrameSYNUDP`、`FrameDATA`、`FrameFIN`、`FrameRST`、`FrameACK`、`FramePING`、`FramePAD`、`FrameNOP`），支持任意对齐到 `[23, 16406]` 外层 TLS 记录字节长度，并提供 UDP 报文分片重组。 |
| `pkg/realityx` | 封装 `xtls/reality` 与 `xtls/utls`，启用 `DynamicRecordSizingDisabled` 锁死外层记录精确切分，支持 `chrome`/`firefox`/`safari`/`ios`/`edge`/`randomized` 指纹切换，确保未认证请求无损回落至 `dest`。 |
| `pkg/shaper` | 核心整形状态机（`Bootstrap` / `Burst` / `Idle`），实现 FRONT 式首航对齐、覆盖与真包分离的预算控制（消除恒定偏移泄露）、目标 SNI 包络上限锁死、慢上游 TTFB Bridge 掩护、服务端免主动心跳、1:1 交互阻尼及多记录 TCP `CorkConn` 合并。 |
| `pkg/mux` | N-to-M 多路复用连接池：支持 `Singleflight` 冷启动并发建连合并、后台闲置会话定时回收（`reapLoop`）、服务端并发流数上限保护、防重放 `FrameAUTH` 会话鉴权与单流 `512 KiB` 滑动窗口流控背压。 |
| `pkg/netguard` | 客户端目标防回环校验（拦截指向隧道服务端自身 IP:Port 的 TCP/UDP 请求）与服务端抗 SSRF 解析拨号（默认拦截 `127.0.0.0/8`、RFC1918 私网、链路本地、`100.64.0.0/10` 等非公网地址）。 |
| `pkg/xrayadapter` | 对接 Xray-core 习惯的 `Dialer` / `Listener` 适配器（基于 HKDF 派生会话 MorphSeed）。 |
| `pkg/eval` | 对比实验引擎：内置 SSH 交互、TLS-in-TLS 180ms 慢响应、Bulk-8K 三大对抗负载，量化输出 KS/Wasserstein-1 距离、签名精确泄露率与 TTFB 掩护效果。 |

---

## 量化评估结果 (`morphd eval`)

使用 `www.apple.com` 作为目标 SNI，在三大对抗负载（`SSH-Interactive` + `TLS-in-TLS 180ms` + `Bulk-8K`）下实测（详见 [EVALUATION.md](EVALUATION.md)）：

| Transport | 完整性 | C2S/S2C 记录数 | KS 距离 (C2S / S2C) | W1 距离 (C2S / S2C) | 首航 MAE | 特征长度 / `539B,8K` 泄露率 | 越界记录率 | 180ms 慢响应 TTFB | 后段最大静默 | 方向翻转 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Target SNI (`www.apple.com`) | PASS | `18 / 30` | `0.000 / 0.000` | `0.0 / 0.0 B` | `0.0 B` | **2.08% / 0.00%** | **0.00%** | **17.74 ms** | **11.70 ms** | `0.40` |
| Unshaped REALITY (Direct Copy) | PASS | `30 / 61` | `0.433 / 0.384` | `62.1 / 3236.7 B` | `122.0 B` | **90.11% / 37.36%** | **0.00%** | **181.21 ms** | **0.00 ms** | `0.60` |
| **REALITY + morphd (`sni-adaptive`)** | **PASS** | **`61 / 88`** | **`0.109 / 0.140`** | **`23.4 / 948.2 B`** | **`3.8 B`** | **2.68% / 0.00%** | **0.00%** | **15.76 ms** | **24.36 ms** | **`0.51`** |

---

## 快速开始

### 1. 编译安装

需要 Go 1.24+（仓库开发测试使用 Go 1.27）：

```bash
# 直接安装
go install github.com/mrzq-byte/morphd/cmd/morphd@latest

# 或从源码构建
go build -trimpath -ldflags="-s -w" -o morphd ./cmd/morphd
```

### 2. 生成密钥并探测目标 SNI 特征

建议在服务端 VPS 本地执行 `probe`，使探测模型贴近服务器实际出口到目标 SNI 的网络环境：

```bash
./morphd keygen
./morphd probe -sni www.apple.com -dest www.apple.com:443 -rounds 3 -out sni_profile.json
```

### 3. 使用配置文件启动服务端与客户端

参考示例模板 [configs/server.example.json](configs/server.example.json) 与 [configs/client.example.json](configs/client.example.json)：

```bash
# 服务端（默认开启 require_auth=true 且禁用私网访问 allow_private=false）
./morphd server -c server.json

# 客户端（暴露本地 SOCKS5 TCP + UDP ASSOCIATE 代理）
./morphd client -c client.json
```

> 仍支持命令行 flag 覆盖配置文件中的任意字段，例如 `./morphd client -c client.json -mode sni-strict -fp firefox -socks 127.0.0.1:10809`。

### 4. 客户端模式与指纹说明 (`-mode` / `-fp`)

- **整形模式 (`-mode`)**：
  - `sni-adaptive`（默认推荐）：严格对齐首航与分布，按 40% 冗余上限自适应控制带宽开销，兼顾抗检测与日常吞吐。
  - `sni-strict`：更高填充比例上限（65%）并启用前加载封面帧与 `BurstGap` 节拍，适合极高对抗环境。
  - `passthru`：关闭长度与时序整形直通模式，仅用于基准排障或裸延迟对比测速。
- **TLS 握手指纹 (`-fp` / `fingerprint`)**：支持 `chrome`（默认，对应 Chrome Auto）、`firefox`、`safari`、`ios`、`edge`、`randomized`。

---

## 生产部署示例

### Alpine Linux (OpenRC `/etc/init.d/morphd`)

```sh
#!/sbin/openrc-run

name="morphd"
description="SNI-adaptive traffic shaping server over REALITY"
command="/usr/local/bin/morphd"
command_args="server -c /usr/local/etc/morphd/server.json"
command_background="yes"
pidfile="/run/${RC_SVCNAME}.pid"
output_log="/var/log/morphd/stdout.log"
error_log="/var/log/morphd/stderr.log"

export GOMEMLIMIT="48MiB"

depend() {
    need net
    after firewall
}
```

### Debian / Ubuntu (systemd `/etc/systemd/system/morphd.service`)

```ini
[Unit]
Description=morphd SNI-adaptive traffic shaping server
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/morphd server -c /usr/local/etc/morphd/server.json
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
```

---

## TUN 模式避坑提示（v2rayN / Xray / sing-box）

当你开启客户端（如 `v2rayN`）的 **TUN 虚拟网卡接管全局流量**，并将上游节点指向本地 `morphd` SOCKS5（如 `127.0.0.1:10809`）时，务必在代理客户端的 **直连（`direct`）路由规则** 最顶部加入：
- `IP / CIDR`：**填入你的 VPS 公网 IP**（`server` 字段 IP）

否则会出现 `TUN -> 客户端 -> 127.0.0.1:10809 -> VPS IP -> 又被 TUN 截获` 的路由死循环（表现为代理客户端 CPU 飙升且全网断连）。

`morphd` 内置的 `netguard` 也会在发现 SOCKS5 目标直接指向服务端 IP:Port 时主动拦截拒绝，但在复杂路由表下仍建议显式加直连规则。

---

## License

[MIT](LICENSE)
