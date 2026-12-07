# OmniDesk Release Notes

## v0.2.0

聚焦全链路传输吞吐、P2P 智能直连打洞与 Windows GPU 硬件编解码加速的性能升级版本。

### 🚀 核心性能与架构升级
- **文件传输与双平面吞吐大幅跃升（18x+ 加速）**：
  - 移除 Windows `15.625 ms` 时钟粒度下触发的逐 8 分片 `sleep` 限速瓶颈，引入抗定时器抖动的令牌桶平滑发送器 `BulkBurstPacer`；
  - `ResumableReceiver` 升级为持久化文件写入句柄与每 32 分块批量刷新 `.omnipart.digest` 断点续传校验索引，实测直连 E2EE 文件传输突破 `13.6 MB/s`（`109 Mbps`）；
  - 修复 `BulkUdpLane` 独立文件传输 UDP 通道在 Windows 状态防火墙下的双向打洞与连通性探针（`is_verified`），免手动放行防火墙即可实现实时画面（`RT-Plane`）与大文件传输（`Bulk-UDP-Plane`）物理套接字隔离，受阻网络下零等待无缝回退主通道。
- **Windows Media Foundation (NVENC / AMF / QSV) GPU 硬件编码默认启用**：
  - 重构异步 MFT 内核事件驱动状态机（`GetEvent` + 持久输入许可计数），启用 `MF_LOW_LATENCY` 低延迟无 B 帧模式；
  - 新增 H.265/HEVC Annex-B 至 ISO/IEC 14496-15 `hvcC`（`ODHV`）封装转换与首帧自检回退机制，1080p H.265 编码耗时从软编 `1,264 ms` 降至 GPU 硬编 `27.6 ms`（提速 **45x+**），H.264 硬编耗时降至 `26.6 ms`（提速 **3.1x**）。
- **信令选路、虚拟网卡过滤与 P2P 自动打洞增强**：
  - 节点测速回退升级为真实 `/ws/session` 应用层 `StunEchoRequest` 探针，彻底避免透明代理（TUN 伪造本地 TCP SYN-ACK）误导节点调度器选入不可达或海外高延迟节点；
  - 局域网候选地址收集自动过滤 `198.18.0.0/15`（Clash / Mihomo TUN 虚拟网卡）与 `169.254.0.0/16` 链路本地地址；
  - 支持在 `/ws/session` TCP 信令桥接下保持 `Auto` 模式执行内网/跨网段 `DirectUdp` 直连打洞，打洞成功后自动释放闲置 WebSocket 桥接连接，打洞与 E2EE 握手耗时缩短至 `19 ~ 35 ms`。
- **高延迟云中继流水线与无桌面会话稳定性**：
  - `BlindRelay` / 高 RTT 会话引入多帧并发请求流水线窗口（2~3 帧 In-Flight Pipeline），云中继 1080p 帧率提升近 **4 倍**；
  - 修复 Windows Session 0 / 无交互桌面环境下 `GDI BitBlt 0 scanlines` 采集异常，自动平滑降级保障远控服务稳定在线。

## v0.1.0

首个完整跨平台客户端发布版本，覆盖桌面端（Windows / macOS / Linux）与浏览器 Web 客户端。

### ✨ 核心新特性
- **多协议远程控制**：支持 P2P / 中继远控会话、WebRTC / WebCodecs 浏览器直连、RDP 远程桌面、SSH 终端与双向安全文件传输。
- **传输层升级（QUIC 双平面与连接迁移）**：基于 `quinn` 实现控制/媒体双平面 QUIC 传输与网络切换平滑迁移（`rebind()`）。
- **端到端安全与防静默受控**：
  - 独立固定密码与一次性密码、P2P TOTP 2FA 二次验证；
  - 受控端悬浮提示条（Anti-Silent Control Banner）与来访授权确认弹窗；
  - 客户端加密凭据保险库（Vault）与 Tauri 细粒度多窗口权限隔离（`default` / `session` / `monitor`）。
- **高级远控能力**：
  - 双向剪贴板同步、只读观看模式（View-Only）、批注白板叠加层与 `.omrec` 会话录屏；
  - 隐私黑屏（Windows / macOS CoreGraphics Gamma / Linux XRandR + `EVIOCGRAB`）；
  - Windows UAC / Winlogon 桌面自动切换（`OpenInputDesktop` / `SetThreadDesktop`）与系统服务安装器（`--install-service` / `--uninstall-service`）。
- **控制台与中继协同**：支持中继 VIP Ed25519 票据签发、会话配额管控与多节点设备管理。
