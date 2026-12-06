# OmniDesk Release Notes

## v0.1.0

首个完整跨平台发布版本，覆盖桌面端（Windows / macOS / Linux）、无人值守后台服务（`omnidesk-service`）与浏览器 Web 客户端。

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
