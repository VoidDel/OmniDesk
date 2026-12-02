# OmniDesk

Cross-platform, low-latency peer-to-peer remote desktop, RDP, SSH/SFTP terminal, and high-speed file transfer client built with **Rust**, **Tauri 2**, **React 19**, and the shared [**omni-ui**](https://github.com/VoidDel/omni-ui) design system.

Part of the Omni desktop family alongside [OmniZip](https://github.com/VoidDel/OmniZip) and [Omni Download](https://github.com/VoidDel/OmniDownloadeManager). For self-hosting the multi-node signaling, dual-port STUN, and signed `NetMap` coordinator cluster, see [**OmniDesk-Server**](https://github.com/VoidDel/OmniDesk-Server).

## Features

- **Cross-Platform & Web Ready**: Native desktop support for **Windows**, **macOS**, and **Linux** (X11 & Wayland), plus a browser-based **Web Client** powered by WebRTC and WebCodecs.
- **Multi-Server Dynamic Discovery (`NetMap`)**: Cryptographically signed (`Ed25519`) server topology synchronization enables adding, draining, or migrating signaling nodes without updating clients, with automatic node selection based on RTT, jitter, packet loss, available bandwidth, and active load.
- **Advanced UDP NAT Traversal & Blind Peer Relay**:
  - 5-stage UDP hole-punching pipeline: LAN direct discovery, dual-stack IPv6 & UPnP/PCP port mapping, RFC 5780 STUN cone punch, linear port-stepping prediction, and Birthday Paradox symmetric-NAT traversal.
  - Syncthing-inspired **Client-to-Client Blind UDP Relay (`PeerRelay`)**: Peers behind restrictive symmetric NATs can route over trusted self-hosted or opt-in idle peer nodes using blinded `session_tag` packet splicing. End-to-end `X25519 + ChaCha20-Poly1305` encryption with `Ed25519` identity pinning ensures relay nodes cannot decrypt, inspect, or tamper with traffic.
- **Privacy Desktop Mode**: Physical screen blackout and local HID input locking on Windows, macOS, and Linux, backed by automatic disconnect watchdog recovery and a local `Ctrl+Alt+P` emergency exit shortcut.
- **Adaptive Media & Display Control**: Dynamic resolution adjustment, multi-monitor switching, `4:4:4` lossless text chroma mode, hardware/software codec negotiation, and queuing-delay-driven `VideoQoS` adaptive frame rate and bitrate control.
- **Unified Remote Protocols (RDP, SSH & File Transfer)**:
  - Dual-mode **RDP** and **SSH/SFTP** (direct standard connections or P2P-tunneled sessions) plus persistent host PTY terminals.
  - **Congestion-Yielding File Transfer (`ScavengerPacer` + `DualPlaneTransport`)**: Automatically yields bandwidth within `< 30 ms` when screen motion or input activity occurs, and isolates bulk file transfers onto an independent UDP plane when relayed.
- **Omni Family UI**: 12 built-in light/dark themes, native Windows 11 Mica and macOS Sidebar Vibrancy, WCAG AA contrast guards, and full keyboard accessibility.

## Repository Structure

```text
omnidesk/
├─ apps/
│  ├─ desktop/              # Tauri 2 + React 19 desktop client
│  └─ web/                  # Browser WebRTC + WebCodecs web client
├─ packages/
│  └─ ui-shared/            # Shared React views, terminal, file browser & HUD
├─ crates/
│  ├─ omnidesk-proto/       # Wire protocol frames, NetMap & session messages
│  ├─ omnidesk-crypto/      # Ed25519 identity, X25519 ECDH, ChaCha20-Poly1305, Argon2id, TOTP
│  ├─ omnidesk-net/         # NetMap sync, 4D NodeScheduler, 5-stage UDP punch, PeerRelay & DualPlane
│  ├─ omnidesk-media/       # Screen capture, codecs, VideoQoS & cursor sync
│  ├─ omnidesk-input/       # Cross-platform keyboard/mouse injection & keymap modes
│  ├─ omnidesk-privacy/     # Windows, macOS & Linux privacy desktop controllers
│  ├─ omnidesk-fs/          # Resumable chunked file transfer, ScavengerPacer & CLIPRDR clipboard
│  ├─ omnidesk-ssh/         # SSHv2/SFTP client & persistent host PTY service
│  ├─ omnidesk-rdp/         # Dual-mode RDP session bridge & multiplexed port forwarding
│  ├─ omnidesk-core/        # Host runtime, session manager, encrypted address book & LAN discovery
│  ├─ omnidesk-service/     # Privileged OS daemon (systemd / Session 0 / LaunchDaemon)
│  └─ omnidesk-ffi/         # UI-agnostic mobile interface contracts
├─ themes/                  # Built-in theme JSONs synced from omni-ui
└─ locales/                 # Localization catalogs (zh-CN, en-US, zh-TW, ja-JP)
```

> **Server Repository**: The signaling, dual-port RFC 5780 STUN, and `SignedNetMap` server is maintained separately at [`VoidDel/OmniDesk-Server`](https://github.com/VoidDel/OmniDesk-Server).

## Development

### Prerequisites

- **Rust** stable toolchain (`1.85+`, Edition 2024)
- **Node.js** `22+` and **pnpm** `10+`
- On Ubuntu/Debian Linux: `libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev`

### Quick Start

```bash
# Install frontend dependencies and sync omni-ui themes
pnpm install
pnpm sync:omni-ui

# Run workspace unit & integration tests
cargo test --workspace
pnpm test

# Launch desktop client in development mode
pnpm dev
```

## License

[MIT](./LICENSE)
