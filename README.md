# OmniDesk

Cross-platform, low-latency peer-to-peer remote desktop, RDP launcher, SSH/PTY terminal, and congestion-aware file transfer client built with **Rust**, **Tauri 2**, **React 19**, and the shared [**omni-ui**](https://github.com/VoidDel/omni-ui) design system.

Part of the Omni desktop family alongside [OmniZip](https://github.com/VoidDel/OmniZip) and [Omni Download](https://github.com/VoidDel/OmniDownloadeManager). For self-hosting the multi-node signaling, dual-port STUN, and signed `NetMap` coordinator cluster, see [**OmniDesk-Server**](https://github.com/VoidDel/OmniDesk-Server) and [**OmniDesk-Console**](https://github.com/VoidDel/OmniDesk-Console).

## Features

- **Mutually Authenticated End-to-End Encryption**:
  - Permanent per-device `Ed25519` identity (`identity.key`) with cryptographically bound 9-digit device IDs (`derive_device_id`), proof-of-possession (`RegisterPeer` / `ConnectIntent` / LAN UDP beacons), mutually signed `X25519` ephemeral handshakes, and `ChaCha20-Poly1305` packet channels with 64-packet anti-replay windows.
  - Zero-cleartext `Argon2id` + `BLAKE3` challenge-response authentication (`AuthChallenge` / `AuthResponse`), RFC 6238 TOTP 2FA support, signed Trusted Device tokens, and local `AES-256-GCM` encrypted storage (`vault.enc`, `account.enc`, `trusted_tokens.enc`).
- **Multi-Server Dynamic Discovery (`NetMap`) & Blind Peer Relay**:
  - `Ed25519`-signed server topology synchronization (`SignedNetMap`) with 4D node scoring (RTT, jitter, loss, load) and graceful drain failover.
  - UDP NAT classification, simultaneous `Disco` hole punching, and client-to-client blind UDP packet splicing (`PeerRelay`) using opaque `session_tag` headers with zero plaintext peer identifiers.
- **Native Screen Capture, Input Injection & Privacy Curtain**:
  - **Windows**: Multi-monitor enumeration (`EnumDisplayMonitors`), Win32 GDI screen capture with cursor overlay, `SendInput` mouse/wheel/scancode/Unicode keyboard injection, and `SetWindowDisplayAffinity` (`WDA_EXCLUDEFROMCAPTURE`) topmost privacy curtain.
  - **Linux (X11)**: Native X11 screen capture (`x11rb`) and `XTest` mouse/keyboard injection (Wayland PipeWire and macOS ScreenCaptureKit backends planned on the roadmap).
  - Automatic 5-second watchdog curtain recovery and global `Ctrl+Alt+P` local emergency restore shortcut.
- **Adaptive Media & Congestion-Yielding File Transfer**:
  - Dirty-tile `TileLz4` delta streaming (`4:2:0` / `4:4:4` modes; hardware `H.265`/`AV1`/`H.264` encoders planned) driven by live RTT `FrameTimingProbe` / `FrameTimingAck` `VideoQoS` pacing.
  - Dual-pane local/remote directory browser and resumable chunked file upload/download (`.omnipart` + per-chunk and full-file `BLAKE3` integrity digests) governed by `ScavengerPacer`.
- **Unified Remote Workflows & Omni Family UI**:
  - Persistent 1 MiB scrollback host PTY terminal with sanitized `ssh://` auto-connect, native `.rdp` profile generation & client launch (`mstsc` / `open` / `xfreerdp`), Wake-on-LAN (`WoL`) magic packets, OS clipboard text sync, system tray residency, 12 light/dark themes, and 4 locales (`zh-CN`, `en-US`, `zh-TW`, `ja-JP`).

## Repository Structure

```text
omnidesk/
├─ apps/
│  ├─ desktop/              # Tauri 2 + React 19 desktop client
│  └─ web/                  # Browser WebRTC + WebCodecs web client preview
├─ packages/
│  └─ ui-shared/            # Shared TypeScript types, formatting, WebCrypto AEAD, WebCodecs & WebRTC helpers
├─ crates/
│  ├─ omnidesk-proto/       # Wire protocol frames, NetMap, signaling & session messages
│  ├─ omnidesk-crypto/      # Ed25519 identity/PoP, X25519 ECDH, ChaCha20-Poly1305, Argon2id, TOTP & vault
│  ├─ omnidesk-net/         # NetMap sync, 4D NodeScheduler, STUN/signaling client, UDP punch & PeerRelay
│  ├─ omnidesk-media/       # Native screen capture (Win32 GDI / X11), TileLz4 codec & VideoQoS
│  ├─ omnidesk-input/       # Native mouse/keyboard injection (Win32 SendInput / X11 XTest) & keymap modes
│  ├─ omnidesk-privacy/     # Privacy desktop curtain (Win32 WDA_EXCLUDEFROMCAPTURE), watchdog & emergency restore
│  ├─ omnidesk-fs/          # Resumable BLAKE3 chunked file transfer, ScavengerPacer & OS clipboard sync
│  ├─ omnidesk-ssh/         # SSH TOFU verification & persistent 1 MiB ring-scrollback PTY service
│  ├─ omnidesk-rdp/         # Standards-compliant .rdp generator & multiplexed port-forwarding framing
│  ├─ omnidesk-core/        # E2EE TCP session server/client, audit ring, encrypted vault & signed LAN discovery
│  ├─ omnidesk-service/     # Privileged OS daemon manifests & session supervisor
│  └─ omnidesk-ffi/         # UI-agnostic mobile C-ABI & gesture interface contracts
├─ themes/                  # Built-in theme JSONs synced from omni-ui
└─ locales/                 # Localization catalogs (zh-CN, en-US, zh-TW, ja-JP)
```

> **Companion Repositories**: [`OmniDesk-Server`](https://github.com/VoidDel/OmniDesk-Server) (UDP signaling, RFC 5780 STUN, `PeerRelay` & `SignedNetMap`) and [`OmniDesk-Console`](https://github.com/VoidDel/OmniDesk-Console) (multi-tenant account, MFA, device directory & private relay management). Run `pnpm sync:crates` after updating `omnidesk-proto` or `omnidesk-crypto` to keep sibling checkouts byte-identical.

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
