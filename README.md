# OmniDesk

Cross-platform remote desktop client: low-latency peer-to-peer desktop control, RDP, SSH/SFTP, and file transfer. **Rust 2024**, **Tauri 2**, **React 19**, and the shared [**omni-ui**](https://github.com/VoidDel/omni-ui) design system. Current release is **v0.3.0**.

Part of the Omni desktop family with [OmniZip](https://github.com/VoidDel/OmniZip) and [Omni Download](https://github.com/VoidDel/OmniDownloadeManager). Signaling, STUN, and the signed `NetMap` live in [**OmniDesk-Server**](https://github.com/VoidDel/OmniDesk-Server). The account console is a separate tree; see [doc/09](doc/09-web-console-plan.md). Design notes are in Chinese under [doc/](doc/README.md).

The session wire is **bincode**, not Protobuf: `OD` magic, version byte, big-endian length, then the payload (`WIRE_MAGIC` / `WIRE_VERSION` in `omnidesk-proto`). This repository is the only home of `omnidesk-proto` and `omnidesk-crypto`; the server and console pin them by git revision, so push a change here first and then move their `rev`.

## Status

v0.2.0 is the desktop client and its session stack, not the v1.0 in [doc/08](doc/08-development-plan.md). Punch, E2EE, codecs, input, privacy controllers, RDP, SSH, and file transfer are in the crates. Two milestone gates are tests you can run; they do not cover every line of that plan.

**M0** (engineering checks, not a full lab):

- Userspace UDP punch trials, including the symmetric-NAT birthday budget. This is not a Docker or iptables NAT lab.
- Privacy engage and watchdog restore timing. Under `cfg(test)` the Windows capture curtain is not actually engaged.
- 4K `wgpu` present under 2 ms on a real GPU. Software adapters only have to stay under 50 ms.
- CI compiles `omnidesk-proto` and `omnidesk-crypto` for `aarch64-linux-android` and `aarch64-apple-ios`. That is not a mobile app. Cold start and tray RSS are not measured.

**M1** (`m1_1080p60_udp_session_roundtrip`): real X25519 + ChaCha20-Poly1305 handshake, chunked E2EE UDP, H.264, `decode_native` (the I420 path the renderer uploads), then key, pointer, and clipboard back. On a **release** build whose encoder is actually hardware, the median of encode + encrypted UDP + decode must be under **25 ms**. Debug builds and software encoders only have to stay usable. The sample does not include waiting for the next captured frame, presenting it, or a multi-hour soak.

```bash
cargo test -p omnidesk-net --lib punch
cargo test -p omnidesk-privacy --lib
cargo test -p omnidesk-desktop --lib m0_4k_present_under_2ms_on_real_gpu
cargo test --release -p omnidesk-core --lib m1_1080p60_udp_session_roundtrip -- --nocapture
```

The core tests also open 100 fresh loopback sessions and check bidirectional clipboard delivery. A separate test keeps one UDP session open for two seconds by default. It sends synthetic 4 KiB text messages at a target of 20 per second and checks ordering, content, and a minimum average of five deliveries per second. For a 24-hour transport run use the following command. It does not exercise capture, the OS clipboard, NAT, or rendering.

```bash
OMNIDESK_SOAK_SECONDS=86400 cargo test --release -p omnidesk-core --lib sustained_udp_session -- --nocapture
```

## Resuming a file transfer

On two updated desktop peers, choose **Retry** on a failed or cancelled transfer, or send the same file to the same folder again after reconnecting. QUIC uploads and downloads negotiate the first missing 256 KiB chunk. Keep the `.omnipart` and `.omnipart.digest` files together. A changed file digest or chunk layout starts a fresh transfer. Each chunk and the final file are verified with BLAKE3 before publication. Legacy peers can still transfer files but may resend all bytes. SSH/SFTP uses a separate transfer path.

To exercise a checkpoint beyond 4 GiB, run the following loopback test with space for a 10 GiB destination and a sparse source. It seeds a partial file locally, sends the remainder over QUIC and independently hashes the result.

```bash
OMNIDESK_TEST_10G=1 cargo test --release -p omnidesk-service --lib quic_resume_upload_sends_only_remaining_bytes -- --nocapture
```

## Features

- **Desktop and browser clients.** Windows, macOS, and Linux (X11 and Wayland) via Tauri. `apps/web` reaches a host through the server's WebSocket blind relay and decodes with WebCodecs. Direct browser connections (WebRTC) are not implemented.
- **Signed `NetMap`.** Ed25519 topology so signaling nodes can be added or drained without shipping a new client. `NodeScheduler` ranks nodes by RTT, jitter, loss, bandwidth, and load.
- **UDP punch and blind relay.** LAN, IPv6, UPnP/PCP, RFC 5780 cone punch, linear port prediction, and a birthday-paradox spray for random symmetric NAT. `PeerRelay` splices datagrams by a blinded `session_tag`. The relay sees ciphertext: X25519 + ChaCha20-Poly1305, with the host identity pinned by Ed25519.
- **Privacy desktop.** Screen blackout and local input lock on Windows, macOS, and Linux, with a disconnect watchdog and a local emergency exit.
- **Capture, codecs, and `VideoQoS`.** DXGI (GDI fallback) on Windows, CoreGraphics on macOS, and X11 on Linux. On Wayland, wlroots compositors are read with `grim`; GNOME and KDE go through the desktop portal, which asks once on that computer and needs the GStreamer packages `gstreamer1.0-tools`, `gstreamer1.0-pipewire`, and `gstreamer1.0-plugins-base`. H.264, H.265, AV1, and VP9, plus 4:4:4 text chroma. Windows uses a Media Foundation hardware encoder unless `OMNIDESK_WIN_MFT_HW=0`. Queuing delay drives frame rate and bitrate.
- **Unattended access.** Settings → Security installs a system service that keeps the host running without the app.
  - **Windows:** works before anyone logs in and shows the lock screen and UAC prompts. Files and shells still run as the logged-in user, and changing who may connect needs administrator rights.
  - **macOS and Linux:** the service belongs to the user who turned it on and shows only that user's desktop and the login screen. The login screen offers picture, mouse, and keyboard, but no files or terminals.
  - **Limits:** a login screen that runs on Wayland cannot be shown, and neither can a locked GNOME desktop on Wayland; X11 has no such limits. A Mac with FileVault has to be unlocked by hand after a restart.
  - **Status:** the macOS and Linux services compile and pass their unit tests but have not been tried on real machines yet.
- **RDP, SSH, and file transfer.** Direct or P2P-tunneled `ironrdp` and `russh` sessions, a host PTY, and chunked file transfer that yields when the desktop is busy (`BulkRateGovernor`) and can move bulk bytes on a separate UDP plane.
- **omni-ui shell.** Twelve built-in themes, Windows 11 Mica, macOS vibrancy, and catalogs for zh-CN, zh-TW, en-US, and ja-JP.

## Repository

```text
omnidesk/
├─ apps/
│  ├─ desktop/          # Tauri 2 + React 19
│  └─ web/              # Browser client (WebSocket relay + WebCodecs)
├─ packages/
│  └─ ui-shared/        # Shared React session, terminal, files, and wire codec
├─ crates/
│  ├─ omnidesk-proto/   # bincode frames, NetMap, session messages
│  ├─ omnidesk-crypto/  # Ed25519, X25519, ChaCha20-Poly1305, Argon2id, TOTP
│  ├─ omnidesk-net/     # NetMap, scheduler, punch, PeerRelay, E2EE UDP
│  ├─ omnidesk-media/   # Capture, codecs, VideoQoS, cursor
│  ├─ omnidesk-input/   # Key injection (Map / Translate / Legacy / Auto)
│  ├─ omnidesk-privacy/ # Privacy desktop controllers
│  ├─ omnidesk-fs/      # Chunked transfer and clipboard files
│  ├─ omnidesk-ssh/     # SSH/SFTP and host PTY
│  ├─ omnidesk-rdp/     # RDP bridge and port forwards
│  ├─ omnidesk-core/    # Controller engine (no UI), address book, LAN, WoL
│  ├─ omnidesk-service/ # Host runtime, system services and session agents
│  └─ omnidesk-ffi/     # C ABI sketches for a future mobile shell
├─ themes/builtin/      # 12 themes synced from omni-ui
├─ locales/             # zh-CN, en-US, zh-TW, ja-JP
├─ doc/                 # Architecture and the M0–M6 plan
└─ scripts/             # Theme sync, locale check, shared-crate hash check
```

## Development

- Rust **1.94+** (edition 2024, `rust-version` in the workspace)
- Node.js **22+** and pnpm **12** (the repo pins `pnpm@12.23.0`)
- Windows: MSVC build tools and the WebView2 runtime
- macOS: Xcode command-line tools
- Linux (Ubuntu/Debian), same set CI installs:

```bash
sudo apt-get install -y \
  libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev \
  libasound2-dev libx11-dev libxrandr-dev libxfixes-dev libxtst-dev \
  libvpx-dev cmake nasm
```

```bash
pnpm install
pnpm sync:omni-ui

cargo test --workspace
pnpm test

pnpm dev          # desktop
pnpm dev:web      # browser client
pnpm build:desktop
```

`pnpm check:locales` and `node scripts/check-shared-crates.mjs` match what CI runs. Clippy is `-D warnings`.

## Docs

| | |
|---|---|
| [doc/README.md](doc/README.md) | Index and requirement map |
| [01](doc/01-technical-evaluation.md) | Stack and architecture decisions |
| [02](doc/02-system-architecture.md) | Processes and layout |
| [03](doc/03-network-p2p-vip-relay.md) | NetMap, punch, VIP relay |
| [04](doc/04-media-capture-codec-privacy.md) | Capture, codecs, privacy desktop |
| [05](doc/05-rdp-ssh-file-transfer.md) | RDP, SSH, file transfer |
| [06](doc/06-ui-web-mobile-design.md) | UI, web, mobile FFI |
| [07](doc/07-missing-features-and-security.md) | Gaps and security model |
| [08](doc/08-development-plan.md) | M0–M6 plan and acceptance bars |
| [09](doc/09-web-console-plan.md) | Web console |
| [10](doc/10-gap-assessment.md) | Current status and gaps (checked against the code) |

Those documents describe the target. Where they disagree with this file or with a test, the test is what the tree actually checks.

## License

[MIT](./LICENSE)
