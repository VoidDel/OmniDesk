# OmniDesk Release Notes

## v0.3.0

局域网直连、文件传输与会话体验版本：没有控制台也能发现并连接局域网设备；被控端连接卡片可以看传输进度和聊天；会话工具栏重做，并收紧运动画面清晰度、滚轮手感和断线判定。

### 🌐 局域网发现与离线唤醒
- **无控制台局域网直连**：定向广播与 IPv6 组播发现，按网卡记录 MAC，经 UDP `36588` 直接连接；补齐对应防火墙规则。
- **离线设备与网络唤醒**：设备列表保留离线主机，并支持 Wake-on-LAN。

### 📁 文件传输与会话内粘贴
- **按目录投递、不覆盖**：上传落到被控端选定的文件夹，重名自动写成 `name (1).ext`；双击发送、窗格间拖拽、文件夹整树发送，以及从资源管理器拖入或 `Ctrl+V` 上传。
- **会话内粘贴文件**：拖到远程画面或在会话里 `Ctrl+V` 的文件会先传到被控端、放上它的剪贴板再粘贴，并显示进度。
- **下载不再堵住会话**：分块读取、BLAKE3 校验与断点续传放到会话循环之外；队列显示进度、速率、剩余时间和取消。
- **Windows 盘符浏览**：用 `GetLogicalDrives` 列盘，空光驱和离线网络盘不再把列举卡住；迟到的目录响应按 `request_id` 对上，不会刷错文件夹。
- **修复文件浏览器刷新循环**：每次渲染都重新列目录，导致点击被吞、上传停在 0%。

### 💬 被控端连接卡片与聊天
- **右上角连接卡片**：主控 ID、会话计时、局域网 / 直连 / 中继、已授权权限、实时传输，以及带未读角标的聊天；可收成胶囊或隐藏，新消息或新传输时再打开。
- **聊天真正双向**：被控端可以回复，不再自动回一条调试 ACK；主控发送不再拿着会话锁干等，发消息时画面不再卡住。
- **透明卡片不再套灰底**：窗口材质只作用于主窗口，卡片窗口不再被铺上灰色 Mica。

### 🎛️ 会话工具栏与窗口尺寸
- **固定 44px 工具栏**：连接卡片（设备、锁、信号、延迟）打开详情；显示 / 视图 / 画质 / 输入 / 工具收进菜单；音频、聊天、文件、终端、全屏和断开留在快捷按钮上。全屏时工具栏变成居中悬浮胶囊，画面贴边。
- **新窗口按主控屏幕适配**：取当前焦点窗口所在显示器的工作区，按设备像素 1:1 放入远端画面和工具栏，放不下时保持比例缩小并居中。
- **连接类型**：工具栏标出局域网 / 直连（绿）或中继（琥珀），菜单里写传输方式（例如「P2P 直连 · QUIC」）和对端或中继地址；中继升为直连后约 2 秒内更新。

### 🎞️ 画质与编解码
- **只协商双方都有硬件的编码**：被控端公布硬件编码器，主控在双方都能硬件编解码的集合里选取；`TileLz4` 仍是没有 GPU 时的退路。
- **运动中不再被码率控制器误伤**：编码耗时不再当成网络拥塞。按 300ms 窗口的中位数、80 / 180ms 阈值调节，较大的目标码率在 300ms 内下发，而不是每 2 秒一次。
- **少重建、少关键帧**：软件编码器只在目标码率漂移到 1.5 倍（AV1 为 2.2 倍）时才重建；周期关键帧去掉，硬件 GOP 从 240 帧放到 3600 帧，丢包后仍由主控请求关键帧。默认帧率上限回到 Balanced 的 60，不再自行爬到 144。
- **Windows 1:1 不再被二次采样**：WebGL 画布按设备像素尺寸绘制，缩小用面积滤波；125% / 150% 缩放下 1:1 画面不再被 CSS 取整重新采样。截图仍是远端分辨率。
- **`rav1e` 强制关键帧当帧输出**：低延迟模式下编码器仍会压住约 4 帧才放关键帧，静止画面时永远等不到。流已经开始后再要关键帧改为重启上下文，同一次调用就返回这一帧的关键帧。
- **无信号占位**：采集失败时显示深色「无信号」卡片（划掉的显示器和三个跳动的点），按显示器原生尺寸只发一帧关键帧，之后只在圆点变化时发小帧。
- **硬件编码失败可恢复**：短暂失败按 2 秒起指数退避、最多 5 次后重新启用，并强制一帧关键帧；从未成功过的设备继续走软件编码。
- **硬解少一次拷贝**：Windows MFT 解码后直接读连续缓冲，1080p 解码 p50 大约低 17%。
- **多个会话共用一个 `wgpu` 设备**：避免无独显机器上多个 WARP 设备同时工作，在 `d3d10warp.dll` 里崩溃。

### 🖱️ 滚轮
- **方向**：网页滚轮向下为正。Windows 与 X11 被控端此前把这个值当成向上，现已取反；横向滚轮不再误触发纵向滚动。
- **触控板**：像素累计，每 100px 发送一格；一次手势的第一下仍然滚动，慢速鼠标滚轮不受影响。停顿 250ms 或换方向另起一次手势。

### 🔗 断线、打洞与注册
- **心跳**：QUIC keepalive 2 秒，对端 10 秒无心跳判掉线。被控端用户结束会话时立刻发送 `SessionClose` 并带上 `HOST_DISCONNECTED`。主控区分「对方已断开」和「网络中断」，不再对着冻结画面无限重试。
- **打洞速率**：令牌桶补上 Windows 粗定时器多睡掉的时间，喷洒从约 58 pkt/s 回到 120 pkt/s 上限附近。L0–L3 按 25ms 起翻倍重发，L4 生日端口填在间隙里。回环上 EIM 对随机对称 NAT 从 3/12 提高到 11–12/12，打洞测试从约 31 秒降到 5–7 秒。
- **NetMap 修订号**：账户地图和公共地图的修订计数不同，不再把更新的签名地图误判成回滚；被控端不再卡在反复注册。
- **Windows 定时器**：高精度定时器集中在一处打开，并退出 Windows 11 对无窗口服务的电源节流（该节流会忽略 `timeBeginPeriod`）。

### 🌍 界面
- **首页连接**：主操作改为带文字的「连接」，RDP / SSH 收成次要图标按钮。
- **完整本地化**：约 340 条硬编码中文进入 `en-US`、`zh-CN`、`zh-TW`、`ja-JP`，并修正会直接显示出 key 名的文案。

## v0.2.8

YUV444「文字清晰」硬件通路、运动后 P 帧锐度，以及 QUIC 鉴权失败时回退 TCP。

### 🎞️ 文字清晰与 P 帧锐度
- **YUV444**：AVX2 单趟 `BGRX` / `RGBA` 转换，GPU 硬件 `OD44` 与 2K/4K 并行双路 1x `OD42`，AV1 `Cs444` 快速路径，以及只取亮度的 D3D11VA 解码。
- **运动后保持锐度**：按分辨率限制广域网 / 中继码率上限；H.264 High + CABAC，`QUALITY_VS_SPEED = 60`；运动停下后的 P 帧单独处理；非 1:1 时在 DX12 上做自适应 CAS 锐化。

### 🔗 QUIC 鉴权
- 关闭连接前先刷出最终 `AuthResult`，鉴权完成后再升级直连；连接丢失时回退 TCP WebSocket。

## v0.2.7

全面重构 Windows DXGI 桌面脏区增量合成算法（`MoveRects + DirtyRects`）、全像素 AVX2 静态帧检测、`TileLz4 / IronRDP` 局部脏块上传与跨公网流水线 `VideoFrame.seq` 严格帧序号乱序重排自愈机制，彻底解决远程桌面（尤其 Windows RDP 虚拟显示会话及高延迟公网链路）拖动窗口时的阶梯状黑框残影、切片撕裂与参考帧污染问题。

### 🧩 桌面脏区增量合成与增量帧传输优化
- **Windows DXGI `GetFrameMoveRects + GetFrameDirtyRects` 增量合成与首帧种子化**：
  - 修复 Windows 远程桌面虚拟显示适配器（`rdpudd`）多缓冲环形表面上整帧 `CopyResource` 拷入未重绘黑条与历史残影的问题；打开采集时即完整保留首帧（Frame #0）种子化 `gpu_bgra_tex`，后续帧严格遵循 DXGI 规范先经惰性缓冲纹理执行 `GetFrameMoveRects` 等距裁剪平移，再按 `GetFrameDirtyRects` 局部覆写；
  - `readback_gpu_to_bgrx` 升级为脏包围盒按需局部 Staging 回读（脏区 `< 60%` 时仅拷贝脏矩形行区间），4K 局部交互下 PCIe 回读带宽降低 5–20 倍。
- **100% 全像素 AVX2 RGB 掩码帧指纹**：
  - 修复 GDI 采集路径固定 `64B` 抽样步长在 16 倍数宽度（1920 / 2560 / 3840）屏幕上漏检 87.5% 垂直列的问题，升级为 AVX2 四路并行 + 标量兜底的全像素 RGB 掩码（`0x00FF_FFFF`）指纹（1080p 仅 ~0.2ms），消除 1px 细边框/光标残影漏刷与 `BGRX` 未定义 Alpha 字节伪脏帧。
- **`TileLz4` 脏块哈希消噪与 `IronRDP` 增量纹理上传**：
  - `TileDeltaEncoder` 改为 `Option<u64>` 显式初始化状态并屏蔽 `BGRX` 第 4 字节噪声；`IronRDP` 会话在脏区 `< 50%` 时改为按脏矩形提取 `DirtyTiles` 增量上传 GPU，避免 4K 下每帧全量克隆上传 33MB 帧缓冲。
- **跨公网流水线 `VideoFrame.seq` 严格连续性校验与 4 槽乱序重排自愈**：
  - 被控端保持 `frame_seq` 会话内严格单调递增，0 字节静态保活帧不再虚增序号；
  - 主控端新增 `VideoSeqTracker`（4 槽乱序重排缓冲 + RTT 自适应 `25~65 ms` NACK 等待窗口，向下兼容 `v0.2.5/v0.2.6` 被控端），自动将 NACK 晚到的 P 帧/脏块按序拼接解码、静默丢弃重复旧包，并在发生真实参考帧丢包时立即重置参考链请求 IDR 关键帧（不误触发编码格式降级）。

## v0.2.6

深度重构 AV1 软硬件编解码与 `wgpu` 低延迟呈现管线的性能跃升版本：引入多核 `rav1d`（`dav1d` 纯 Rust 移植 + AVX2/AVX-512/NEON 汇编加速）实现 1080p 软件解码 **80 倍提速**，修复 Windows 异步硬件 AV1 MFT 每帧误冲刷参考帧池问题，打通 D3D11VA `NV12 -> wgpu` 零拆分直通，并消除静止关键帧风暴与渲染泵双重休眠。

### ⚡ AV1 全链路软硬编解码与 `wgpu` 呈现性能跃升
- **多核 `rav1d` 软件 AV1 解码器 + 全平台汇编加速（1080p 解码提速 ~80 倍）**：
  - 替换单线程标量 `RGBA8` 输出的 `zvidlib-av1-decoder` 为多核 Tile 并行 `rav1d`（VideoLAN `dav1d` 纯 Rust 移植，`BSD-2-Clause`，`max_frame_delay = 1` 零帧缓冲），直接输出平面 `I420` 交由 `wgpu` 着色器上屏（纹理上传带宽缩减 **2.67 倍**）；
  - 在 ARM64（Apple Silicon / Linux ARM64 NEON）、Linux x64 及全平台 Release 构建（`x86-asm` NASM AVX2/AVX-512）启用 `rav1d` + `rav1e` 汇编算子，1080p 软件 AV1 解码耗时从 `103 ~ 152 ms` 骤降至 **`1.7 ~ 1.8 ms`**（**550+ FPS**）。
- **修复 Windows 异步硬件 AV1 MFT 每帧误 `DRAIN` 与极速低延迟调优**：
  - 修复异步硬件 MFT 在 `METransformNeedInput` 早于 `METransformHaveOutput` 到达时误发 `MFT_MESSAGE_COMMAND_DRAIN` + `START_OF_STREAM` 导致每帧清空 AV1 参考帧池（DPB）的严重瓶颈，完整保留 GOP 帧间预测（1080p 稳态 P 帧收敛至百字节级）；
  - 补齐 `CODECAPI_AVEncCommonQualityVsSpeed = 0`（NVENC P1 / AMF Speed / QSV TU7 极速预设）、`LowDelayVBR` 及 `15–144 FPS` 动态真实帧率同步，并将首帧建链自检替换为 `< 1 µs` OBU 结构校验；实测 4K（`3840×2160`）实时 DXGI 零拷贝 + 硬件 AV1 首帧冷启动仅 **`79 ms`**（比 H.264 快 6 倍），稳态采集+硬编 **`5.5 ~ 6.0 ms`**（**166+ FPS**）。
- **Windows D3D11VA `NV12 -> wgpu` 零拆分直通**：
  - 新增 `MftHardwareDecoder::decode_nv12`，直接从 D3D11VA `DXGI_FORMAT_NV12` 表面按行连续 `memcpy` 提取 `Nv12Frame` 直传 `wgpu`（`R8Unorm` + `Rg8Unorm`），彻底消除每帧 CPU 逐字节 `NV12 -> I420` UV 拆分与 3 次预清零内存分配（1080p 硬解 **`2.3 ~ 2.5 ms`**，4K 硬解 **`6.0 ~ 7.1 ms`**）。
- **纯软 `rav1e` 桌面低延迟调优**：
  - 显式切换 `Tune::Psnr`（避免默认 `Tune::Psychovisual` 强制关闭变换域失真估计并在每块执行标量 CDEF 像素域失真计算），关闭 `Segmentation` 与 `enable_inter_tx_split`，放宽动态码率免重建滞回阈值，1080p 纯 CPU 稳态编码降至 **`21.9 ~ 24.4 ms`**（**41–45 FPS**，快于纯软 OpenH264 / VP9 2.4 倍以上），并将无硬编主机纯软 AV1 上限收敛至 `1920×1200`。
- **消除 `VideoQoS` 250ms 关键帧风暴与 `wgpu` 渲染泵双重休眠**：
  - `VideoQoS` 仅在发生过真实拥塞降码率后才请求静止画质刷新关键帧，消除正常操作停顿 250ms 触发的周期性 IDR 尖峰与流水线退化；
  - `wgpu` 优先启用 `PresentMode::Mailbox` 低延迟无撕裂翻转，移除客户端渲染泵在网络信用窗口之外叠加的 `15.6 ms` 额外休眠。

## v0.2.5

修复 Windows `wgpu (Dx12)` DirectComposition 远程桌面黑屏问题，并全面焕新全平台极简品牌图标与 Windows 高分屏多级 DPI 图标清晰度。

### 🪟 Windows `wgpu (Dx12)` DirectComposition 渲染与透明合成修复
- **补齐 DX12 交换链绑定后的 `IDCompositionDevice::Commit()` 提交**：修复 `wgpu::Surface::configure`（含首次建链、视口尺寸变更与 `SurfaceError::Lost / Outdated` 重建）调用 `IDCompositionVisual::SetContent` 后未触发 `IDCompositionDevice::Commit()` 导致 DWM 始终呈现空视觉节点的黑屏缺陷。
- **按 `HWND` 复用的 DirectComposition 目标槽位管理**：新增 `HwndDcompSlot` 注册表与 `Drop` 自动解绑机制，支持同一窗口反复断开重连而不会触发 `DCOMPOSITION_ERROR_WINDOW_ALREADY_COMPOSED`。
- **打通独立会话窗口与主窗口内嵌会话的透明挖空链路**：统一开启 Windows 独立远程控制窗口 `.transparent(true)` 与 `Color(0, 0, 0, 0)` 透明合成底色，并为 `data-wgpu-session="true"` 补齐主窗口 `.maincol` / `.content` 透明穿透（保留标题栏与状态栏主题底色）。

### 🎨 全平台品牌图标焕新与 Windows HiDPI 清晰度优化
- **全套极简远程桌面图标升级**：全面替换桌面端（Windows `.ico` / AppX、macOS `.icns`、Linux PNG）、Web 端及移动端（Android / iOS）应用图标为新版极简矢量风格，并将画布占比扩大至 `992 / 1024`（96.9%），解决小尺寸下图标偏小问题。
- **修复 Windows 任务栏、标题栏与系统托盘图标模糊**：重构 10 层全 DPI 帧（`16/20/24/32/40/48/64/96/128/256`）`icon.ico` 并固定 `256×256` 为首帧（解决 `tauri-codegen` 默认读取第 0 帧 `16×16` 放大导致模糊的问题）；新增 Win32 Per-Monitor DPI 精确选帧（`GetDpiForWindow` + `GetSystemMetricsForDpi` + `WM_SETICON` 及 `SM_CXSMICON` 托盘图标加载）。

## v0.2.4

全栈 QUIC 传输与五级 UDP 打洞升级、多节点智能调度及跨平台硬件编解码 / `wgpu` 渲染画质闭环版本。

### 🌐 全栈 QUIC 双平面与五级 UDP 打洞引擎
- **全栈 `quinn` QUIC 双平面传输**：迁移至基于 QUIC 加密流/数据报的实时控制面与批量文件传输面，支持多路复用隧道与链路平滑迁移。
- **L0–L4 五级 UDP 打洞与 800ms 竞速切换**：
  - 解除硬编码 `0.0.0.0:0` 限制，打通双栈 IPv6 与纯 Rust IGD/UPnP + PCP/NAT-PMP 端口映射及租期续约；
  - 支持双节点三端点 RFC 5780 精确 NAT 画像与 `ConnectionMode` 四档模式（`Auto` / `ForceDirect` / `PeerRelay` / `ForceRelay`）；
  - L4 生日悖论对称穿透（256 临时 UDP Socket 并发碰撞 + `<= 120 pkt/s` 令牌桶限速保护），`Auto` 模式下 800ms 并发竞速后秒开中继同时后台持续探测穿透；
  - **Make-Before-Break 无感切回 P2P**：打洞验证命中后通过 QUIC 路径迁移在 `< 50 ms` 内热切换回直连并自动释放中继槽位。
- **多节点 4D 角色调度与流式文件 I/O**：按 RTT、丢包、负载与地理角色四维综合优选信号/中继节点，文件分块与 BLAKE3 校验全链路流式化。

### 🎞️ macOS VideoToolbox 硬件编解码、`wgpu` 渲染与画质同步
- **macOS Apple VideoToolbox 硬编硬解**：新增原生 `VideoToolbox` FFI 实现实时低延迟 H.264 / H.265 编码及原生 `NV12` 解码输出，提供 `--probe-hwcodec` 启动探测与 `get_hardware_accel_report` 运行时偏好协商。
- **`wgpu` 着色器增强与 Windows DirectComposition 同窗合成**：
  - WGSL 着色器原生支持 `NV12`（`Rg8Unorm` 平面，BT.601 / BT.709）、SMPTE ST.2084 HDR PQ → ACES Filmic 色调映射与 16-tap Catmull-Rom 双三次锐化缩放；
  - 为 Windows 引入 `WindowsDcompHost`（`CompositionVisual`、`topmost = false` 置于透明 WebView2 HUD 下层，异常驱动保留 WebGL2 自动回退），解除全平台 `spawn_wgpu_render_pump` 平台屏蔽。
- **15–144 FPS 画质档位与单调时钟音画同步**：新增 `Ultra` / `Balanced` / `LowLatency` / `Custom`（`15–144 FPS` / `0.5–100 Mbps`）控制、`AvSyncClock` / `AvSyncTracker` 单调 `pts_us` 音画对齐，以及 500ms 防抖「自动适配窗口」分辨率开关与 macOS `CGDisplaySetDisplayMode` 分辨率切换及退出自动还原。

### 🖱️ macOS 与 Linux 输入精准度修复
- **macOS Retina 逻辑点与多屏坐标映射**：改用 `CGDisplayBounds` 逻辑坐标系处理 Retina 倍率与副屏原点偏移，补齐 `set_monitor_origin`、`*_MOUSE_DRAGGED` 拖拽事件及 `CGEventSetFlags` 修饰键透传。
- **Linux `Translate` / Keysym 输入回退**：为 `LinuxUinputSink` 与 `X11InputSink` 补齐 `scancode == 0` 时基于 `keysym` / `text` 的 `evdev` 键值及自动 `Shift` 组合映射。

## v0.2.3

专项打通 AV1 显存零拷贝 GPU 硬件编解码与多核极速软编管线的性能升级版本。

### ⚡ AV1 全链路硬件加速与软编调优
- **Windows D3D11 VRAM 零拷贝 + GPU 硬件 AV1 编码（NVENC / AMF / QSV）**：
  - 打通 `CodecFormat::Av1` 的 DXGI 显存零拷贝通道（`VideoProcessorBlt` → `MFCreateDXGISurfaceBuffer` 直喂 `MFVideoFormat_AV1` 硬件编码器）及 `ICodecAPI` 免重建原地动态调码率；实测 1080p 硬件 AV1 编码耗时从 `286 ~ 1,185 ms` 降至 **`3.5 ms`**（**275+ FPS**），4K（`3840×2160`）实时零拷贝采集+硬编仅需 **`6.0 ~ 6.8 ms`**（**155+ FPS**）；
  - 新增混合双显卡（如核显采集 + 独显 NVENC AV1）单次探测锁存机制，自动切换单趟 AVX2 `BGRX → NV12` 直喂独显硬件编码器，避免逐帧跨显卡探测开销；
  - 新增 AV1 Low-Overhead OBU 比特流扫描与 `OBU_SEQUENCE_HEADER` 自动缓存补齐，保障硬件强制关键帧在 Windows 硬解、Linux/macOS 纯软解及浏览器 WebCodecs 间 100% 互通。
- **D3D11VA 硬件 AV1 解码直出平面 `I420`**：
  - Windows 主控端默认启用 Media Foundation D3D11VA 硬件 AV1 解码并直接输出平面 `I420` 交由 WebGL2 着色器上屏，1080p AV1 解码耗时从软解 `103 ~ 152 ms` 降至 **`3.0 ~ 3.2 ms`**（提速 **35x+**），4K AV1 硬解仅需 **`8.0 ms`**（**120+ FPS**），单帧 IPC 传输体积缩减 **2.67 倍**。
- **纯软件 `rav1e` 多 Tile 零前瞻调优与 AVX2 `I420` 直写**：
  - 新增 AVX2 向量化平面 `I420` 色度转换与零中间分配直写接口（`bgrx_to_i420_planes` / `rgba_to_i420_planes`），单趟直接写入 `rav1e::Frame` 平面内存；
  - 将 `rav1e` 前瞻帧从默认 `10` 帧收敛至 `1` 帧（消除首帧 11 倍重复编码与 333 ms 队列延迟），关闭 `CDEF` / `LRF` / 场景切换检测，按 CPU 核心数自动划分最多 `16` 个并行 Tiles 复用全局线程池，并加入 `<35%` 动态码率免重建容差与 4K 无硬编自动回退 H.264 保护（1080p 纯 CPU 关键帧提速 **10x**、P 帧提速 **5x**）。

## v0.2.2

对标一线远控软件的三阶段全链路性能跃升版本，深度重构 D3D11 显存零拷贝采集与硬件编解码、E2EE 选择性分片 NACK 重传及零阻塞操控渲染管线。

### ⚡ 显存零拷贝采集与 GPU 硬件编解码
- **Windows D3D11 VRAM 零拷贝采集编码管线**：`DxgiDuplicator` 捕获的桌面纹理全程驻留 GPU 显存，经 `ID3D11VideoContext::VideoProcessorBlt` 在显存内完成 `BGRA → NV12` 转换（4 槽环形纹理缓冲）并由 `IMFDXGIDeviceManager` + `MFCreateDXGISurfaceBuffer` 直喂 GPU 硬件编码器，消除 CPU 像素回读与色彩转换开销；实测 4K（`3840×2160`）实时采集+硬编仅需 `6.7 ms`（H.264，**140+ FPS**）与 `8.8 ms`（H.265，**110+ FPS**）。
- **D3D11VA 硬件解码直出平面 `I420`**：Windows 主控端默认启用 Media Foundation D3D11VA GPU 硬件解码（同时覆盖 H.265/HEVC 与 H.264）并直接输出平面 `I420` 交由 WebGL2 着色器渲染，1080p HEVC 解码耗时从软解 `23.5 ~ 32.0 ms` 降至 **`2.0 ~ 2.5 ms`**（提速 **12x+**），4K HEVC 解码仅需 **`7.0 ~ 8.1 ms`**。
- **零重建动态调码率（`ICodecAPI` 原地更新）**：网络拥塞控制动态调节目标码率时通过 `CODECAPI_AVEncCommonMeanBitRate` 原地热更新，消除重建 MFT 编码会话造成的约 `1.3 s` 画面冻结与 IDR 流量尖峰。
- **单趟 AVX2 向量化色彩转换与零拷贝内存池**：CPU 回退路径新增单趟 AVX2 `BGRX/RGBA → NV12`（亮度与 2×2 UV 色度同步向量化，1080p 耗时降至 **`0.40 ms`**，提速 **50x**），复用 `NV12` 编码缓冲池。
- **独立采集编码 OS 线程与静止画面 0 字节保活帧**：被控端屏幕采集与编码迁移至独立高优先级系统线程 `omnidesk-host-video`，与 Tokio 网络收发彻底解耦；DXGI 桌面无变化时发送 0 字节 `unchanged` 帧，静止桌面带宽与编码负载趋近于零。

### 🛡️ 传输抗丢包：FEC + 选择性分片 NACK 重传
- **E2EE 选择性分片 NACK 重传**：在 10% 交错 XOR FEC 基础上，新增端到端加密的按分片精确补包机制（`NACK_CHUNK_IDX = 0xFFFF` 控制帧 + 16 帧 / 4 MiB 发送侧加密分片环形缓存 `SentChunkRing`）：
  - **乱序安全早触发 NACK**：后续分片超前缺口 ≥ 4 片时立即精准请求重传缺失分片；
  - **尾包超时兜底 NACK**：帧重组停滞 `20 ms` 自动补齐尾部丢失分片，每分片限重传 2 次，大幅减少跨公网连续突发丢包导致的关键帧整帧作废与卡顿，且与 `v0.2.0`/`v0.2.1` 节点双向兼容。

### 🎯 零阻塞操控与 VSync 渲染管线
- **零锁即时输入派发（`0.00 ms` 阻塞）**：主控端鼠标移动、点击、滚轮、键盘、剪贴板与白板指令剥离会话互斥锁，通过独立控制通道即时加密发出；会话后台循环采用 `tokio::select! { biased; ... }` 优先消费操控队列并自动合并积压的绝对坐标 `PointerMove`，消除弱网等帧期间的鼠标粘滞感。
- **125 Hz 跟手指针与点击前精确坐标对齐**：前端指针采样提升至 `125 Hz`（含尾部静止定时刷新），并在 `onPointerDown` / `onPointerUp` 点击前强制同步精确落点坐标。
- **单次分配二进制 IPC 与 WebGL2 `requestAnimationFrame` 渲染**：`poll_session_frame_binary` 将平面 `Y/U/V` 直接打包进单块 IPC 传输缓冲（省去每帧 3.1 MB ~ 12.4 MB 中间拷贝），`WebGlCanvasRenderer` 剥离 4K `33.2 MB` 冗余 `RGBA8` 纹理分配并对齐浏览器 VSync 逐帧流畅上屏。

## v0.2.1

聚焦跨公网 / 中继远控的画面稳定性、帧率与会话生命周期可靠性的修复版本。

### 🚀 传输与画质
- **分片纠错冗余（FEC）**：多分片视频帧每 10 个数据分片附带 1 个交错 XOR 校验分片（约 10% 冗余），每组可无损恢复 1 个丢失分片，连续突发丢包被交错分散到不同组；TCP 中继自动跳过，旧版对端自动忽略校验分片（向下兼容）。
- **中继 / 公网起始码率下调**：被控端与主控端在中继、公网路径上以 1.5 Mbps 起步（中继上限 4 Mbps、公网直连上限 8 Mbps），关键帧体积降至原来约 1/3；局域网保持原画质。
- **按额度连续拉流**：在途帧请求数按「RTT ÷ 帧间隔 + 1」动态调整（最多 8 帧），出现排队即自动收缩，海外中继 200 ms 下不再被限制在约 15 fps。
- **分片发送节奏控制**：空转等待改为令牌桶 + 休眠，桌面端与被控端服务启动时启用 1 ms 系统定时器精度，消除发送关键帧时的 CPU 空转。

### 🔗 连接与会话
- 信令/打洞/中继/握手/鉴权任一阶段 UDP 失败时自动回退 TCP WebSocket 中继；识别 Mihomo/Clash TUN（`198.18.0.0/15`）路由并直接走 TCP，节点并发测速。
- 被控端会话中保持注册；仅同一主控设备重连可接管会话，其他设备收到「对方正在被其他设备远程控制」提示。
- 主控关窗即通知被控端结束会话；被控端 30 秒无消息自动断开；主控收到断开或 20 秒无响应时停止重试并提示「连接已断开」；`PEER_OFFLINE` 自动重试一次。
- 首次连接检测到 TUN 代理时提示为 OmniDesk 进程添加 `DIRECT` 规则以启用公网直连。

### 🎞️ 编解码
- Windows 硬件编码通过 `ICodecAPI` 强制输出真 IDR，并为每个 H.264 关键帧补齐 `SPS/PPS`，修复 `OpenH264 Native:16`。
- 编码切换不再被旧帧误触发回退；对方无法实时输出所选编码（如无 GPU H.265）时自动切回 H.264；软件 H.265 仅用于小分辨率。
- 解码失败按 H.264 重置 → H.265 → VP9 → TileLz4 逐级恢复，关键帧请求节流。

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
