//! Native Rust `wgpu` GPU video compositor for OmniDesk desktop remote sessions.
//!
//! Implements Architecture Plan C (`doc/01-technical-evaluation.md` & `doc/02-system-architecture.md` §3):
//! - Binds a hardware `wgpu::Surface<'static>` (DX12 / Metal / Vulkan / GLES) directly to the native
//!   Tauri `WebviewWindow` handle underneath the transparent React/omni-ui HUD overlay.
//! - Uploads either **Planar I420 (`Y` / `U` / `V` `R8Unorm` textures)** directly from H.264/VP9 decoders
//!   (running ITU-R BT.601 / BT.709 YUV->RGB conversion in a WGSL fragment shader with zero CPU conversion),
//!   **full RGBA8 frames** (H.265 / AV1 / Loopback), or **incremental dirty RGBA tiles** (`TileLz4` via
//!   `queue.write_texture` sub-region uploads).
//! - Applies physical-pixel viewport + scissor clipping (`ViewportRect`) synced from React `#remote-viewport`
//!   so video renders strictly inside the stage cutout while HUD toolbars and drawers composite cleanly above.
//! - Supports GPU-to-PNG offscreen readback for lossless screenshots without `<canvas>` or Base64 IPC.

use image::codecs::png::PngEncoder;
use image::{ExtendedColorType, ImageEncoder};
use omnidesk_media::yuv::Nv12Frame;
use omnidesk_media::{DecodedVideoOutput, I420Frame, I444Frame};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak, mpsc};
use tauri::{AppHandle, WebviewWindow};

const MODE_RGBA: u32 = 0;
const MODE_I420_BT601: u32 = 1;
const MODE_I420_BT709: u32 = 2;
const MODE_NV12_BT601: u32 = 3;
const MODE_NV12_BT709: u32 = 4;
const MODE_HDR_PQ: u32 = 5;

const REMOTE_DESKTOP_WGSL: &str = r#"
struct Uniforms {
    mode: u32,
    output_is_srgb: u32,
    uv_max_x: f32,
    uv_max_y: f32,
    sharp_scaling: u32,
    tex_width: f32,
    tex_height: f32,
    cas_strength: f32,
};

@group(0) @binding(0) var<uniform> u_cfg: Uniforms;
@group(0) @binding(1) var s_linear: sampler;
@group(0) @binding(2) var t_rgba: texture_2d<f32>;
@group(0) @binding(3) var t_y: texture_2d<f32>;
@group(0) @binding(4) var t_u: texture_2d<f32>;
@group(0) @binding(5) var t_v: texture_2d<f32>;
@group(0) @binding(6) var t_nv12_uv: texture_2d<f32>;

struct VsOut {
    @builtin(position) pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

@vertex
fn vs_main(@builtin(vertex_index) vid: u32) -> VsOut {
    // Fullscreen triangle covering [-1, 1] NDC with top-left UV origin (0, 0).
    let x = f32((vid << 1u) & 2u);
    let y = f32(vid & 2u);
    var out: VsOut;
    out.pos = vec4<f32>(x * 2.0 - 1.0, 1.0 - y * 2.0, 0.0, 1.0);
    out.uv = vec2<f32>(x * u_cfg.uv_max_x, y * u_cfg.uv_max_y);
    return out;
}

fn srgb_channel_to_linear(c: f32) -> f32 {
    if (c <= 0.04045) {
        return c / 12.92;
    }
    return pow((c + 0.055) / 1.055, 2.4);
}

fn linear_channel_to_srgb(c: f32) -> f32 {
    let clamped = max(0.0, c);
    if (clamped <= 0.0031308) {
        return clamped * 12.92;
    }
    return 1.055 * pow(clamped, 1.0 / 2.4) - 0.055;
}

fn srgb_to_linear(rgb: vec3<f32>) -> vec3<f32> {
    return vec3<f32>(
        srgb_channel_to_linear(rgb.r),
        srgb_channel_to_linear(rgb.g),
        srgb_channel_to_linear(rgb.b),
    );
}

fn linear_to_srgb(rgb: vec3<f32>) -> vec3<f32> {
    return vec3<f32>(
        linear_channel_to_srgb(rgb.r),
        linear_channel_to_srgb(rgb.g),
        linear_channel_to_srgb(rgb.b),
    );
}

// SMPTE ST.2084 PQ EOTF -> linear [0, 10] normalized HDR luminance -> ACES filmic tone map -> sRGB.
fn pq_to_linear_channel(v: f32) -> f32 {
    let m1 = 2610.0 / 16384.0;
    let m2 = (2523.0 / 4096.0) * 128.0;
    let c1 = 3424.0 / 4096.0;
    let c2 = (2413.0 / 4096.0) * 32.0;
    let c3 = (2392.0 / 4096.0) * 32.0;
    let p = pow(clamp(v, 0.0, 1.0), 1.0 / m2);
    let num = max(p - c1, 0.0);
    let den = max(c2 - c3 * p, 1e-6);
    // 10000 nits peak scaled to ~80 nits SDR paper white (~125x normalized).
    return pow(num / den, 1.0 / m1) * 100.0;
}

fn aces_filmic_tonemap(x: vec3<f32>) -> vec3<f32> {
    let a = 2.51;
    let b = 0.03;
    let c = 2.43;
    let d = 0.59;
    let e = 0.14;
    return clamp((x * (a * x + b)) / (x * (c * x + d) + e), vec3<f32>(0.0), vec3<f32>(1.0));
}

fn catmull_rom_weights(f: vec2<f32>) -> mat4x2<f32> {
    let f2 = f * f;
    let f3 = f2 * f;
    let w0 = -0.5 * f + f2 - 0.5 * f3;
    let w1 = 1.0 - 2.5 * f2 + 1.5 * f3;
    let w2 = 0.5 * f + 2.0 * f2 - 1.5 * f3;
    let w3 = -0.5 * f2 + 0.5 * f3;
    return mat4x2<f32>(w0, w1, w2, w3);
}

fn sample_bicubic_rgba(tex: texture_2d<f32>, uv: vec2<f32>, dims: vec2<f32>) -> vec3<f32> {
    let texel = uv * dims - 0.5;
    let i = floor(texel);
    let f = texel - i;
    let inv = 1.0 / max(dims, vec2<f32>(1.0));
    let wx_wy = catmull_rom_weights(f);
    var acc = vec3<f32>(0.0);
    for (var dy: i32 = -1; dy <= 2; dy = dy + 1) {
        let wy = wx_wy[u32(dy + 1)].y;
        let py = (i.y + f32(dy) + 0.5) * inv.y;
        for (var dx: i32 = -1; dx <= 2; dx = dx + 1) {
            let wx = wx_wy[u32(dx + 1)].x;
            let px = (i.x + f32(dx) + 0.5) * inv.x;
            let c = textureSampleLevel(tex, s_linear, vec2<f32>(px, py), 0.0).rgb;
            acc = acc + c * (wx * wy);
        }
    }
    return clamp(acc, vec3<f32>(0.0), vec3<f32>(1.0));
}

fn sample_bicubic_r(tex: texture_2d<f32>, uv: vec2<f32>, dims: vec2<f32>) -> f32 {
    let texel = uv * dims - 0.5;
    let i = floor(texel);
    let f = texel - i;
    let inv = 1.0 / max(dims, vec2<f32>(1.0));
    let wx_wy = catmull_rom_weights(f);
    var acc: f32 = 0.0;
    for (var dy: i32 = -1; dy <= 2; dy = dy + 1) {
        let wy = wx_wy[u32(dy + 1)].y;
        let py = (i.y + f32(dy) + 0.5) * inv.y;
        for (var dx: i32 = -1; dx <= 2; dx = dx + 1) {
            let wx = wx_wy[u32(dx + 1)].x;
            let px = (i.x + f32(dx) + 0.5) * inv.x;
            let s = textureSampleLevel(tex, s_linear, vec2<f32>(px, py), 0.0).r;
            acc = acc + s * (wx * wy);
        }
    }
    return clamp(acc, 0.0, 1.0);
}

fn sample_cas_r(
    tex: texture_2d<f32>,
    uv: vec2<f32>,
    dims: vec2<f32>,
    sharpness: f32,
) -> f32 {
    let inv = 1.0 / max(dims, vec2<f32>(1.0));
    let e = textureSampleLevel(tex, s_linear, uv, 0.0).r;
    let b = textureSampleLevel(tex, s_linear, uv + vec2<f32>(0.0, -inv.y), 0.0).r;
    let d = textureSampleLevel(tex, s_linear, uv + vec2<f32>(-inv.x, 0.0), 0.0).r;
    let f = textureSampleLevel(tex, s_linear, uv + vec2<f32>(inv.x, 0.0), 0.0).r;
    let h = textureSampleLevel(tex, s_linear, uv + vec2<f32>(0.0, inv.y), 0.0).r;
    let mn = min(e, min(min(b, d), min(f, h)));
    let mx = max(e, max(max(b, d), max(f, h)));
    let amp = sqrt(clamp(min(mn, 1.0 - mx) / max(mx, 1e-4), 0.0, 1.0));
    let w = amp * mix(-0.125, -0.20, clamp(sharpness, 0.0, 1.0));
    return clamp((e + (b + d + f + h) * w) / (1.0 + 4.0 * w), 0.0, 1.0);
}

fn sample_cas_rgba(
    tex: texture_2d<f32>,
    uv: vec2<f32>,
    dims: vec2<f32>,
    sharpness: f32,
) -> vec3<f32> {
    let inv = 1.0 / max(dims, vec2<f32>(1.0));
    let e = textureSampleLevel(tex, s_linear, uv, 0.0).rgb;
    let b = textureSampleLevel(tex, s_linear, uv + vec2<f32>(0.0, -inv.y), 0.0).rgb;
    let d = textureSampleLevel(tex, s_linear, uv + vec2<f32>(-inv.x, 0.0), 0.0).rgb;
    let f = textureSampleLevel(tex, s_linear, uv + vec2<f32>(inv.x, 0.0), 0.0).rgb;
    let h = textureSampleLevel(tex, s_linear, uv + vec2<f32>(0.0, inv.y), 0.0).rgb;
    let mn = min(e, min(min(b, d), min(f, h)));
    let mx = max(e, max(max(b, d), max(f, h)));
    let amp = sqrt(clamp(min(mn, vec3<f32>(1.0) - mx) / max(mx, vec3<f32>(1e-4)), vec3<f32>(0.0), vec3<f32>(1.0)));
    let w = amp * mix(-0.125, -0.20, clamp(sharpness, 0.0, 1.0));
    return clamp((e + (b + d + f + h) * w) / (vec3<f32>(1.0) + 4.0 * w), vec3<f32>(0.0), vec3<f32>(1.0));
}

fn yuv_to_rgb(y_raw: f32, u_raw: f32, v_raw: f32, bt709: bool) -> vec3<f32> {
    let y = max(0.0, (y_raw * 255.0 - 16.0) / 219.0);
    let u = (u_raw * 255.0 - 128.0) / 224.0;
    let v = (v_raw * 255.0 - 128.0) / 224.0;
    if (bt709) {
        let r = y + 1.5748 * v;
        let g = y - 0.1873 * u - 0.4681 * v;
        let b = y + 1.8556 * u;
        return clamp(vec3<f32>(r, g, b), vec3<f32>(0.0), vec3<f32>(1.0));
    }
    let r = y + 1.4020 * v;
    let g = y - 0.344136 * u - 0.714136 * v;
    let b = y + 1.7720 * u;
    return clamp(vec3<f32>(r, g, b), vec3<f32>(0.0), vec3<f32>(1.0));
}

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    let dims = vec2<f32>(max(u_cfg.tex_width, 1.0), max(u_cfg.tex_height, 1.0));
    let sharp_mode = u_cfg.sharp_scaling;
    var rgb: vec3<f32>;

    if (u_cfg.mode == 0u || u_cfg.mode == 5u) {
        if (sharp_mode == 2u) {
            rgb = sample_bicubic_rgba(t_rgba, in.uv, dims);
        } else if (sharp_mode == 1u) {
            rgb = sample_cas_rgba(t_rgba, in.uv, dims, u_cfg.cas_strength);
        } else {
            rgb = textureSampleLevel(t_rgba, s_linear, in.uv, 0.0).rgb;
        }
        if (u_cfg.mode == 5u) {
            let lin = vec3<f32>(
                pq_to_linear_channel(rgb.r),
                pq_to_linear_channel(rgb.g),
                pq_to_linear_channel(rgb.b),
            );
            rgb = linear_to_srgb(aces_filmic_tonemap(lin));
        }
    } else if (u_cfg.mode == 3u || u_cfg.mode == 4u) {
        var y_raw: f32;
        if (sharp_mode == 2u) {
            y_raw = sample_bicubic_r(t_y, in.uv, dims);
        } else if (sharp_mode == 1u) {
            y_raw = sample_cas_r(t_y, in.uv, dims, u_cfg.cas_strength);
        } else {
            y_raw = textureSampleLevel(t_y, s_linear, in.uv, 0.0).r;
        }
        let uv_raw = textureSampleLevel(t_nv12_uv, s_linear, in.uv, 0.0).rg;
        rgb = yuv_to_rgb(y_raw, uv_raw.r, uv_raw.g, u_cfg.mode == 4u);
    } else {
        var y_raw: f32;
        if (sharp_mode == 2u) {
            y_raw = sample_bicubic_r(t_y, in.uv, dims);
        } else if (sharp_mode == 1u) {
            y_raw = sample_cas_r(t_y, in.uv, dims, u_cfg.cas_strength);
        } else {
            y_raw = textureSampleLevel(t_y, s_linear, in.uv, 0.0).r;
        }
        let u_raw = textureSampleLevel(t_u, s_linear, in.uv, 0.0).r;
        let v_raw = textureSampleLevel(t_v, s_linear, in.uv, 0.0).r;
        rgb = yuv_to_rgb(y_raw, u_raw, v_raw, u_cfg.mode == 2u);
    }

    if (u_cfg.output_is_srgb == 1u) {
        rgb = srgb_to_linear(rgb);
    }
    return vec4<f32>(rgb, 1.0);
}
"#;

/// Physical device-pixel viewport rectangle of `#remote-viewport` inside the host window.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewportRect {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub surface_width: u32,
    pub surface_height: u32,
    pub fullscreen: bool,
}

impl Default for ViewportRect {
    fn default() -> Self {
        Self {
            x: 0.0,
            y: 48.0,
            width: 1280.0,
            height: 720.0,
            surface_width: 1280,
            surface_height: 768,
            fullscreen: false,
        }
    }
}

/// Information returned to the frontend when native `wgpu` surface attachment succeeds.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WgpuAttachInfo {
    pub active: bool,
    pub backend: String,
    pub adapter_name: String,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ShaderUniforms {
    mode: u32,
    output_is_srgb: u32,
    uv_max_x: f32,
    uv_max_y: f32,
    sharp_scaling: u32,
    tex_width: f32,
    tex_height: f32,
    cas_strength: f32,
}

impl ShaderUniforms {
    fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&self.mode.to_ne_bytes());
        out[4..8].copy_from_slice(&self.output_is_srgb.to_ne_bytes());
        out[8..12].copy_from_slice(&self.uv_max_x.to_ne_bytes());
        out[12..16].copy_from_slice(&self.uv_max_y.to_ne_bytes());
        out[16..20].copy_from_slice(&self.sharp_scaling.to_ne_bytes());
        out[20..24].copy_from_slice(&self.tex_width.to_ne_bytes());
        out[24..28].copy_from_slice(&self.tex_height.to_ne_bytes());
        out[28..32].copy_from_slice(&self.cas_strength.to_ne_bytes());
        out
    }
}

/// Core `wgpu` video texture uploader and WGSL render pipeline shared by window surfaces and offscreen targets.
pub struct WgpuVideoCore {
    pub device: wgpu::Device,
    pub queue: wgpu::Queue,
    pub backend_label: String,
    pub adapter_name: String,
    target_format: wgpu::TextureFormat,
    pipeline: wgpu::RenderPipeline,
    bind_group_layout: wgpu::BindGroupLayout,
    sampler: wgpu::Sampler,
    uniform_buf: wgpu::Buffer,
    rgba_tex: wgpu::Texture,
    rgba_size: (u32, u32),
    y_tex: wgpu::Texture,
    u_tex: wgpu::Texture,
    v_tex: wgpu::Texture,
    nv12_uv_tex: wgpu::Texture,
    yuv_size: (u32, u32),
    uv_size: (u32, u32),
    bind_group: wgpu::BindGroup,
    current_mode: u32,
    sharp_scaling: bool,
    display_size: (u32, u32),
    has_frame: bool,
    /// Keeps the shared context alive (and therefore reused) while this core exists.
    _gpu: Arc<SharedGpu>,
}

impl WgpuVideoCore {
    pub fn new(gpu: &Arc<SharedGpu>, target_format: wgpu::TextureFormat) -> Self {
        let device = gpu.device.clone();
        let queue = gpu.queue.clone();
        let backend_label = format!("wgpu ({:?})", gpu.info.backend);
        let adapter_name = gpu.info.name.clone();
        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("omnidesk-remote-video-wgsl"),
            source: wgpu::ShaderSource::Wgsl(REMOTE_DESKTOP_WGSL.into()),
        });

        let bind_group_layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("omnidesk-video-bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::VERTEX_FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
                tex_layout_entry(2),
                tex_layout_entry(3),
                tex_layout_entry(4),
                tex_layout_entry(5),
                tex_layout_entry(6),
            ],
        });

        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("omnidesk-video-pl"),
            bind_group_layouts: &[&bind_group_layout],
            push_constant_ranges: &[],
        });

        let pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("omnidesk-video-pipeline"),
            layout: Some(&pipeline_layout),
            vertex: wgpu::VertexState {
                module: &shader,
                entry_point: Some("vs_main"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                buffers: &[],
            },
            primitive: wgpu::PrimitiveState {
                topology: wgpu::PrimitiveTopology::TriangleList,
                ..Default::default()
            },
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            fragment: Some(wgpu::FragmentState {
                module: &shader,
                entry_point: Some("fs_main"),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                targets: &[Some(wgpu::ColorTargetState {
                    format: target_format,
                    blend: Some(wgpu::BlendState::REPLACE),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
            }),
            multiview: None,
            cache: None,
        });

        let sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("omnidesk-video-sampler"),
            address_mode_u: wgpu::AddressMode::ClampToEdge,
            address_mode_v: wgpu::AddressMode::ClampToEdge,
            address_mode_w: wgpu::AddressMode::ClampToEdge,
            mag_filter: wgpu::FilterMode::Linear,
            min_filter: wgpu::FilterMode::Linear,
            mipmap_filter: wgpu::FilterMode::Nearest,
            ..Default::default()
        });

        let uniform_buf = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("omnidesk-video-uniforms"),
            size: 32,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        let rgba_tex = create_2d_tex(&device, "rgba-tex", 4, 4, wgpu::TextureFormat::Rgba8Unorm);
        let y_tex = create_2d_tex(&device, "y-tex", 4, 4, wgpu::TextureFormat::R8Unorm);
        let u_tex = create_2d_tex(&device, "u-tex", 2, 2, wgpu::TextureFormat::R8Unorm);
        let v_tex = create_2d_tex(&device, "v-tex", 2, 2, wgpu::TextureFormat::R8Unorm);
        let nv12_uv_tex =
            create_2d_tex(&device, "nv12-uv-tex", 2, 2, wgpu::TextureFormat::Rg8Unorm);

        let bind_group = build_bind_group(
            &device,
            &bind_group_layout,
            &uniform_buf,
            &sampler,
            &rgba_tex,
            &y_tex,
            &u_tex,
            &v_tex,
            &nv12_uv_tex,
        );

        Self {
            device,
            queue,
            backend_label,
            adapter_name,
            target_format,
            pipeline,
            bind_group_layout,
            sampler,
            uniform_buf,
            rgba_tex,
            rgba_size: (4, 4),
            y_tex,
            u_tex,
            v_tex,
            nv12_uv_tex,
            yuv_size: (4, 4),
            uv_size: (2, 2),
            bind_group,
            current_mode: MODE_RGBA,
            sharp_scaling: false,
            display_size: (4, 4),
            has_frame: false,
            _gpu: Arc::clone(gpu),
        }
    }

    pub fn has_frame(&self) -> bool {
        self.has_frame
    }

    pub fn display_size(&self) -> (u32, u32) {
        self.display_size
    }

    fn rebuild_bind_group(&mut self) {
        self.bind_group = build_bind_group(
            &self.device,
            &self.bind_group_layout,
            &self.uniform_buf,
            &self.sampler,
            &self.rgba_tex,
            &self.y_tex,
            &self.u_tex,
            &self.v_tex,
            &self.nv12_uv_tex,
        );
    }

    pub fn set_sharp_scaling(&mut self, enabled: bool) {
        if self.sharp_scaling != enabled {
            self.sharp_scaling = enabled;
            let (tw, th) = if self.current_mode == MODE_RGBA || self.current_mode == MODE_HDR_PQ {
                self.rgba_size
            } else {
                self.yuv_size
            };
            let (dw, dh) = self.display_size;
            self.sync_uniforms(tw, th, dw, dh);
        }
    }

    fn sync_uniforms(&self, tex_w: u32, tex_h: u32, disp_w: u32, disp_h: u32) {
        let uniforms = ShaderUniforms {
            mode: self.current_mode,
            output_is_srgb: u32::from(self.target_format.is_srgb()),
            uv_max_x: (disp_w as f32 / tex_w.max(1) as f32).clamp(0.01, 1.0),
            uv_max_y: (disp_h as f32 / tex_h.max(1) as f32).clamp(0.01, 1.0),
            sharp_scaling: if self.sharp_scaling { 2 } else { 0 },
            tex_width: tex_w.max(1) as f32,
            tex_height: tex_h.max(1) as f32,
            cas_strength: 0.0,
        };
        self.queue
            .write_buffer(&self.uniform_buf, 0, &uniforms.to_bytes());
    }

    /// Uploads a decoded video frame (`I420`, `NV12`, `I444`, or `Rgba`) directly into GPU textures.
    pub fn upload_decoded_video(&mut self, output: &DecodedVideoOutput) {
        match output {
            DecodedVideoOutput::I420 {
                display_width,
                display_height,
                frame,
            } => {
                self.upload_i420(*display_width, *display_height, frame);
            }
            DecodedVideoOutput::Nv12 {
                display_width,
                display_height,
                frame,
                bt709,
            } => {
                self.upload_nv12(*display_width, *display_height, frame, *bt709);
            }
            DecodedVideoOutput::I444 {
                display_width,
                display_height,
                frame,
            } => {
                self.upload_i444(*display_width, *display_height, frame);
            }
            DecodedVideoOutput::Rgba(rgba) => {
                self.upload_full_rgba(rgba.width, rgba.height, &rgba.rgba);
            }
        }
    }

    /// Uploads semi-planar `NV12` (`Y` `R8Unorm` + interleaved `UV` `Rg8Unorm`) directly to GPU textures.
    pub fn upload_nv12(&mut self, disp_w: u32, disp_h: u32, frame: &Nv12Frame, bt709: bool) {
        let tw = frame.width.max(2);
        let th = frame.height.max(2);
        let cw = (tw / 2).max(1);
        let ch = (th / 2).max(1);
        let y_bytes = frame.stride.saturating_mul(th as usize);
        let uv_bytes = frame.stride.saturating_mul(ch as usize);
        if frame.data.len() < y_bytes.saturating_add(uv_bytes) {
            return;
        }

        if self.yuv_size != (tw, th) || self.uv_size != (cw, ch) {
            self.y_tex = create_2d_tex(&self.device, "y-tex", tw, th, wgpu::TextureFormat::R8Unorm);
            self.u_tex = create_2d_tex(&self.device, "u-tex", cw, ch, wgpu::TextureFormat::R8Unorm);
            self.v_tex = create_2d_tex(&self.device, "v-tex", cw, ch, wgpu::TextureFormat::R8Unorm);
            self.nv12_uv_tex = create_2d_tex(
                &self.device,
                "nv12-uv-tex",
                cw,
                ch,
                wgpu::TextureFormat::Rg8Unorm,
            );
            self.yuv_size = (tw, th);
            self.uv_size = (cw, ch);
            self.rebuild_bind_group();
        }

        write_plane(
            &self.queue,
            &self.y_tex,
            0,
            0,
            tw,
            th,
            &frame.data[..y_bytes],
            frame.stride as u32,
        );
        write_plane(
            &self.queue,
            &self.nv12_uv_tex,
            0,
            0,
            cw,
            ch,
            &frame.data[y_bytes..y_bytes + uv_bytes],
            frame.stride as u32,
        );

        self.current_mode = if bt709 {
            MODE_NV12_BT709
        } else {
            MODE_NV12_BT601
        };
        self.display_size = (disp_w.max(1), disp_h.max(1));
        self.has_frame = true;
        self.sync_uniforms(tw, th, self.display_size.0, self.display_size.1);
    }

    /// Uploads an HDR PQ (SMPTE ST.2084) RGBA8 frame and renders with ACES filmic tone mapping.
    pub fn upload_hdr_pq_rgba(&mut self, width: u32, height: u32, rgba: &[u8]) {
        self.upload_full_rgba(width, height, rgba);
        self.current_mode = MODE_HDR_PQ;
        self.sync_uniforms(width.max(1), height.max(1), width.max(1), height.max(1));
    }

    /// Uploads planar 8-bit 4:2:0 (`Y`, `U`, `V`) directly into three `R8Unorm` GPU textures.
    pub fn upload_i420(&mut self, disp_w: u32, disp_h: u32, frame: &I420Frame) {
        let tw = frame.width.max(2);
        let th = frame.height.max(2);
        let cw = (tw / 2).max(1);
        let ch = (th / 2).max(1);

        if self.yuv_size != (tw, th) || self.uv_size != (cw, ch) {
            self.y_tex = create_2d_tex(&self.device, "y-tex", tw, th, wgpu::TextureFormat::R8Unorm);
            self.u_tex = create_2d_tex(&self.device, "u-tex", cw, ch, wgpu::TextureFormat::R8Unorm);
            self.v_tex = create_2d_tex(&self.device, "v-tex", cw, ch, wgpu::TextureFormat::R8Unorm);
            self.nv12_uv_tex = create_2d_tex(
                &self.device,
                "nv12-uv-tex",
                cw,
                ch,
                wgpu::TextureFormat::Rg8Unorm,
            );
            self.yuv_size = (tw, th);
            self.uv_size = (cw, ch);
            self.rebuild_bind_group();
        }

        write_plane(
            &self.queue,
            &self.y_tex,
            0,
            0,
            tw,
            th,
            &frame.y,
            frame.y_stride as u32,
        );
        write_plane(
            &self.queue,
            &self.u_tex,
            0,
            0,
            cw,
            ch,
            &frame.u,
            frame.u_stride as u32,
        );
        write_plane(
            &self.queue,
            &self.v_tex,
            0,
            0,
            cw,
            ch,
            &frame.v,
            frame.v_stride as u32,
        );

        // Use BT.601 studio-swing to match omnidesk-media's BT.601 YUV encoder matrix.
        let _ = MODE_I420_BT709;
        self.current_mode = MODE_I420_BT601;
        self.display_size = (disp_w.max(1), disp_h.max(1));
        self.has_frame = true;
        self.sync_uniforms(tw, th, self.display_size.0, self.display_size.1);
    }

    /// Uploads planar 8-bit 4:4:4 (`Y`, `U`, `V` at full 1:1 resolution) directly into three `R8Unorm` GPU textures.
    pub fn upload_i444(&mut self, disp_w: u32, disp_h: u32, frame: &I444Frame) {
        let tw = frame.width.max(2);
        let th = frame.height.max(2);

        if self.yuv_size != (tw, th) || self.uv_size != (tw, th) {
            self.y_tex = create_2d_tex(&self.device, "y-tex", tw, th, wgpu::TextureFormat::R8Unorm);
            self.u_tex = create_2d_tex(&self.device, "u-tex", tw, th, wgpu::TextureFormat::R8Unorm);
            self.v_tex = create_2d_tex(&self.device, "v-tex", tw, th, wgpu::TextureFormat::R8Unorm);
            self.yuv_size = (tw, th);
            self.uv_size = (tw, th);
            self.rebuild_bind_group();
        }

        let stride = frame.stride as u32;
        write_plane(&self.queue, &self.y_tex, 0, 0, tw, th, &frame.y, stride);
        write_plane(&self.queue, &self.u_tex, 0, 0, tw, th, &frame.u, stride);
        write_plane(&self.queue, &self.v_tex, 0, 0, tw, th, &frame.v, stride);

        self.current_mode = MODE_I420_BT601;
        self.display_size = (disp_w.max(1), disp_h.max(1));
        self.has_frame = true;
        self.sync_uniforms(tw, th, self.display_size.0, self.display_size.1);
    }

    /// Uploads a full RGBA8 frame into the GPU texture.
    pub fn upload_full_rgba(&mut self, width: u32, height: u32, rgba: &[u8]) {
        let w = width.max(1);
        let h = height.max(1);
        let expected = (w as usize) * (h as usize) * 4;
        if rgba.len() < expected {
            return;
        }
        if self.rgba_size != (w, h) {
            self.rgba_tex = create_2d_tex(
                &self.device,
                "rgba-tex",
                w,
                h,
                wgpu::TextureFormat::Rgba8Unorm,
            );
            self.rgba_size = (w, h);
            self.rebuild_bind_group();
        }
        write_plane(
            &self.queue,
            &self.rgba_tex,
            0,
            0,
            w,
            h,
            &rgba[..expected],
            w * 4,
        );
        self.current_mode = MODE_RGBA;
        self.display_size = (w, h);
        self.has_frame = true;
        self.sync_uniforms(w, h, w, h);
    }

    /// Uploads incremental dirty RGBA8 tiles (`TileLz4`) via `queue.write_texture` sub-regions.
    pub fn upload_dirty_tiles(
        &mut self,
        canvas_w: u32,
        canvas_h: u32,
        tiles: &[(u16, u16, u16, u16, Vec<u8>)],
    ) {
        let w = canvas_w.max(1);
        let h = canvas_h.max(1);
        if self.rgba_size != (w, h) {
            self.rgba_tex = create_2d_tex(
                &self.device,
                "rgba-tex",
                w,
                h,
                wgpu::TextureFormat::Rgba8Unorm,
            );
            self.rgba_size = (w, h);
            self.rebuild_bind_group();
        }
        for (x, y, tw, th, buf) in tiles {
            let x = u32::from(*x);
            let y = u32::from(*y);
            let tw = u32::from(*tw);
            let th = u32::from(*th);
            if tw == 0 || th == 0 || x + tw > w || y + th > h {
                continue;
            }
            let needed = (tw as usize) * (th as usize) * 4;
            if buf.len() < needed {
                continue;
            }
            write_plane(
                &self.queue,
                &self.rgba_tex,
                x,
                y,
                tw,
                th,
                &buf[..needed],
                tw * 4,
            );
        }
        self.current_mode = MODE_RGBA;
        self.display_size = (w, h);
        if !tiles.is_empty() {
            self.has_frame = true;
        }
        self.sync_uniforms(w, h, w, h);
    }

    /// Encodes a render pass into `target_view`, clearing the full surface background and drawing
    /// the video quad strictly inside the clamped `viewport` physical pixel bounds.
    pub fn render_to_view(
        &self,
        target_view: &wgpu::TextureView,
        surface_w: u32,
        surface_h: u32,
        viewport: ViewportRect,
    ) {
        if surface_w == 0 || surface_h == 0 {
            return;
        }
        let clear_color = if viewport.fullscreen {
            wgpu::Color {
                r: 0.0,
                g: 0.0,
                b: 0.0,
                a: 1.0,
            }
        } else {
            // Matches .standalone-session-root (#0b0e14)
            wgpu::Color {
                r: 0.043,
                g: 0.055,
                b: 0.078,
                a: 1.0,
            }
        };

        if self.has_frame {
            let sw = surface_w as f32;
            let sh = surface_h as f32;
            let vx = viewport.x.clamp(0.0, (sw - 1.0).max(0.0));
            let vy = viewport.y.clamp(0.0, (sh - 1.0).max(0.0));
            let vw = viewport.width.clamp(1.0, (sw - vx).max(1.0));
            let vh = viewport.height.clamp(1.0, (sh - vy).max(1.0));
            let (tex_w, tex_h) =
                if self.current_mode == MODE_RGBA || self.current_mode == MODE_HDR_PQ {
                    self.rgba_size
                } else {
                    self.yuv_size
                };
            let (disp_w, disp_h) = self.display_size;
            let non_1to1 = (vw - disp_w as f32).abs() > 1.5 || (vh - disp_h as f32).abs() > 1.5;
            let effective_sharp: u32 = if self.sharp_scaling {
                2
            } else if non_1to1 {
                1
            } else {
                0
            };
            let cas_strength: f32 = if effective_sharp == 1 { 0.45 } else { 0.0 };
            let present_uniforms = ShaderUniforms {
                mode: self.current_mode,
                output_is_srgb: u32::from(self.target_format.is_srgb()),
                uv_max_x: (disp_w as f32 / tex_w.max(1) as f32).clamp(0.01, 1.0),
                uv_max_y: (disp_h as f32 / tex_h.max(1) as f32).clamp(0.01, 1.0),
                sharp_scaling: effective_sharp,
                tex_width: tex_w.max(1) as f32,
                tex_height: tex_h.max(1) as f32,
                cas_strength,
            };
            self.queue
                .write_buffer(&self.uniform_buf, 0, &present_uniforms.to_bytes());
        }

        let mut encoder = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("omnidesk-video-render-enc"),
            });

        {
            let mut rpass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("omnidesk-video-rpass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: target_view,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(clear_color),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
            });

            if self.has_frame {
                let sw = surface_w as f32;
                let sh = surface_h as f32;
                let vx = viewport.x.clamp(0.0, (sw - 1.0).max(0.0));
                let vy = viewport.y.clamp(0.0, (sh - 1.0).max(0.0));
                let vw = viewport.width.clamp(1.0, (sw - vx).max(1.0));
                let vh = viewport.height.clamp(1.0, (sh - vy).max(1.0));

                let sx = (vx.floor() as u32).min(surface_w.saturating_sub(1));
                let sy = (vy.floor() as u32).min(surface_h.saturating_sub(1));
                let sc_w = (vw.ceil() as u32).clamp(1, surface_w.saturating_sub(sx).max(1));
                let sc_h = (vh.ceil() as u32).clamp(1, surface_h.saturating_sub(sy).max(1));

                rpass.set_pipeline(&self.pipeline);
                rpass.set_bind_group(0, &self.bind_group, &[]);
                rpass.set_viewport(vx, vy, vw, vh, 0.0, 1.0);
                rpass.set_scissor_rect(sx, sy, sc_w, sc_h);
                rpass.draw(0..3, 0..1);
            }
        }

        self.queue.submit(std::iter::once(encoder.finish()));
    }

    /// Renders the current GPU video state into an offscreen `Rgba8Unorm` texture and reads back
    /// raw RGBA8 pixels (used for lossless PNG screenshots and headless unit tests).
    pub fn readback_rgba(&self) -> Result<(u32, u32, Vec<u8>), String> {
        if !self.has_frame {
            return Err("no frame rendered yet".to_owned());
        }
        let (w, h) = self.display_size;
        let offscreen_pipeline;
        let active_pipeline = if self.target_format == wgpu::TextureFormat::Rgba8Unorm {
            &self.pipeline
        } else {
            let shader = self
                .device
                .create_shader_module(wgpu::ShaderModuleDescriptor {
                    label: Some("omnidesk-readback-wgsl"),
                    source: wgpu::ShaderSource::Wgsl(REMOTE_DESKTOP_WGSL.into()),
                });
            let pl = self
                .device
                .create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
                    label: Some("omnidesk-readback-pl"),
                    bind_group_layouts: &[&self.bind_group_layout],
                    push_constant_ranges: &[],
                });
            offscreen_pipeline =
                self.device
                    .create_render_pipeline(&wgpu::RenderPipelineDescriptor {
                        label: Some("omnidesk-readback-pipeline"),
                        layout: Some(&pl),
                        vertex: wgpu::VertexState {
                            module: &shader,
                            entry_point: Some("vs_main"),
                            compilation_options: wgpu::PipelineCompilationOptions::default(),
                            buffers: &[],
                        },
                        primitive: wgpu::PrimitiveState::default(),
                        depth_stencil: None,
                        multisample: wgpu::MultisampleState::default(),
                        fragment: Some(wgpu::FragmentState {
                            module: &shader,
                            entry_point: Some("fs_main"),
                            compilation_options: wgpu::PipelineCompilationOptions::default(),
                            targets: &[Some(wgpu::ColorTargetState {
                                format: wgpu::TextureFormat::Rgba8Unorm,
                                blend: Some(wgpu::BlendState::REPLACE),
                                write_mask: wgpu::ColorWrites::ALL,
                            })],
                        }),
                        multiview: None,
                        cache: None,
                    });
            &offscreen_pipeline
        };

        // Temporarily ensure output_is_srgb = 0 for linear-exact Rgba8Unorm readback.
        let (tex_w, tex_h) = if self.current_mode == MODE_RGBA || self.current_mode == MODE_HDR_PQ {
            self.rgba_size
        } else {
            self.yuv_size
        };
        let readback_uniforms = ShaderUniforms {
            mode: self.current_mode,
            output_is_srgb: 0,
            uv_max_x: (w as f32 / tex_w.max(1) as f32).clamp(0.01, 1.0),
            uv_max_y: (h as f32 / tex_h.max(1) as f32).clamp(0.01, 1.0),
            sharp_scaling: if self.sharp_scaling { 2 } else { 0 },
            tex_width: tex_w.max(1) as f32,
            tex_height: tex_h.max(1) as f32,
            cas_strength: 0.0,
        };
        self.queue
            .write_buffer(&self.uniform_buf, 0, &readback_uniforms.to_bytes());

        let target = self.device.create_texture(&wgpu::TextureDescriptor {
            label: Some("omnidesk-readback-tex"),
            size: wgpu::Extent3d {
                width: w,
                height: h,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::Rgba8Unorm,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::COPY_SRC,
            view_formats: &[],
        });
        let view = target.create_view(&wgpu::TextureViewDescriptor::default());

        let align = wgpu::COPY_BYTES_PER_ROW_ALIGNMENT;
        let unpadded_bpr = w * 4;
        let padded_bpr = unpadded_bpr.div_ceil(align) * align;
        let buf_size = u64::from(padded_bpr) * u64::from(h);

        let staging = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("omnidesk-readback-buf"),
            size: buf_size,
            usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
            mapped_at_creation: false,
        });

        let mut encoder = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("omnidesk-readback-enc"),
            });
        {
            let mut rpass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("omnidesk-readback-rpass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &view,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
            });
            rpass.set_pipeline(active_pipeline);
            rpass.set_bind_group(0, &self.bind_group, &[]);
            rpass.draw(0..3, 0..1);
        }
        encoder.copy_texture_to_buffer(
            wgpu::TexelCopyTextureInfo {
                texture: &target,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            wgpu::TexelCopyBufferInfo {
                buffer: &staging,
                layout: wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(padded_bpr),
                    rows_per_image: Some(h),
                },
            },
            wgpu::Extent3d {
                width: w,
                height: h,
                depth_or_array_layers: 1,
            },
        );
        self.queue.submit(std::iter::once(encoder.finish()));

        // Restore surface sRGB uniform flag.
        self.sync_uniforms(tex_w, tex_h, w, h);

        let slice = staging.slice(..);
        let (tx, rx) = mpsc::sync_channel(1);
        slice.map_async(wgpu::MapMode::Read, move |res| {
            let _ = tx.send(res);
        });
        self.device.poll(wgpu::Maintain::Wait);
        rx.recv()
            .map_err(|_| "wgpu readback map channel closed".to_owned())?
            .map_err(|e| format!("wgpu readback map failed: {e}"))?;

        let mapped = slice.get_mapped_range();
        let mut rgba = Vec::with_capacity((w as usize) * (h as usize) * 4);
        for row in 0..h as usize {
            let start = row * (padded_bpr as usize);
            let end = start + (unpadded_bpr as usize);
            rgba.extend_from_slice(&mapped[start..end]);
        }
        drop(mapped);
        staging.unmap();
        Ok((w, h, rgba))
    }

    /// Encodes the current GPU frame into a lossless PNG byte buffer.
    pub fn readback_png(&self) -> Result<Vec<u8>, String> {
        let (w, h, rgba) = self.readback_rgba()?;
        let mut png_bytes = Vec::new();
        PngEncoder::new(&mut png_bytes)
            .write_image(&rgba, w, h, ExtendedColorType::Rgba8)
            .map_err(|e| format!("PNG encode failed: {e}"))?;
        Ok(png_bytes)
    }
}

#[cfg(target_os = "windows")]
struct HwndDcompSlot {
    _d3d_device: windows::Win32::Graphics::Direct3D11::ID3D11Device,
    dcomp_device: windows::Win32::Graphics::DirectComposition::IDCompositionDevice,
    dcomp_target: windows::Win32::Graphics::DirectComposition::IDCompositionTarget,
    active_visual_id: u64,
}

// SAFETY: Access to DirectComposition COM interfaces inside `HwndDcompSlot` is serialized via `parking_lot::Mutex`.
#[cfg(target_os = "windows")]
unsafe impl Send for HwndDcompSlot {}

#[cfg(target_os = "windows")]
fn hwnd_dcomp_registry() -> &'static parking_lot::Mutex<
    std::collections::HashMap<isize, std::sync::Arc<parking_lot::Mutex<HwndDcompSlot>>>,
> {
    static REGISTRY: std::sync::OnceLock<
        parking_lot::Mutex<
            std::collections::HashMap<isize, std::sync::Arc<parking_lot::Mutex<HwndDcompSlot>>>,
        >,
    > = std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| parking_lot::Mutex::new(std::collections::HashMap::new()))
}

#[cfg(target_os = "windows")]
struct WindowsDcompHost {
    hwnd_key: isize,
    visual_id: u64,
    slot: std::sync::Arc<parking_lot::Mutex<HwndDcompSlot>>,
    dcomp_visual: windows::Win32::Graphics::DirectComposition::IDCompositionVisual,
}

#[cfg(target_os = "windows")]
impl WindowsDcompHost {
    /// Creates a child DirectComposition visual layered BEHIND WebView2 (`topmost = false`) on `hwnd`
    /// so Tauri's transparent WebView2 HUD renders cleanly on top of the DXGI/wgpu swapchain.
    fn attach(window: &WebviewWindow) -> Result<Self, String> {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};
        use windows::Win32::Foundation::HWND;
        use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP};
        use windows::Win32::Graphics::Direct3D11::{
            D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_SDK_VERSION, D3D11CreateDevice,
        };
        use windows::Win32::Graphics::DirectComposition::{
            DCompositionCreateDevice, IDCompositionDevice,
        };
        use windows::Win32::Graphics::Dxgi::IDXGIDevice;
        use windows::Win32::UI::WindowsAndMessaging::IsWindow;
        use windows::core::Interface as _;

        static NEXT_VISUAL_ID: AtomicU64 = AtomicU64::new(1);

        let handle = window
            .window_handle()
            .map_err(|e| format!("HWND extract failed: {e}"))?;
        let hwnd = match handle.as_raw() {
            RawWindowHandle::Win32(h) => HWND(h.hwnd.get() as *mut std::ffi::c_void),
            other => return Err(format!("expected Win32 HWND, got {other:?}")),
        };
        let hwnd_key = hwnd.0 as isize;

        let slot = {
            let mut reg = hwnd_dcomp_registry().lock();
            reg.retain(|&k, _| unsafe {
                IsWindow(Some(HWND(k as *mut std::ffi::c_void))).as_bool()
            });
            if let Some(existing) = reg.get(&hwnd_key).cloned() {
                existing
            } else {
                let mut d3d_dev = None;
                // SAFETY: Standard D3D11 device creation with BGRA support for DirectComposition interop.
                let hr = unsafe {
                    D3D11CreateDevice(
                        None,
                        D3D_DRIVER_TYPE_HARDWARE,
                        Default::default(),
                        D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                        None,
                        D3D11_SDK_VERSION,
                        Some(&mut d3d_dev),
                        None,
                        None,
                    )
                };
                if hr.is_err() || d3d_dev.is_none() {
                    d3d_dev = None;
                    // SAFETY: WARP fallback when hardware D3D11 adapter is unavailable.
                    unsafe {
                        D3D11CreateDevice(
                            None,
                            D3D_DRIVER_TYPE_WARP,
                            Default::default(),
                            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                            None,
                            D3D11_SDK_VERSION,
                            Some(&mut d3d_dev),
                            None,
                            None,
                        )
                    }
                    .map_err(|e| format!("D3D11CreateDevice(WARP) failed: {e}"))?;
                }
                let d3d_dev =
                    d3d_dev.ok_or_else(|| "D3D11CreateDevice returned null".to_owned())?;
                let dxgi_dev: IDXGIDevice = d3d_dev
                    .cast()
                    .map_err(|e| format!("ID3D11Device -> IDXGIDevice cast failed: {e}"))?;
                // SAFETY: `dxgi_dev` is a valid BGRA-capable IDXGIDevice; `DCompositionCreateDevice` returns retained device.
                let dcomp_device: IDCompositionDevice =
                    unsafe { DCompositionCreateDevice(&dxgi_dev) }
                        .map_err(|e| format!("DCompositionCreateDevice failed: {e}"))?;
                // SAFETY: `topmost = false` places this visual below the WebView2 HWND surface hierarchy.
                let dcomp_target = unsafe { dcomp_device.CreateTargetForHwnd(hwnd, false) }
                    .map_err(|e| format!("CreateTargetForHwnd failed: {e}"))?;

                let created = Arc::new(parking_lot::Mutex::new(HwndDcompSlot {
                    _d3d_device: d3d_dev,
                    dcomp_device,
                    dcomp_target,
                    active_visual_id: 0,
                }));
                reg.insert(hwnd_key, Arc::clone(&created));
                created
            }
        };

        let visual_id = NEXT_VISUAL_ID.fetch_add(1, Ordering::Relaxed);
        let dcomp_visual = {
            let mut guard = slot.lock();
            // SAFETY: Allocates child visual node and binds it as the root visual for `hwnd`.
            let visual = unsafe { guard.dcomp_device.CreateVisual() }
                .map_err(|e| format!("CreateVisual failed: {e}"))?;
            unsafe {
                guard
                    .dcomp_target
                    .SetRoot(&visual)
                    .map_err(|e| format!("IDCompositionTarget::SetRoot failed: {e}"))?;
                guard
                    .dcomp_device
                    .Commit()
                    .map_err(|e| format!("IDCompositionDevice::Commit failed: {e}"))?;
            }
            guard.active_visual_id = visual_id;
            visual
        };

        Ok(Self {
            hwnd_key,
            visual_id,
            slot,
            dcomp_visual,
        })
    }

    fn visual_raw(&self) -> *mut std::ffi::c_void {
        use windows::core::Interface as _;
        self.dcomp_visual.as_raw()
    }

    /// Commits pending `IDCompositionVisual::SetContent` mutations issued by `wgpu::Surface::configure`
    /// so DWM actually presents the newly created or resized DX12 composition swapchain.
    fn commit(&self) {
        let guard = self.slot.lock();
        if let Err(e) = unsafe { guard.dcomp_device.Commit() } {
            tracing::warn!("IDCompositionDevice::Commit after surface configure failed: {e}");
        }
    }
}

#[cfg(target_os = "windows")]
impl Drop for WindowsDcompHost {
    fn drop(&mut self) {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::WindowsAndMessaging::IsWindow;

        {
            let mut guard = self.slot.lock();
            let _ = unsafe { self.dcomp_visual.SetContent(None) };
            if guard.active_visual_id == self.visual_id {
                let _ = unsafe { guard.dcomp_target.SetRoot(None) };
                guard.active_visual_id = 0;
            }
            let _ = unsafe { guard.dcomp_device.Commit() };
        }
        let hwnd = HWND(self.hwnd_key as *mut std::ffi::c_void);
        if !unsafe { IsWindow(Some(hwnd)).as_bool() } {
            hwnd_dcomp_registry().lock().remove(&self.hwnd_key);
        }
    }
}

// SAFETY: DirectComposition COM interfaces are synchronized via `HwndDcompSlot` mutex.
#[cfg(target_os = "windows")]
unsafe impl Send for WindowsDcompHost {}

fn preferred_wgpu_backends() -> wgpu::Backends {
    #[cfg(target_os = "windows")]
    {
        wgpu::Backends::DX12
    }
    #[cfg(target_os = "macos")]
    {
        wgpu::Backends::METAL
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        wgpu::Backends::PRIMARY | wgpu::Backends::GL
    }
}

/// One wgpu instance/adapter/device/queue shared by every session window in the process.
///
/// A device per window used to be created instead. On GPU-less hosts (RDP servers, VMs) DX12 falls
/// back to WARP, and several WARP devices working at once in one process crash inside
/// `d3d10warp.dll` on its own worker threads; a single device used from many threads is fine.
/// Sharing also keeps one copy of the pipeline and driver state on real GPUs.
pub struct SharedGpu {
    instance: wgpu::Instance,
    adapter: wgpu::Adapter,
    device: wgpu::Device,
    queue: wgpu::Queue,
    info: wgpu::AdapterInfo,
    lost: Arc<AtomicBool>,
}

/// The live shared context. Held weakly: it is released with the last window (or core) using it.
static SHARED_GPU: tokio::sync::Mutex<Weak<SharedGpu>> = tokio::sync::Mutex::const_new(Weak::new());

impl SharedGpu {
    /// Returns the shared context unless it is gone or its device was lost.
    fn live(slot: &Weak<SharedGpu>) -> Option<Arc<SharedGpu>> {
        slot.upgrade().filter(|g| !g.lost.load(Ordering::Acquire))
    }

    fn new_instance() -> wgpu::Instance {
        wgpu::Instance::new(&wgpu::InstanceDescriptor {
            backends: preferred_wgpu_backends(),
            ..Default::default()
        })
    }

    /// Picks the adapter (hardware first, then the fallback/WARP adapter) and opens the device.
    async fn create(
        instance: wgpu::Instance,
        compatible_surface: Option<&wgpu::Surface<'_>>,
    ) -> Result<Self, String> {
        let adapter = match instance
            .request_adapter(&wgpu::RequestAdapterOptions {
                power_preference: wgpu::PowerPreference::HighPerformance,
                compatible_surface,
                force_fallback_adapter: false,
            })
            .await
        {
            Some(a) => a,
            None => instance
                .request_adapter(&wgpu::RequestAdapterOptions {
                    power_preference: wgpu::PowerPreference::None,
                    compatible_surface,
                    force_fallback_adapter: true,
                })
                .await
                .ok_or_else(|| "no compatible wgpu GPU/fallback adapter found".to_owned())?,
        };
        let info = adapter.get_info();
        let (device, queue) = adapter
            .request_device(
                &wgpu::DeviceDescriptor {
                    label: Some("omnidesk-wgpu-device"),
                    required_features: wgpu::Features::empty(),
                    required_limits: wgpu::Limits::downlevel_webgl2_defaults()
                        .using_resolution(adapter.limits()),
                    memory_hints: wgpu::MemoryHints::Performance,
                },
                None,
            )
            .await
            .map_err(|e| format!("wgpu request_device failed: {e}"))?;
        let lost = Arc::new(AtomicBool::new(false));
        let lost_flag = Arc::clone(&lost);
        device.set_device_lost_callback(move |reason, msg| {
            tracing::warn!("shared wgpu device lost ({reason:?}): {msg}");
            lost_flag.store(true, Ordering::Release);
        });
        Ok(Self {
            instance,
            adapter,
            device,
            queue,
            info,
            lost,
        })
    }

    /// Shared context for offscreen rendering (no window surface to be compatible with).
    pub async fn headless() -> Result<Arc<SharedGpu>, String> {
        let mut slot = SHARED_GPU.lock().await;
        if let Some(gpu) = Self::live(&slot) {
            return Ok(gpu);
        }
        let gpu = Arc::new(Self::create(Self::new_instance(), None).await?);
        *slot = Arc::downgrade(&gpu);
        Ok(gpu)
    }
}

/// Window-bound `wgpu::Surface<'static>` presenter attached to a Tauri `WebviewWindow`.
pub struct WgpuWindowPresenter {
    surface: wgpu::Surface<'static>,
    surface_config: wgpu::SurfaceConfiguration,
    pub core: WgpuVideoCore,
    viewport: ViewportRect,
    #[cfg(target_os = "windows")]
    dcomp_host: Option<WindowsDcompHost>,
}

impl WgpuWindowPresenter {
    /// Creates a `wgpu::Surface` safely on the OS main thread (satisfying macOS `CAMetalLayer`,
    /// Windows DirectComposition `CompositionVisual`, and Linux Vulkan/GLES).
    pub async fn attach(
        app: &AppHandle,
        window: WebviewWindow,
        initial_viewport: ViewportRect,
    ) -> Result<Self, String> {
        // Held across the attach so two windows opening together still end up on one device.
        let mut slot = SHARED_GPU.lock().await;
        let existing = SharedGpu::live(&slot);
        let existing_for_surface = existing.clone();

        let (surf_tx, surf_rx) = mpsc::sync_channel(1);
        let win_for_surface = window.clone();
        app.run_on_main_thread(move || {
            // The surface must come from the instance whose adapter will present to it.
            let fresh = existing_for_surface
                .is_none()
                .then(SharedGpu::new_instance);
            let instance = match (&existing_for_surface, &fresh) {
                (Some(gpu), _) => &gpu.instance,
                (None, Some(instance)) => instance,
                (None, None) => unreachable!("a fresh instance is created when none is shared"),
            };
            #[cfg(target_os = "windows")]
            let res = {
                match WindowsDcompHost::attach(&win_for_surface) {
                    Ok(host) => {
                        let target = wgpu::SurfaceTargetUnsafe::CompositionVisual(host.visual_raw());
                        // SAFETY: `host` retains the live `IDCompositionVisual` alongside `surface`.
                        unsafe { instance.create_surface_unsafe(target) }
                            .map(|surface| (surface, Some(host)))
                            .map_err(|e| format!("wgpu create_surface_unsafe(DirectComposition) failed: {e}"))
                    }
                    Err(dcomp_err) => {
                        tracing::warn!("DirectComposition attach failed ({dcomp_err}), falling back to HWND surface");
                        instance
                            .create_surface(win_for_surface)
                            .map(|surface| (surface, None))
                            .map_err(|e| format!("wgpu create_surface failed: {e}"))
                    }
                }
            };
            #[cfg(not(target_os = "windows"))]
            let res = instance
                .create_surface(win_for_surface)
                .map(|surface| (surface, ()))
                .map_err(|e| format!("wgpu create_surface failed: {e}"));
            let _ = surf_tx.send(res.map(|(surface, host)| (fresh, surface, host)));
        })
        .map_err(|e| format!("run_on_main_thread failed: {e}"))?;

        #[cfg(target_os = "windows")]
        let (fresh_instance, surface, dcomp_host) = surf_rx
            .recv()
            .map_err(|_| "main-thread surface creation channel closed".to_owned())??;
        #[cfg(not(target_os = "windows"))]
        let (fresh_instance, surface, ()) = surf_rx
            .recv()
            .map_err(|_| "main-thread surface creation channel closed".to_owned())??;

        let gpu = match (existing, fresh_instance) {
            (Some(gpu), _) => {
                if !gpu.adapter.is_surface_supported(&surface) {
                    return Err(format!(
                        "shared wgpu adapter '{}' cannot present to this window",
                        gpu.info.name
                    ));
                }
                gpu
            }
            (None, Some(instance)) => {
                let gpu = Arc::new(SharedGpu::create(instance, Some(&surface)).await?);
                *slot = Arc::downgrade(&gpu);
                gpu
            }
            (None, None) => return Err("wgpu instance missing for new shared context".to_owned()),
        };
        drop(slot);
        let adapter = &gpu.adapter;
        let device = &gpu.device;

        let caps = surface.get_capabilities(adapter);
        if caps.formats.is_empty() {
            return Err("wgpu surface reported zero supported formats".to_owned());
        }
        // Prefer non-sRGB Bgra8Unorm/Rgba8Unorm so perceptual sRGB video frames bypass extra gamma conversions;
        // otherwise WgpuVideoCore automatically enables sRGB-to-linear in WGSL.
        let format = caps
            .formats
            .iter()
            .copied()
            .find(|f| {
                matches!(
                    f,
                    wgpu::TextureFormat::Bgra8Unorm | wgpu::TextureFormat::Rgba8Unorm
                )
            })
            .unwrap_or(caps.formats[0]);

        let alpha_mode = [
            wgpu::CompositeAlphaMode::PreMultiplied,
            wgpu::CompositeAlphaMode::PostMultiplied,
            wgpu::CompositeAlphaMode::Opaque,
        ]
        .into_iter()
        .find(|m| caps.alpha_modes.contains(m))
        .unwrap_or(caps.alpha_modes[0]);

        let phys = window.inner_size().unwrap_or(tauri::PhysicalSize {
            width: initial_viewport.surface_width.max(64),
            height: initial_viewport.surface_height.max(64),
        });
        let sw = phys.width.max(1);
        let sh = phys.height.max(1);

        let present_mode = [
            wgpu::PresentMode::Mailbox,
            wgpu::PresentMode::Immediate,
            wgpu::PresentMode::Fifo,
        ]
        .into_iter()
        .find(|m| caps.present_modes.contains(m))
        .unwrap_or(wgpu::PresentMode::Fifo);

        let surface_config = wgpu::SurfaceConfiguration {
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            format,
            width: sw,
            height: sh,
            present_mode,
            alpha_mode,
            view_formats: vec![],
            desired_maximum_frame_latency: 2,
        };
        surface.configure(device, &surface_config);
        #[cfg(target_os = "windows")]
        if let Some(ref host) = dcomp_host {
            host.commit();
        }

        let core = WgpuVideoCore::new(&gpu, format);
        let mut presenter = Self {
            surface,
            surface_config,
            core,
            viewport: initial_viewport,
            #[cfg(target_os = "windows")]
            dcomp_host,
        };
        presenter.present();
        Ok(presenter)
    }

    pub fn attach_info(&self) -> WgpuAttachInfo {
        WgpuAttachInfo {
            active: true,
            backend: self.core.backend_label.clone(),
            adapter_name: self.core.adapter_name.clone(),
        }
    }

    pub fn set_viewport(&mut self, vp: ViewportRect) {
        let ns_w = vp.surface_width.max(1);
        let ns_h = vp.surface_height.max(1);
        if ns_w != self.surface_config.width || ns_h != self.surface_config.height {
            self.surface_config.width = ns_w;
            self.surface_config.height = ns_h;
            self.surface
                .configure(&self.core.device, &self.surface_config);
            #[cfg(target_os = "windows")]
            if let Some(ref host) = self.dcomp_host {
                host.commit();
            }
        }
        self.viewport = vp;
    }

    /// Presents the latest GPU texture onto the native swapchain surface.
    pub fn present(&mut self) {
        if self.surface_config.width == 0 || self.surface_config.height == 0 {
            return;
        }
        let frame = match self.surface.get_current_texture() {
            Ok(f) => f,
            Err(wgpu::SurfaceError::Lost | wgpu::SurfaceError::Outdated) => {
                self.surface
                    .configure(&self.core.device, &self.surface_config);
                #[cfg(target_os = "windows")]
                if let Some(ref host) = self.dcomp_host {
                    host.commit();
                }
                match self.surface.get_current_texture() {
                    Ok(f) => f,
                    Err(_) => return,
                }
            }
            Err(_) => return,
        };

        let view = frame
            .texture
            .create_view(&wgpu::TextureViewDescriptor::default());
        self.core.render_to_view(
            &view,
            self.surface_config.width,
            self.surface_config.height,
            self.viewport,
        );
        frame.present();
    }
}

fn tex_layout_entry(binding: u32) -> wgpu::BindGroupLayoutEntry {
    wgpu::BindGroupLayoutEntry {
        binding,
        visibility: wgpu::ShaderStages::FRAGMENT,
        ty: wgpu::BindingType::Texture {
            sample_type: wgpu::TextureSampleType::Float { filterable: true },
            view_dimension: wgpu::TextureViewDimension::D2,
            multisampled: false,
        },
        count: None,
    }
}

fn create_2d_tex(
    device: &wgpu::Device,
    label: &str,
    width: u32,
    height: u32,
    format: wgpu::TextureFormat,
) -> wgpu::Texture {
    device.create_texture(&wgpu::TextureDescriptor {
        label: Some(label),
        size: wgpu::Extent3d {
            width: width.max(1),
            height: height.max(1),
            depth_or_array_layers: 1,
        },
        mip_level_count: 1,
        sample_count: 1,
        dimension: wgpu::TextureDimension::D2,
        format,
        usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
        view_formats: &[],
    })
}

#[allow(clippy::too_many_arguments)]
fn build_bind_group(
    device: &wgpu::Device,
    layout: &wgpu::BindGroupLayout,
    uniform_buf: &wgpu::Buffer,
    sampler: &wgpu::Sampler,
    rgba_tex: &wgpu::Texture,
    y_tex: &wgpu::Texture,
    u_tex: &wgpu::Texture,
    v_tex: &wgpu::Texture,
    nv12_uv_tex: &wgpu::Texture,
) -> wgpu::BindGroup {
    let rgba_view = rgba_tex.create_view(&wgpu::TextureViewDescriptor::default());
    let y_view = y_tex.create_view(&wgpu::TextureViewDescriptor::default());
    let u_view = u_tex.create_view(&wgpu::TextureViewDescriptor::default());
    let v_view = v_tex.create_view(&wgpu::TextureViewDescriptor::default());
    let nv12_uv_view = nv12_uv_tex.create_view(&wgpu::TextureViewDescriptor::default());

    device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("omnidesk-video-bg"),
        layout,
        entries: &[
            wgpu::BindGroupEntry {
                binding: 0,
                resource: uniform_buf.as_entire_binding(),
            },
            wgpu::BindGroupEntry {
                binding: 1,
                resource: wgpu::BindingResource::Sampler(sampler),
            },
            wgpu::BindGroupEntry {
                binding: 2,
                resource: wgpu::BindingResource::TextureView(&rgba_view),
            },
            wgpu::BindGroupEntry {
                binding: 3,
                resource: wgpu::BindingResource::TextureView(&y_view),
            },
            wgpu::BindGroupEntry {
                binding: 4,
                resource: wgpu::BindingResource::TextureView(&u_view),
            },
            wgpu::BindGroupEntry {
                binding: 5,
                resource: wgpu::BindingResource::TextureView(&v_view),
            },
            wgpu::BindGroupEntry {
                binding: 6,
                resource: wgpu::BindingResource::TextureView(&nv12_uv_view),
            },
        ],
    })
}

#[allow(clippy::too_many_arguments)]
fn write_plane(
    queue: &wgpu::Queue,
    tex: &wgpu::Texture,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    data: &[u8],
    bytes_per_row: u32,
) {
    queue.write_texture(
        wgpu::TexelCopyTextureInfo {
            texture: tex,
            mip_level: 0,
            origin: wgpu::Origin3d { x, y, z: 0 },
            aspect: wgpu::TextureAspect::All,
        },
        data,
        wgpu::TexelCopyBufferLayout {
            offset: 0,
            bytes_per_row: Some(bytes_per_row),
            rows_per_image: Some(h),
        },
        wgpu::Extent3d {
            width: w,
            height: h,
            depth_or_array_layers: 1,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use omnidesk_media::yuv::{rgba_to_i420, rgba_to_i444};

    /// Tests run in parallel and share one device, like session windows do: separate devices
    /// crash WARP (the adapter CI and GPU-less hosts get).
    async fn create_headless_core() -> Option<WgpuVideoCore> {
        let gpu = SharedGpu::headless().await.ok()?;
        Some(WgpuVideoCore::new(&gpu, wgpu::TextureFormat::Rgba8Unorm))
    }

    #[tokio::test]
    async fn wgpu_wgsl_renders_planar_i420_and_dirty_tiles_accurately() {
        let Some(mut core) = create_headless_core().await else {
            // Headless CI runner without Vulkan/Lavapipe/WARP adapter: skip gracefully.
            return;
        };

        // 1. Test Planar I420 -> WGSL YUV-to-RGB shader roundtrip
        let (w, h) = (64u32, 48u32);
        let mut src_rgba = vec![0u8; (w * h * 4) as usize];
        for px in src_rgba.as_chunks_mut::<4>().0 {
            px[0] = 200;
            px[1] = 110;
            px[2] = 60;
            px[3] = 255;
        }
        let i420 = rgba_to_i420(&src_rgba, w, h).expect("rgba_to_i420");
        core.upload_i420(w, h, &i420);

        let (rw, rh, rendered) = core.readback_rgba().expect("wgpu I420 readback");
        assert_eq!((rw, rh), (w, h));
        let mid = ((24 * w + 32) * 4) as usize;
        assert!(rendered[mid].abs_diff(200) <= 6, "R={}", rendered[mid]);
        assert!(
            rendered[mid + 1].abs_diff(110) <= 6,
            "G={}",
            rendered[mid + 1]
        );
        assert!(
            rendered[mid + 2].abs_diff(60) <= 6,
            "B={}",
            rendered[mid + 2]
        );
        assert_eq!(rendered[mid + 3], 255);

        // 2. Test incremental RGBA dirty-tile upload + PNG screenshot readback
        let mut tile = vec![0u8; 16 * 16 * 4];
        for px in tile.as_chunks_mut::<4>().0 {
            px[0] = 30;
            px[1] = 220;
            px[2] = 140;
            px[3] = 255;
        }
        core.upload_full_rgba(w, h, &vec![10u8; (w * h * 4) as usize]);
        core.upload_dirty_tiles(w, h, &[(16, 16, 16, 16, tile)]);
        let (_, _, tiled_out) = core.readback_rgba().expect("wgpu tile readback");
        let patched = ((20 * w + 20) * 4) as usize;
        assert_eq!(&tiled_out[patched..patched + 4], &[30, 220, 140, 255]);

        let png = core.readback_png().expect("wgpu png readback");
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));

        // 3. Test Planar I444 (4:4:4) 1px red/blue stripe GPU WGSL shader precision
        let mut stripe_rgba = vec![0u8; (w * h * 4) as usize];
        for (i, px) in stripe_rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            if i.is_multiple_of(2) {
                *px = [230, 25, 30, 255];
            } else {
                *px = [25, 40, 230, 255];
            }
        }
        let i444 = rgba_to_i444(&stripe_rgba, w, h).expect("rgba_to_i444");
        core.upload_i444(w, h, &i444);
        let (_, _, out_444) = core.readback_rgba().expect("wgpu I444 readback");
        assert!(out_444[0].abs_diff(230) <= 6, "I444 px0 R={}", out_444[0]);
        assert!(out_444[4].abs_diff(25) <= 6, "I444 px1 R={}", out_444[4]);
        assert!(out_444[6].abs_diff(230) <= 6, "I444 px1 B={}", out_444[6]);
    }

    /// Adapters that cannot say anything about a real-GPU present budget: software rasterizers
    /// (llvmpipe, SwiftShader, the Microsoft basic render driver) and virtualized GPUs, which
    /// GitHub's macOS runners expose as "Apple Paravirtual device" and Linux VMs as virtio/virgl.
    fn is_unaccelerated_adapter(name: &str) -> bool {
        let n = name.to_ascii_lowercase();
        n.contains("llvmpipe")
            || n.contains("lavapipe")
            || n.contains("softpipe")
            || n.contains("swiftshader")
            || n.contains("basic render")
            || n.contains("microsoft basic")
            || n.contains("paravirtual")
            || n.contains("virtio")
            || n.contains("virgl")
            || n.contains("vmware")
            || n.contains("virtualbox")
            || n.contains("hyper-v")
    }

    /// M0-2: once a 4K frame is on the GPU, the present itself stays under 2ms.
    ///
    /// That budget is a release-mode number: the same 4K present measures ~1.3 ms in release
    /// and ~4 ms in a debug build on the same Apple M2, because the whole harness is unoptimized
    /// too. Hosted CI runners additionally have no real GPU -- llvmpipe on Linux, "Apple
    /// Paravirtual device" on macOS -- so nothing can be concluded from their numbers either.
    /// The pass still runs everywhere; the budget is only asserted where it means something.
    #[tokio::test]
    async fn m0_4k_present_under_2ms_on_real_gpu() {
        let Some(mut core) = create_headless_core().await else {
            eprintln!("M0-2 skipped: no wgpu adapter");
            return;
        };
        let max_dim = core.device.limits().max_texture_dimension_2d;
        if max_dim < 3840 {
            eprintln!("M0-2 skipped: max texture dimension {max_dim}");
            return;
        }
        let (w, h) = (3840u32, 2160u32);
        let frame = vec![0u8; (w as usize) * (h as usize) * 4];
        core.upload_full_rgba(w, h, &frame);
        let target = core.device.create_texture(&wgpu::TextureDescriptor {
            label: Some("m0-4k-target"),
            size: wgpu::Extent3d {
                width: w,
                height: h,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::Rgba8Unorm,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            view_formats: &[],
        });
        let view = target.create_view(&wgpu::TextureViewDescriptor::default());
        let viewport = ViewportRect {
            x: 0.0,
            y: 0.0,
            width: w as f32,
            height: h as f32,
            surface_width: w,
            surface_height: h,
            fullscreen: true,
        };
        for _ in 0..3 {
            core.render_to_view(&view, w, h, viewport);
            let _ = core.device.poll(wgpu::Maintain::Wait);
        }
        let mut samples_ms = Vec::with_capacity(20);
        for _ in 0..20 {
            let started = std::time::Instant::now();
            core.render_to_view(&view, w, h, viewport);
            let _ = core.device.poll(wgpu::Maintain::Wait);
            samples_ms.push(started.elapsed().as_secs_f64() * 1_000.0);
        }
        samples_ms.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let median = samples_ms[samples_ms.len() / 2];
        let unaccelerated = is_unaccelerated_adapter(&core.adapter_name);
        eprintln!(
            "M0-2 4K present median {median:.3} ms on '{}' (unaccelerated={unaccelerated}, debug={})",
            core.adapter_name,
            cfg!(debug_assertions)
        );
        if unaccelerated {
            eprintln!(
                "M0-2 budget not asserted: '{}' has no accelerated GPU",
                core.adapter_name
            );
            return;
        }
        if cfg!(debug_assertions) {
            eprintln!(
                "M0-2 budget not asserted in a debug build; run --release for the 2 ms budget"
            );
            return;
        }
        assert!(
            median < 2.0,
            "4K present median {median:.3} ms on '{}'",
            core.adapter_name
        );
    }

    #[tokio::test]
    async fn wgpu_uploads_nv12_bt709_hdr_pq_and_sharp_scaling_cleanly() {
        use omnidesk_media::yuv::rgba_to_nv12;

        let Some(mut core) = create_headless_core().await else {
            return;
        };

        let (w, h) = (64u32, 48u32);
        let mut src = vec![0u8; (w * h * 4) as usize];
        for px in src.as_chunks_mut::<4>().0 {
            px[0] = 190;
            px[1] = 100;
            px[2] = 65;
            px[3] = 255;
        }
        let nv12 = rgba_to_nv12(&src, w, h, 2).expect("rgba_to_nv12");
        core.set_sharp_scaling(true);
        core.upload_nv12(w, h, &nv12, false);
        let (rw, rh, bt601) = core.readback_rgba().expect("NV12 BT601 readback");
        assert_eq!((rw, rh), (w, h));
        let mid = ((24 * w + 32) * 4) as usize;
        assert!(bt601[mid].abs_diff(190) <= 10, "NV12 R={}", bt601[mid]);

        core.upload_nv12(w, h, &nv12, true);
        let (_, _, bt709) = core.readback_rgba().expect("NV12 BT709 readback");
        assert_ne!(&bt709[mid..mid + 3], &[0, 0, 0]);

        core.upload_hdr_pq_rgba(w, h, &src);
        let (_, _, pq_out) = core.readback_rgba().expect("HDR PQ readback");
        assert!(pq_out[mid] > 50, "HDR PQ R too dark: {}", pq_out[mid]);
        core.set_sharp_scaling(false);
    }

    #[tokio::test]
    async fn wgpu_non_1to1_viewport_activates_adaptive_cas_without_clipping_flat_colors() {
        use omnidesk_media::yuv::rgba_to_i444;

        let Some(mut core) = create_headless_core().await else {
            return;
        };

        let (src_w, src_h) = (256u32, 128u32);
        let mut rgba = vec![0u8; (src_w * src_h * 4) as usize];
        for y in 0..src_h {
            for x in 0..src_w {
                let idx = ((y * src_w + x) * 4) as usize;
                // Left half: flat gray (120, 120, 120); Right half: sharp 1px high-contrast stripes.
                let px = if x < src_w / 2 {
                    [120, 120, 120, 255]
                } else if x % 2 == 0 {
                    [235, 235, 235, 255]
                } else {
                    [30, 30, 30, 255]
                };
                rgba[idx..idx + 4].copy_from_slice(&px);
            }
        }
        let i444 = rgba_to_i444(&rgba, src_w, src_h).expect("rgba_to_i444");
        core.set_sharp_scaling(false);
        core.upload_i444(src_w, src_h, &i444);

        // Downscaled non-1:1 viewport (`192x96` vs `256x128`) must engage adaptive CAS mode 1 cleanly.
        let (out_w, out_h) = (192u32, 96u32);
        let target = core.device.create_texture(&wgpu::TextureDescriptor {
            label: Some("omnidesk-cas-test-tex"),
            size: wgpu::Extent3d {
                width: out_w,
                height: out_h,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::Rgba8Unorm,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::COPY_SRC,
            view_formats: &[],
        });
        let view = target.create_view(&wgpu::TextureViewDescriptor::default());
        core.render_to_view(
            &view,
            out_w,
            out_h,
            ViewportRect {
                x: 0.0,
                y: 0.0,
                width: out_w as f32,
                height: out_h as f32,
                surface_width: out_w,
                surface_height: out_h,
                fullscreen: false,
            },
        );

        let align = wgpu::COPY_BYTES_PER_ROW_ALIGNMENT;
        let padded_bpr = (out_w * 4).div_ceil(align) * align;
        let staging = core.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("omnidesk-cas-readback"),
            size: u64::from(padded_bpr) * u64::from(out_h),
            usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
            mapped_at_creation: false,
        });
        let mut enc = core
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor::default());
        enc.copy_texture_to_buffer(
            target.as_image_copy(),
            wgpu::TexelCopyBufferInfo {
                buffer: &staging,
                layout: wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(padded_bpr),
                    rows_per_image: Some(out_h),
                },
            },
            wgpu::Extent3d {
                width: out_w,
                height: out_h,
                depth_or_array_layers: 1,
            },
        );
        core.queue.submit(std::iter::once(enc.finish()));
        let slice = staging.slice(..);
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        slice.map_async(wgpu::MapMode::Read, move |r| {
            let _ = tx.send(r);
        });
        let _ = core.device.poll(wgpu::Maintain::Wait);
        rx.recv().unwrap().unwrap();
        let data = slice.get_mapped_range();
        let row = (out_h / 2) as usize;
        // Flat gray sample in the interior of left half (`x = 24`) must stay neutral without ringing.
        let flat_off = row * padded_bpr as usize + 24 * 4;
        assert!(
            data[flat_off].abs_diff(120) <= 6
                && data[flat_off + 1].abs_diff(120) <= 6
                && data[flat_off + 2].abs_diff(120) <= 6,
            "CAS clipped/shifted flat gray region: {:?}",
            &data[flat_off..flat_off + 4]
        );
        drop(data);
        staging.unmap();
    }
}
