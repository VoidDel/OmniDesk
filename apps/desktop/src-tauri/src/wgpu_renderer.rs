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
use omnidesk_media::{DecodedVideoOutput, I420Frame, I444Frame};
use serde::{Deserialize, Serialize};
use std::sync::mpsc;
use tauri::{AppHandle, WebviewWindow};

const MODE_RGBA: u32 = 0;
const MODE_I420_BT601: u32 = 1;
const MODE_I420_BT709: u32 = 2;

const REMOTE_DESKTOP_WGSL: &str = r#"
struct Uniforms {
    mode: u32,
    output_is_srgb: u32,
    uv_max_x: f32,
    uv_max_y: f32,
};

@group(0) @binding(0) var<uniform> u_cfg: Uniforms;
@group(0) @binding(1) var s_linear: sampler;
@group(0) @binding(2) var t_rgba: texture_2d<f32>;
@group(0) @binding(3) var t_y: texture_2d<f32>;
@group(0) @binding(4) var t_u: texture_2d<f32>;
@group(0) @binding(5) var t_v: texture_2d<f32>;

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

fn srgb_to_linear(rgb: vec3<f32>) -> vec3<f32> {
    return vec3<f32>(
        srgb_channel_to_linear(rgb.r),
        srgb_channel_to_linear(rgb.g),
        srgb_channel_to_linear(rgb.b),
    );
}

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    var rgb: vec3<f32>;
    if (u_cfg.mode == 0u) {
        rgb = textureSample(t_rgba, s_linear, in.uv).rgb;
    } else {
        let y_raw = textureSample(t_y, s_linear, in.uv).r;
        let u_raw = textureSample(t_u, s_linear, in.uv).r;
        let v_raw = textureSample(t_v, s_linear, in.uv).r;

        let y = max(0.0, (y_raw * 255.0 - 16.0) / 219.0);
        let u = (u_raw * 255.0 - 128.0) / 224.0;
        let v = (v_raw * 255.0 - 128.0) / 224.0;

        if (u_cfg.mode == 2u) {
            // ITU-R BT.709 studio-swing
            let r = y + 1.5748 * v;
            let g = y - 0.1873 * u - 0.4681 * v;
            let b = y + 1.8556 * u;
            rgb = clamp(vec3<f32>(r, g, b), vec3<f32>(0.0), vec3<f32>(1.0));
        } else {
            // ITU-R BT.601 studio-swing (matches omnidesk-media studio-swing encoder input)
            let r = y + 1.4020 * v;
            let g = y - 0.344136 * u - 0.714136 * v;
            let b = y + 1.7720 * u;
            rgb = clamp(vec3<f32>(r, g, b), vec3<f32>(0.0), vec3<f32>(1.0));
        }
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
}

impl ShaderUniforms {
    fn to_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.mode.to_ne_bytes());
        out[4..8].copy_from_slice(&self.output_is_srgb.to_ne_bytes());
        out[8..12].copy_from_slice(&self.uv_max_x.to_ne_bytes());
        out[12..16].copy_from_slice(&self.uv_max_y.to_ne_bytes());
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
    yuv_size: (u32, u32),
    uv_size: (u32, u32),
    bind_group: wgpu::BindGroup,
    current_mode: u32,
    display_size: (u32, u32),
    has_frame: bool,
}

impl WgpuVideoCore {
    pub fn new(
        device: wgpu::Device,
        queue: wgpu::Queue,
        target_format: wgpu::TextureFormat,
        backend_label: String,
        adapter_name: String,
    ) -> Self {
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
            size: 16,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        let rgba_tex = create_2d_tex(&device, "rgba-tex", 4, 4, wgpu::TextureFormat::Rgba8Unorm);
        let y_tex = create_2d_tex(&device, "y-tex", 4, 4, wgpu::TextureFormat::R8Unorm);
        let u_tex = create_2d_tex(&device, "u-tex", 2, 2, wgpu::TextureFormat::R8Unorm);
        let v_tex = create_2d_tex(&device, "v-tex", 2, 2, wgpu::TextureFormat::R8Unorm);

        let bind_group = build_bind_group(
            &device,
            &bind_group_layout,
            &uniform_buf,
            &sampler,
            &rgba_tex,
            &y_tex,
            &u_tex,
            &v_tex,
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
            yuv_size: (4, 4),
            uv_size: (2, 2),
            bind_group,
            current_mode: MODE_RGBA,
            display_size: (4, 4),
            has_frame: false,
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
        );
    }

    fn sync_uniforms(&self, tex_w: u32, tex_h: u32, disp_w: u32, disp_h: u32) {
        let uniforms = ShaderUniforms {
            mode: self.current_mode,
            output_is_srgb: u32::from(self.target_format.is_srgb()),
            uv_max_x: (disp_w as f32 / tex_w.max(1) as f32).clamp(0.01, 1.0),
            uv_max_y: (disp_h as f32 / tex_h.max(1) as f32).clamp(0.01, 1.0),
        };
        self.queue
            .write_buffer(&self.uniform_buf, 0, &uniforms.to_bytes());
    }

    /// Uploads a decoded video frame (`I420` 4:2:0, `I444` 4:4:4, or `Rgba` packed) directly into GPU textures.
    pub fn upload_decoded_video(&mut self, output: &DecodedVideoOutput) {
        match output {
            DecodedVideoOutput::I420 {
                display_width,
                display_height,
                frame,
            } => {
                self.upload_i420(*display_width, *display_height, frame);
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
        let (tex_w, tex_h) = if self.current_mode == MODE_RGBA {
            self.rgba_size
        } else {
            self.yuv_size
        };
        let readback_uniforms = ShaderUniforms {
            mode: self.current_mode,
            output_is_srgb: 0,
            uv_max_x: (w as f32 / tex_w.max(1) as f32).clamp(0.01, 1.0),
            uv_max_y: (h as f32 / tex_h.max(1) as f32).clamp(0.01, 1.0),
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

/// Window-bound `wgpu::Surface<'static>` presenter attached to a Tauri `WebviewWindow`.
pub struct WgpuWindowPresenter {
    surface: wgpu::Surface<'static>,
    surface_config: wgpu::SurfaceConfiguration,
    pub core: WgpuVideoCore,
    viewport: ViewportRect,
}

impl WgpuWindowPresenter {
    /// Creates a `wgpu::Surface` safely on the OS main thread (satisfying macOS `CAMetalLayer`
    /// AppKit main-thread requirements as well as Windows DX12/DX11 and Linux Vulkan/GLES).
    pub async fn attach(
        app: &AppHandle,
        window: WebviewWindow,
        initial_viewport: ViewportRect,
    ) -> Result<Self, String> {
        let (surf_tx, surf_rx) = mpsc::sync_channel(1);
        let win_for_surface = window.clone();
        app.run_on_main_thread(move || {
            let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor {
                backends: wgpu::Backends::PRIMARY | wgpu::Backends::GL,
                ..Default::default()
            });
            let res = instance
                .create_surface(win_for_surface)
                .map(|surface| (instance, surface))
                .map_err(|e| format!("wgpu create_surface failed: {e}"));
            let _ = surf_tx.send(res);
        })
        .map_err(|e| format!("run_on_main_thread failed: {e}"))?;

        let (instance, surface) = surf_rx
            .recv()
            .map_err(|_| "main-thread surface creation channel closed".to_owned())??;

        let adapter = match instance
            .request_adapter(&wgpu::RequestAdapterOptions {
                power_preference: wgpu::PowerPreference::HighPerformance,
                compatible_surface: Some(&surface),
                force_fallback_adapter: false,
            })
            .await
        {
            Some(a) => a,
            None => instance
                .request_adapter(&wgpu::RequestAdapterOptions {
                    power_preference: wgpu::PowerPreference::None,
                    compatible_surface: Some(&surface),
                    force_fallback_adapter: true,
                })
                .await
                .ok_or_else(|| "no compatible wgpu GPU/fallback adapter found".to_owned())?,
        };

        let info = adapter.get_info();
        let backend_label = format!("wgpu ({:?})", info.backend);
        let adapter_name = info.name.clone();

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

        let caps = surface.get_capabilities(&adapter);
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

        let surface_config = wgpu::SurfaceConfiguration {
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            format,
            width: sw,
            height: sh,
            present_mode: wgpu::PresentMode::Fifo,
            alpha_mode,
            view_formats: vec![],
            desired_maximum_frame_latency: 1,
        };
        surface.configure(&device, &surface_config);

        let core = WgpuVideoCore::new(device, queue, format, backend_label, adapter_name);
        let mut presenter = Self {
            surface,
            surface_config,
            core,
            viewport: initial_viewport,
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
) -> wgpu::BindGroup {
    let rgba_view = rgba_tex.create_view(&wgpu::TextureViewDescriptor::default());
    let y_view = y_tex.create_view(&wgpu::TextureViewDescriptor::default());
    let u_view = u_tex.create_view(&wgpu::TextureViewDescriptor::default());
    let v_view = v_tex.create_view(&wgpu::TextureViewDescriptor::default());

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

    async fn create_headless_core() -> Option<WgpuVideoCore> {
        let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor {
            backends: wgpu::Backends::PRIMARY | wgpu::Backends::GL,
            ..Default::default()
        });
        let adapter = match instance
            .request_adapter(&wgpu::RequestAdapterOptions {
                power_preference: wgpu::PowerPreference::HighPerformance,
                compatible_surface: None,
                force_fallback_adapter: false,
            })
            .await
        {
            Some(a) => a,
            None => {
                instance
                    .request_adapter(&wgpu::RequestAdapterOptions {
                        power_preference: wgpu::PowerPreference::None,
                        compatible_surface: None,
                        force_fallback_adapter: true,
                    })
                    .await?
            }
        };
        let info = adapter.get_info();
        let (device, queue) = adapter
            .request_device(&wgpu::DeviceDescriptor::default(), None)
            .await
            .ok()?;
        Some(WgpuVideoCore::new(
            device,
            queue,
            wgpu::TextureFormat::Rgba8Unorm,
            format!("wgpu ({:?})", info.backend),
            info.name,
        ))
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

    fn is_software_adapter(name: &str) -> bool {
        let n = name.to_ascii_lowercase();
        n.contains("llvmpipe")
            || n.contains("lavapipe")
            || n.contains("softpipe")
            || n.contains("swiftshader")
            || n.contains("basic render")
            || n.contains("microsoft basic")
    }

    /// M0-2: once a 4K frame is on the GPU, the present itself stays under 2ms.
    /// Software adapters (CI without a GPU) only have to prove the pass runs.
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
        let software = is_software_adapter(&core.adapter_name);
        eprintln!(
            "M0-2 4K present median {median:.3} ms on '{}' (software={software})",
            core.adapter_name
        );
        if software {
            assert!(
                median < 50.0,
                "software adapter '{}' median {median:.2} ms",
                core.adapter_name
            );
        } else {
            assert!(
                median < 2.0,
                "4K present median {median:.3} ms on '{}'",
                core.adapter_name
            );
        }
    }
}
