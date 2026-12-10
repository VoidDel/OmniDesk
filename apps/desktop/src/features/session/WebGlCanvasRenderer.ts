//! Hardware-accelerated WebGL2 GPU texture compositor supporting both:
//! 1. Planar YUV (`I420` 4:2:0 and `I444` 4:4:4) uploaded directly into three `R8` textures
//!    with BT.601 studio-swing YUV->RGB conversion in the fragment shader (zero CPU conversion).
//! 2. Incremental RGBA dirty-tile uploads (`gl.texSubImage2D`) for `TileLz4` / RDP / Loopback.
//! Falls back cleanly to 2D canvas if WebGL2 is unavailable.
//!
//! The WebGL canvas is sized to the exact device pixels it covers on screen, and the shader does
//! the scaling: 1:1 when the remote screen fits (no resampling at all), and an area filter when it
//! is shrunk. Leaving the canvas at the remote resolution let the browser shrink it with a plain
//! bilinear filter, which smeared and aliased text, and resampled even "1:1" views by a pixel or
//! two after CSS rounding at 125 % / 150 % display scaling.

import type { BinarySessionI420Frame } from '../../lib/api';

export interface BinaryTileView {
  x: number;
  y: number;
  width: number;
  height: number;
  rgba: Uint8Array;
}

const VERTEX_SHADER = `#version 300 es
void main() {
  // Fullscreen triangle covering [-1, 1] NDC; the fragment shader works from gl_FragCoord.
  vec2 pos = vec2((gl_VertexID << 1) & 2, gl_VertexID & 2);
  gl_Position = vec4(pos * 2.0 - 1.0, 0.0, 1.0);
}
`;

const FRAGMENT_SHADER = `#version 300 es
precision highp float;
uniform int uMode;
uniform vec2 uScale;
uniform vec2 uTexSize;
uniform float uOutHeight;
uniform int uTaps;
uniform sampler2D uTexRgba;
uniform sampler2D uTexY;
uniform sampler2D uTexU;
uniform sampler2D uTexV;
out vec4 fragColor;

vec3 sampleAt(vec2 uv) {
  if (uMode == 0) {
    return texture(uTexRgba, uv).rgb;
  }
  float yRaw = texture(uTexY, uv).r;
  float uRaw = texture(uTexU, uv).r;
  float vRaw = texture(uTexV, uv).r;

  // ITU-R BT.601 studio-swing (matches omnidesk-media YUV encoder matrix)
  float y = max(0.0, (yRaw * 255.0 - 16.0) / 219.0);
  float u = (uRaw * 255.0 - 128.0) / 224.0;
  float v = (vRaw * 255.0 - 128.0) / 224.0;

  float r = y + 1.4020 * v;
  float g = y - 0.344136 * u - 0.714136 * v;
  float b = y + 1.7720 * u;
  return clamp(vec3(r, g, b), 0.0, 1.0);
}

void main() {
  // Output pixel centre (top-left origin) mapped to source pixels. With uScale == 1 every output
  // pixel lands on a texel centre, so the picture is copied without any resampling.
  vec2 outPx = vec2(gl_FragCoord.x, uOutHeight - gl_FragCoord.y);
  vec2 srcPx = outPx * uScale;
  if (uTaps <= 1) {
    fragColor = vec4(sampleAt(srcPx / uTexSize), 1.0);
    return;
  }
  // Shrinking: average uTaps x uTaps bilinear taps spread over the output pixel's footprint, so
  // every source pixel contributes instead of thin strokes falling between samples.
  vec3 acc = vec3(0.0);
  float n = float(uTaps);
  for (int j = 0; j < 4; j++) {
    if (j >= uTaps) break;
    for (int i = 0; i < 4; i++) {
      if (i >= uTaps) break;
      vec2 off = (vec2(float(i), float(j)) + 0.5) / n - 0.5;
      acc += sampleAt((srcPx + off * uScale) / uTexSize);
    }
  }
  fragColor = vec4(acc / (n * n), 1.0);
}
`;

/** Output sizes within this many pixels of the source are drawn 1:1 (cropping or clamping the
 * last row/column) rather than resampled by a fraction of a pixel. */
const EXACT_FIT_SLACK_PX = 2;

/** Shader uniforms for drawing a `srcW x srcH` picture into an `outW x outH` canvas. */
export function scalePlan(
  srcW: number,
  srcH: number,
  outW: number,
  outH: number,
): { scaleX: number; scaleY: number; taps: number } {
  if (
    Math.abs(outW - srcW) <= EXACT_FIT_SLACK_PX &&
    Math.abs(outH - srcH) <= EXACT_FIT_SLACK_PX
  ) {
    return { scaleX: 1, scaleY: 1, taps: 1 };
  }
  const scaleX = srcW / Math.max(1, outW);
  const scaleY = srcH / Math.max(1, outH);
  const shrink = Math.max(scaleX, scaleY);
  const taps = shrink > 1.001 ? Math.min(4, Math.ceil(shrink - 0.001)) : 1;
  return { scaleX, scaleY, taps };
}

function compileShader(gl: WebGL2RenderingContext, type: number, src: string): WebGLShader | null {
  const shader = gl.createShader(type);
  if (!shader) return null;
  gl.shaderSource(shader, src);
  gl.compileShader(shader);
  if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
    gl.deleteShader(shader);
    return null;
  }
  return shader;
}

function configureLinearClampTexture(gl: WebGL2RenderingContext, tex: WebGLTexture): void {
  gl.bindTexture(gl.TEXTURE_2D, tex);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
}

/** What the last draw showed, so a resize can redraw it from the textures already on the GPU. */
interface DrawnContent {
  /** 0 = RGBA tile texture, 1 = planar YUV textures. */
  mode: 0 | 1;
  /** Visible picture size in source pixels. */
  srcW: number;
  srcH: number;
  /** Allocated size of the RGBA or luma texture (may include encoder padding). */
  texW: number;
  texH: number;
}

export class WebGlTileRenderer {
  private gl: WebGL2RenderingContext | null = null;
  private ctx2d: CanvasRenderingContext2D | null = null;
  private program: WebGLProgram | null = null;
  private texture: WebGLTexture | null = null;
  private yTex: WebGLTexture | null = null;
  private uTex: WebGLTexture | null = null;
  private vTex: WebGLTexture | null = null;
  private vao: WebGLVertexArrayObject | null = null;
  private uModeLoc: WebGLUniformLocation | null = null;
  private uScaleLoc: WebGLUniformLocation | null = null;
  private uTexSizeLoc: WebGLUniformLocation | null = null;
  private uOutHeightLoc: WebGLUniformLocation | null = null;
  private uTapsLoc: WebGLUniformLocation | null = null;
  private texWidth = 0;
  private texHeight = 0;
  private yTexWidth = 0;
  private yTexHeight = 0;
  private uvTexWidth = 0;
  private uvTexHeight = 0;
  private swImageData: ImageData | null = null;
  /** Device pixels the canvas covers on screen; 0 until the first resize observation. */
  private outWidth = 0;
  private outHeight = 0;
  private drawn: DrawnContent | null = null;
  private resizeObserver: ResizeObserver | null = null;

  constructor(private readonly canvas: HTMLCanvasElement) {
    const gl = canvas.getContext('webgl2', {
      alpha: false,
      antialias: false,
      depth: false,
      stencil: false,
      preserveDrawingBuffer: true, // required so canvas.toDataURL() PNG screenshots keep working
      powerPreference: 'high-performance',
    });
    if (gl && this.initWebGl(gl)) {
      this.gl = gl;
      this.observeDisplaySize();
    } else {
      this.ctx2d = canvas.getContext('2d', { alpha: false });
    }
  }

  private initWebGl(gl: WebGL2RenderingContext): boolean {
    const vs = compileShader(gl, gl.VERTEX_SHADER, VERTEX_SHADER);
    const fs = compileShader(gl, gl.FRAGMENT_SHADER, FRAGMENT_SHADER);
    if (!vs || !fs) {
      if (vs) gl.deleteShader(vs);
      if (fs) gl.deleteShader(fs);
      return false;
    }
    const prog = gl.createProgram();
    if (!prog) {
      gl.deleteShader(vs);
      gl.deleteShader(fs);
      return false;
    }
    gl.attachShader(prog, vs);
    gl.attachShader(prog, fs);
    gl.linkProgram(prog);
    gl.deleteShader(vs);
    gl.deleteShader(fs);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
      gl.deleteProgram(prog);
      return false;
    }
    const tex = gl.createTexture();
    const yTex = gl.createTexture();
    const uTex = gl.createTexture();
    const vTex = gl.createTexture();
    const vao = gl.createVertexArray();
    if (!tex || !yTex || !uTex || !vTex || !vao) {
      gl.deleteProgram(prog);
      if (tex) gl.deleteTexture(tex);
      if (yTex) gl.deleteTexture(yTex);
      if (uTex) gl.deleteTexture(uTex);
      if (vTex) gl.deleteTexture(vTex);
      if (vao) gl.deleteVertexArray(vao);
      return false;
    }

    configureLinearClampTexture(gl, tex);
    configureLinearClampTexture(gl, yTex);
    configureLinearClampTexture(gl, uTex);
    configureLinearClampTexture(gl, vTex);

    gl.useProgram(prog);
    gl.uniform1i(gl.getUniformLocation(prog, 'uTexRgba'), 0);
    gl.uniform1i(gl.getUniformLocation(prog, 'uTexY'), 1);
    gl.uniform1i(gl.getUniformLocation(prog, 'uTexU'), 2);
    gl.uniform1i(gl.getUniformLocation(prog, 'uTexV'), 3);

    this.uModeLoc = gl.getUniformLocation(prog, 'uMode');
    this.uScaleLoc = gl.getUniformLocation(prog, 'uScale');
    this.uTexSizeLoc = gl.getUniformLocation(prog, 'uTexSize');
    this.uOutHeightLoc = gl.getUniformLocation(prog, 'uOutHeight');
    this.uTapsLoc = gl.getUniformLocation(prog, 'uTaps');
    this.program = prog;
    this.texture = tex;
    this.yTex = yTex;
    this.uTex = uTex;
    this.vTex = vTex;
    this.vao = vao;
    return true;
  }

  get isGpuAccelerated(): boolean {
    return this.gl !== null;
  }

  /** Tracks the exact device pixels the canvas covers, so the backing store can match them. */
  private observeDisplaySize(): void {
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver((entries) => {
      const entry = entries[entries.length - 1];
      if (!entry) return;
      const box = entry.devicePixelContentBoxSize?.[0];
      const dpr = window.devicePixelRatio || 1;
      const w = box ? box.inlineSize : Math.round(entry.contentRect.width * dpr);
      const h = box ? box.blockSize : Math.round(entry.contentRect.height * dpr);
      this.setOutputSize(w, h);
    });
    try {
      ro.observe(this.canvas, { box: 'device-pixel-content-box' });
    } catch {
      ro.observe(this.canvas);
    }
    this.resizeObserver = ro;
  }

  /** Sets the on-screen size in device pixels and redraws the current picture at that size. */
  setOutputSize(width: number, height: number): void {
    const w = Math.max(0, Math.round(width));
    const h = Math.max(0, Math.round(height));
    if (w === this.outWidth && h === this.outHeight) return;
    this.outWidth = w;
    this.outHeight = h;
    if (this.drawn && this.ensureCanvasSize(this.drawn.srcW, this.drawn.srcH)) {
      this.draw();
    }
  }

  /** Sizes the backing canvas: the on-screen size for WebGL (the shader scales), otherwise the
   * source size (the 2D path writes source pixels and lets CSS scale). */
  private ensureCanvasSize(srcW: number, srcH: number): boolean {
    const useOut = this.gl !== null && this.outWidth > 0 && this.outHeight > 0;
    const safeW = Math.max(1, useOut ? this.outWidth : srcW);
    const safeH = Math.max(1, useOut ? this.outHeight : srcH);
    if (this.canvas.width === safeW && this.canvas.height === safeH) {
      return false;
    }
    this.canvas.width = safeW;
    this.canvas.height = safeH;
    if (this.gl) {
      this.gl.viewport(0, 0, safeW, safeH);
    }
    return true;
  }

  /** Ensures the backing canvas and RGBA GPU texture fit a `(width, height)` source. Returns
   * `true` if the texture was reallocated (its contents are then undefined). */
  ensureSize(width: number, height: number): boolean {
    const safeW = Math.max(1, width);
    const safeH = Math.max(1, height);
    const canvasResized = this.ensureCanvasSize(safeW, safeH);
    const texResized = this.texWidth !== safeW || this.texHeight !== safeH;
    if (!texResized) return this.gl === null && canvasResized;

    this.texWidth = safeW;
    this.texHeight = safeH;

    if (this.gl && this.texture) {
      this.gl.activeTexture(this.gl.TEXTURE0);
      this.gl.bindTexture(this.gl.TEXTURE_2D, this.texture);
      this.gl.pixelStorei(this.gl.UNPACK_ALIGNMENT, 4);
      this.gl.texImage2D(
        this.gl.TEXTURE_2D,
        0,
        this.gl.RGBA8,
        safeW,
        safeH,
        0,
        this.gl.RGBA,
        this.gl.UNSIGNED_BYTE,
        null,
      );
      if (this.drawn?.mode === 0) this.drawn = null;
    }
    return true;
  }

  /** Draws the textures described by `this.drawn` into the whole canvas. */
  private draw(): void {
    const gl = this.gl;
    const d = this.drawn;
    if (!gl || !d || !this.program || !this.vao) return;
    const plan = scalePlan(d.srcW, d.srcH, this.canvas.width, this.canvas.height);
    gl.useProgram(this.program);
    gl.uniform1i(this.uModeLoc, d.mode);
    gl.uniform2f(this.uScaleLoc, plan.scaleX, plan.scaleY);
    gl.uniform2f(this.uTexSizeLoc, d.texW, d.texH);
    gl.uniform1f(this.uOutHeightLoc, this.canvas.height);
    gl.uniform1i(this.uTapsLoc, plan.taps);
    gl.bindVertexArray(this.vao);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
  }

  /** Uploads planar I420/I444 (`Y`/`U`/`V` `R8` textures) directly to GPU and converts on-shader. */
  renderI420(frame: BinarySessionI420Frame): boolean {
    const { displayWidth, displayHeight, yWidth, yHeight, uvWidth, uvHeight, y, u, v } = frame;
    if (
      displayWidth <= 0 ||
      displayHeight <= 0 ||
      yWidth <= 0 ||
      yHeight <= 0 ||
      uvWidth <= 0 ||
      uvHeight <= 0 ||
      y.byteLength < yWidth * yHeight ||
      u.byteLength < uvWidth * uvHeight ||
      v.byteLength < uvWidth * uvHeight
    ) {
      return false;
    }

    this.ensureCanvasSize(displayWidth, displayHeight);

    if (this.gl && this.program && this.yTex && this.uTex && this.vTex && this.vao) {
      const gl = this.gl;
      gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1);

      const yResized = this.yTexWidth !== yWidth || this.yTexHeight !== yHeight;
      gl.activeTexture(gl.TEXTURE1);
      gl.bindTexture(gl.TEXTURE_2D, this.yTex);
      if (yResized) {
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.R8, yWidth, yHeight, 0, gl.RED, gl.UNSIGNED_BYTE, y);
        this.yTexWidth = yWidth;
        this.yTexHeight = yHeight;
      } else {
        gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, yWidth, yHeight, gl.RED, gl.UNSIGNED_BYTE, y);
      }

      const uvResized = this.uvTexWidth !== uvWidth || this.uvTexHeight !== uvHeight;
      gl.activeTexture(gl.TEXTURE2);
      gl.bindTexture(gl.TEXTURE_2D, this.uTex);
      if (uvResized) {
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.R8, uvWidth, uvHeight, 0, gl.RED, gl.UNSIGNED_BYTE, u);
      } else {
        gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, uvWidth, uvHeight, gl.RED, gl.UNSIGNED_BYTE, u);
      }

      gl.activeTexture(gl.TEXTURE3);
      gl.bindTexture(gl.TEXTURE_2D, this.vTex);
      if (uvResized) {
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.R8, uvWidth, uvHeight, 0, gl.RED, gl.UNSIGNED_BYTE, v);
        this.uvTexWidth = uvWidth;
        this.uvTexHeight = uvHeight;
      } else {
        gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, uvWidth, uvHeight, gl.RED, gl.UNSIGNED_BYTE, v);
      }

      this.drawn = {
        mode: 1,
        srcW: displayWidth,
        srcH: displayHeight,
        texW: yWidth,
        texH: yHeight,
      };
      this.draw();
      return true;
    }

    if (this.ctx2d) {
      if (
        !this.swImageData ||
        this.swImageData.width !== displayWidth ||
        this.swImageData.height !== displayHeight
      ) {
        this.swImageData = this.ctx2d.createImageData(displayWidth, displayHeight);
      }
      const out = this.swImageData.data;
      const is444 = uvWidth === yWidth && uvHeight === yHeight;
      for (let row = 0; row < displayHeight; row++) {
        const yRowOff = row * yWidth;
        const uvRowOff = (is444 ? row : row >> 1) * uvWidth;
        const dstRowOff = row * displayWidth * 4;
        for (let col = 0; col < displayWidth; col++) {
          const yVal = Math.max(0, y[yRowOff + col]! - 16) * 298;
          const uvIdx = uvRowOff + (is444 ? col : col >> 1);
          const d = u[uvIdx]! - 128;
          const e = v[uvIdx]! - 128;
          const r = (yVal + 409 * e + 128) >> 8;
          const g = (yVal - 100 * d - 208 * e + 128) >> 8;
          const b = (yVal + 516 * d + 128) >> 8;
          const dst = dstRowOff + col * 4;
          out[dst] = r < 0 ? 0 : r > 255 ? 255 : r;
          out[dst + 1] = g < 0 ? 0 : g > 255 ? 255 : g;
          out[dst + 2] = b < 0 ? 0 : b > 255 ? 255 : b;
          out[dst + 3] = 255;
        }
      }
      this.ctx2d.putImageData(this.swImageData, 0, 0);
      return true;
    }

    return false;
  }

  /** Uploads dirty RGBA tiles directly into VRAM and presents a fullscreen pass. */
  renderTiles(tiles: BinaryTileView[]): boolean {
    if (tiles.length === 0) return false;

    if (this.gl && this.program && this.texture && this.vao) {
      const gl = this.gl;
      gl.activeTexture(gl.TEXTURE0);
      gl.bindTexture(gl.TEXTURE_2D, this.texture);
      gl.pixelStorei(gl.UNPACK_ALIGNMENT, 4);
      for (const tile of tiles) {
        if (
          tile.width <= 0 ||
          tile.height <= 0 ||
          tile.rgba.byteLength !== tile.width * tile.height * 4
        ) {
          continue;
        }
        gl.texSubImage2D(
          gl.TEXTURE_2D,
          0,
          tile.x,
          tile.y,
          tile.width,
          tile.height,
          gl.RGBA,
          gl.UNSIGNED_BYTE,
          tile.rgba,
        );
      }
      this.drawn = {
        mode: 0,
        srcW: this.texWidth,
        srcH: this.texHeight,
        texW: this.texWidth,
        texH: this.texHeight,
      };
      this.draw();
      return true;
    }

    if (this.ctx2d) {
      for (const tile of tiles) {
        if (tile.rgba.byteLength !== tile.width * tile.height * 4) continue;
        const clamped = new Uint8ClampedArray(
          tile.rgba.buffer as ArrayBuffer,
          tile.rgba.byteOffset,
          tile.rgba.byteLength,
        );
        this.ctx2d.putImageData(new ImageData(clamped, tile.width, tile.height), tile.x, tile.y);
      }
      return true;
    }

    return false;
  }

  /** PNG of the current picture at the remote screen's own resolution (not the on-screen size). */
  snapshotPng(): string | null {
    const d = this.drawn;
    if (!this.gl || !d) {
      return this.ctx2d ? this.canvas.toDataURL('image/png') : null;
    }
    const keepW = this.outWidth;
    const keepH = this.outHeight;
    this.outWidth = 0;
    this.outHeight = 0;
    this.ensureCanvasSize(d.srcW, d.srcH);
    this.draw();
    const png = this.canvas.toDataURL('image/png');
    this.outWidth = keepW;
    this.outHeight = keepH;
    this.ensureCanvasSize(d.srcW, d.srcH);
    this.draw();
    return png;
  }

  dispose(): void {
    this.resizeObserver?.disconnect();
    this.resizeObserver = null;
    this.drawn = null;
    if (this.gl) {
      if (this.texture) this.gl.deleteTexture(this.texture);
      if (this.yTex) this.gl.deleteTexture(this.yTex);
      if (this.uTex) this.gl.deleteTexture(this.uTex);
      if (this.vTex) this.gl.deleteTexture(this.vTex);
      if (this.vao) this.gl.deleteVertexArray(this.vao);
      if (this.program) this.gl.deleteProgram(this.program);
      this.texture = null;
      this.yTex = null;
      this.uTex = null;
      this.vTex = null;
      this.vao = null;
      this.program = null;
      this.uModeLoc = null;
      this.uScaleLoc = null;
      this.uTexSizeLoc = null;
      this.uOutHeightLoc = null;
      this.uTapsLoc = null;
      this.gl = null;
    }
    this.swImageData = null;
    this.ctx2d = null;
  }
}
