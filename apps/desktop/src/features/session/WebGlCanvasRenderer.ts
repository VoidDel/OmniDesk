//! Hardware-accelerated WebGL2 GPU texture compositor for incremental RGBA dirty-tile uploads
//! (`gl.texSubImage2D`), eliminating CPU Base64 decoding and `CanvasRenderingContext2D::putImageData`
//! blitting overhead. Falls back cleanly to 2D canvas if WebGL2 is unavailable.

export interface BinaryTileView {
  x: number;
  y: number;
  width: number;
  height: number;
  rgba: Uint8Array;
}

const VERTEX_SHADER = `#version 300 es
out vec2 vUv;
void main() {
  // Fullscreen triangle covering [-1, 1] NDC with top-left UV origin (0, 0)
  vec2 pos = vec2((gl_VertexID << 1) & 2, gl_VertexID & 2);
  vUv = vec2(pos.x, 1.0 - pos.y);
  gl_Position = vec4(pos * 2.0 - 1.0, 0.0, 1.0);
}
`;

const FRAGMENT_SHADER = `#version 300 es
precision mediump float;
in vec2 vUv;
uniform sampler2D uTex;
out vec4 fragColor;
void main() {
  fragColor = texture(uTex, vUv);
}
`;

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

export class WebGlTileRenderer {
  private gl: WebGL2RenderingContext | null = null;
  private ctx2d: CanvasRenderingContext2D | null = null;
  private program: WebGLProgram | null = null;
  private texture: WebGLTexture | null = null;
  private vao: WebGLVertexArrayObject | null = null;
  private texWidth = 0;
  private texHeight = 0;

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
    const vao = gl.createVertexArray();
    if (!tex || !vao) {
      gl.deleteProgram(prog);
      if (tex) gl.deleteTexture(tex);
      if (vao) gl.deleteVertexArray(vao);
      return false;
    }

    gl.bindTexture(gl.TEXTURE_2D, tex);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
    gl.pixelStorei(gl.UNPACK_ALIGNMENT, 4);

    this.program = prog;
    this.texture = tex;
    this.vao = vao;
    return true;
  }

  get isGpuAccelerated(): boolean {
    return this.gl !== null;
  }

  /** Ensures backing canvas and GPU texture match `(width, height)`. Returns `true` if resized. */
  ensureSize(width: number, height: number): boolean {
    const resized =
      this.canvas.width !== width ||
      this.canvas.height !== height ||
      this.texWidth !== width ||
      this.texHeight !== height;
    if (!resized) return false;

    this.canvas.width = width;
    this.canvas.height = height;
    this.texWidth = width;
    this.texHeight = height;

    if (this.gl && this.texture) {
      this.gl.viewport(0, 0, width, height);
      this.gl.bindTexture(this.gl.TEXTURE_2D, this.texture);
      this.gl.texImage2D(
        this.gl.TEXTURE_2D,
        0,
        this.gl.RGBA8,
        width,
        height,
        0,
        this.gl.RGBA,
        this.gl.UNSIGNED_BYTE,
        null,
      );
    }
    return true;
  }

  /** Uploads dirty RGBA tiles directly into VRAM and presents a fullscreen pass. */
  renderTiles(tiles: BinaryTileView[]): boolean {
    if (tiles.length === 0) return false;

    if (this.gl && this.program && this.texture && this.vao) {
      const gl = this.gl;
      gl.bindTexture(gl.TEXTURE_2D, this.texture);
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
      gl.useProgram(this.program);
      gl.bindVertexArray(this.vao);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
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

  dispose(): void {
    if (this.gl) {
      if (this.texture) this.gl.deleteTexture(this.texture);
      if (this.vao) this.gl.deleteVertexArray(this.vao);
      if (this.program) this.gl.deleteProgram(this.program);
      this.texture = null;
      this.vao = null;
      this.program = null;
      this.gl = null;
    }
    this.ctx2d = null;
  }
}
