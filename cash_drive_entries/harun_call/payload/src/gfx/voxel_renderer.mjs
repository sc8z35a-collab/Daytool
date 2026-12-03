// SPDX-License-Identifier: GPL-3.0-or-later
// WebGL2 120Hz 2.5D Orthographic Voxel Rendering Engine
// Implements Q5:A, Q6:A, Q15:A–Q24:A, Q32:A, Q34:A, Q35:A, Q38:A & Novel Ideas #1, #2, #4:
// - KHR_parallel_shader_compile non-blocking warmup + 1px dummy draw (zero shader stutter)
// - ResizeObserver('device-pixel-content-box') exact integer voxel scaling
// - MRT G-Buffer + gl.invalidateFramebuffer() tile-GPU bandwidth optimization (Adreno 825)
// - 64x64 GPU Thermal Cellular Automaton PDE (Palace Gold <-> Frosted Cryo Drugstore)
// - 2D Radiance Cascades 4-tier GI + Selective HDR Bloom + ACES Filmic + Display-P3
// - Zero-GC Fixed TypedArray Instanced Voxel Debris Pool (4,096 cubes + magnetic rebuild)
// - 120Hz Hierarchical Bone Rig + Secondary Jiggle + Audio RMS Lip-Sync
// - 4-Tier 120Hz-First Dynamic Quality Scaler driven by frame p95 & runtime.heartbeat FPS
// - 360-degree Bestiary Viewer Turntable & Shatter Test + webglcontextlost recovery

import { FONT_METRICS } from "../../gen/font_metrics.mjs";
import { loadVerifiedBinaryPack } from "../audio/bytepack.mjs";
import { CHARACTERS } from "../core/catalog.mjs";
import {
  computeIntegerVirtualViewport,
  mat4Create,
  mat4Identity,
  mat4LookAt,
  mat4Mul,
  mat4Ortho,
  mat4PartTransform,
} from "./math.mjs";
import {
  BLOOM_FS,
  COMPOSITE_ACES_FS,
  DEBRIS_GBUFFER_FS,
  DEBRIS_GBUFFER_VS,
  DEFERRED_PBR_FS,
  FULLSCREEN_VS,
  HUD_2D_FS,
  HUD_2D_VS,
  RC_GI_FS,
  SHADOW_FS,
  SHADOW_VS,
  THERMAL_PDE_FS,
  VOXEL_GBUFFER_FS,
  VOXEL_GBUFFER_VS,
} from "./shaders.mjs";

const MAX_DEBRIS = 4096;
const DEBRIS_STRIDE = 11; // pos(3), scale(1), color(3), em(1), rot(3)
const HUD_MAX_VERTS = 16384;
const HUD_FLOATS_PER_VERT = 9; // x, y, u, v, r, g, b, a, mode

// Unit cube geometry (36 vertices: pos xyz + normal xyz) for instanced debris cubes
function buildUnitCubeVerts() {
  const faces = [
    [[0.5,-0.5,0.5],[0.5,-0.5,-0.5],[0.5,0.5,-0.5],[0.5,0.5,0.5],[1,0,0]],
    [[-0.5,-0.5,-0.5],[-0.5,-0.5,0.5],[-0.5,0.5,0.5],[-0.5,0.5,-0.5],[-1,0,0]],
    [[-0.5,0.5,0.5],[0.5,0.5,0.5],[0.5,0.5,-0.5],[-0.5,0.5,-0.5],[0,1,0]],
    [[-0.5,-0.5,-0.5],[0.5,-0.5,-0.5],[0.5,-0.5,0.5],[-0.5,0.5,0.5],[0,-1,0]], // fixed below
    [[-0.5,-0.5,0.5],[0.5,-0.5,0.5],[0.5,0.5,0.5],[-0.5,0.5,0.5],[0,0,1]],
    [[0.5,-0.5,-0.5],[-0.5,-0.5,-0.5],[-0.5,0.5,-0.5],[0.5,0.5,-0.5],[0,0,-1]],
  ];
  faces[3] = [[-0.5,-0.5,-0.5],[0.5,-0.5,-0.5],[0.5,-0.5,0.5],[-0.5,-0.5,0.5],[0,-1,0]];
  const out = new Float32Array(36 * 6);
  let k = 0;
  for (const f of faces) {
    const [p0, p1, p2, p3, n] = f;
    for (const p of [p0, p1, p2, p0, p2, p3]) {
      out[k++] = p[0]; out[k++] = p[1]; out[k++] = p[2];
      out[k++] = n[0]; out[k++] = n[1]; out[k++] = n[2];
    }
  }
  return out;
}

export function invertMat4(out, a) {
  const a00=a[0],a01=a[1],a02=a[2],a03=a[3],a10=a[4],a11=a[5],a12=a[6],a13=a[7],
        a20=a[8],a21=a[9],a22=a[10],a23=a[11],a30=a[12],a31=a[13],a32=a[14],a33=a[15];
  const b00=a00*a11-a01*a10,b01=a00*a12-a02*a10,b02=a00*a13-a03*a10,
        b03=a01*a12-a02*a11,b04=a01*a13-a03*a11,b05=a02*a13-a03*a12,
        b06=a20*a31-a21*a30,b07=a20*a32-a22*a30,b08=a20*a33-a23*a30,
        b09=a21*a32-a22*a31,b10=a21*a33-a23*a31,b11=a22*a33-a23*a32;
  let det = b00*b11-b01*b10+b02*b09+b03*b08-b04*b07+b05*b06;
  if (!Number.isFinite(det) || Math.abs(det) < 1e-12) return mat4Identity(out);
  det = 1 / det;
  out[0]=(a11*b11-a12*b10+a13*b09)*det; out[1]=(a02*b10-a01*b11-a03*b09)*det;
  out[2]=(a31*b05-a32*b04+a33*b03)*det; out[3]=(a22*b04-a21*b05-a23*b03)*det;
  out[4]=(a12*b08-a10*b11-a13*b07)*det; out[5]=(a00*b11-a02*b08+a03*b07)*det;
  out[6]=(a32*b02-a30*b05-a33*b01)*det; out[7]=(a20*b05-a22*b02+a23*b01)*det;
  out[8]=(a10*b10-a11*b08+a13*b06)*det; out[9]=(a01*b08-a00*b10-a03*b06)*det;
  out[10]=(a30*b04-a31*b02+a33*b00)*det; out[11]=(a21*b02-a20*b04-a23*b00)*det;
  out[12]=(a11*b07-a10*b09-a12*b06)*det; out[13]=(a00*b09-a01*b07+a02*b06)*det;
  out[14]=(a31*b01-a30*b03-a32*b00)*det; out[15]=(a20*b03-a21*b01+a22*b00)*det;
  return out;
}

export class VoxelRenderer {
  constructor(canvas) {
    this.canvas = canvas;
    this.gl = null;
    this.contextLost = false;
    this._gpuReady = false;
    this._rebuildToken = 0;
    this.displayP3Active = false;
    this.floatFboSupported = false;
    this.voxelTransport = "unloaded";

    this.devW = 1080;
    this.devH = 2400;
    this.vpInfo = computeIntegerVirtualViewport(1080, 2400, 360);

    // 4-Tier 120Hz-First Quality Scaler (Q6:A, Q24:A)
    this.qualityTier = 0; // 0=Ultra, 1=High, 2=Balanced, 3=LowThermal
    this.qualityOverride = "auto";
    this.frameTimes = new Float32Array(60);
    this.frameTimesScratch = new Float32Array(60);
    this.frameCursor = 0;
    this.frameSampleCount = 0;
    this.frameP95Ms = 6.0;
    this.hostEffectiveFps = 120;
    this.frameCounter = 0;

    // Asset buffers & catalog
    this.voxelCatalog = null;
    this.voxelRawBytes = null;
    this.voxelVbo = null;
    this.voxelVao = null;
    this.debrisCubeVbo = null;
    this.debrisInstVbo = null;
    this.debrisVao = null;
    this.fsVao = null;
    this.hudVbo = null;
    this.hudVao = null;
    this.fontTex = null;
    this._resizeObserver = null;
    this._onContextLost = null;
    this._onContextRestored = null;

    // Programs & FBOs
    this.progs = {};
    this.fbos = {};
    this.thermalPing = 0;
    this.pendingThermalInject = [0.5, 0.5, 0.25, 0.0];

    // Zero-GC Debris Pool (4,096 physical cubes — Q20:A)
    this.debrisCount = 0;
    this.debrisWriteCursor = 0;
    this.debrisInstData = new Float32Array(MAX_DEBRIS * DEBRIS_STRIDE);
    this.debrisVel = new Float32Array(MAX_DEBRIS * 3);
    this.debrisHome = new Float32Array(MAX_DEBRIS * 3);
    this.debrisLife = new Float32Array(MAX_DEBRIS);
    this.debrisRebuilding = false;
    this.debrisRebuildTimer = 0;

    // Reusable matrices & light uniform buffers (zero-GC at 120Hz)
    this.mProj = mat4Create();
    this.mView = mat4Create();
    this.mVP = mat4Create();
    this.mInvVP = mat4Create();
    this.mLightProj = mat4Create();
    this.mLightView = mat4Create();
    this.mLightVP = mat4Create();
    this.mIdentity = mat4Create();
    this.mModel = mat4Create();
    this.partMatsFlat = new Float32Array(5 * 16);
    this.mTmp = mat4Create();
    this.lightPosRad = new Float32Array(40);
    this.lightColInt = new Float32Array(40);

    // Camera & visual state
    this.shakeAmp = 0;
    this.hitStopTimer = 0;
    this.feverFlash = 0;
    this.cryoMix = 0;
    this.summonPopAnim = 1.0;
    this.flashLights = []; // transient dynamic burst lights

    // 360-degree Bestiary Viewer & Replay Free-Camera state (Q38:A, Idea #3)
    this.viewerMode = false;
    this.orbitYaw = 0.0;
    this.orbitPitch = 0.42;
    this.orbitZoom = 1.0;
    this.lightingPreset = "palace"; // palace | cryo | studio

    // Layer-3 Independent HUD batch buffer (zero-GC per frame)
    this.hudVerts = new Float32Array(HUD_MAX_VERTS * HUD_FLOATS_PER_VERT);
    this.hudVertCount = 0;
  }

  /** Initializes WebGL2 context, loads voxel+font assets, and prewarms all shaders asynchronously. */
  async init(onProgress = null) {
    // MDN WebGL Best Practices: keep default alpha:true to avoid expensive RGB-over-RGBA emulation
    const gl = this.canvas.getContext("webgl2", {
      alpha: true,
      antialias: false,
      depth: false,
      stencil: false,
      powerPreference: "high-performance",
      preserveDrawingBuffer: false,
    });
    if (!gl) {
      throw new Error("WebGL2 context unavailable");
    }
    this.gl = gl;

    this._onContextLost = (e) => {
      e.preventDefault();
      this.contextLost = true;
      this._gpuReady = false;
      this._rebuildToken++;
    };
    this._onContextRestored = () => {
      this._gpuReady = false;
      this.contextLost = false;
      this._rebuildGpuState().catch(() => {});
    };
    this.canvas.addEventListener("webglcontextlost", this._onContextLost);
    this.canvas.addEventListener("webglcontextrestored", this._onContextRestored);

    this._initGlCapabilities();

    if (onProgress) onProgress(0.15, "シェーダ並列コンパイル中...");
    await this._compileAllProgramsParallel(onProgress);

    if (onProgress) onProgress(0.55, "2D ボクセル資産展開中...");
    const voxMod = await import("../../gen/voxels_pack.mjs");
    this.voxelCatalog = voxMod.VOXEL_CATALOG;
    const packed = await loadVerifiedBinaryPack({
      pngUrl: "gen/voxels_pack.png",
      fallbackBase64: voxMod.VOXEL_BIN_B64,
      expectedCrc32: voxMod.VOXEL_BIN_CRC32,
    });
    this.voxelRawBytes = packed.bytes;
    this.voxelTransport = packed.transport;

    if (onProgress) onProgress(0.75, "ボクセル日本語フォント読込中...");
    await this._loadFontTexture("gen/font_atlas.png");

    this._setupGeometryBuffers();
    this._setupResizeObserver();
    this._allocateFramebuffers();

    if (onProgress) onProgress(0.92, "GPU パイプライン事前確定中...");
    this._runDummyPrewarmDraw();
    this._gpuReady = !this.contextLost && !!this.gl;
    if (onProgress) onProgress(1.0, "準備完了");
    return {
      displayP3: this.displayP3Active,
      floatFbo: this.floatFboSupported,
      voxelTransport: this.voxelTransport,
      virtualViewport: this.vpInfo,
    };
  }

  _initGlCapabilities() {
    const gl = this.gl;
    if (!gl) return;
    // Display-P3 wide color gamut (WebView Android 104+ — Q18:A)
    try {
      if ("drawingBufferColorSpace" in gl) {
        gl.drawingBufferColorSpace = "display-p3";
        this.displayP3Active = gl.drawingBufferColorSpace === "display-p3";
      }
    } catch {
      this.displayP3Active = false;
    }

    // Float render target extension check (MDN Best Practices)
    const extFloat = gl.getExtension("EXT_color_buffer_float");
    const extHalf = gl.getExtension("EXT_color_buffer_half_float");
    this.floatFboSupported = !!(extFloat || extHalf);

    const extProvoking = gl.getExtension("WEBGL_provoking_vertex");
    if (extProvoking) {
      extProvoking.provokingVertexWEBGL(extProvoking.FIRST_VERTEX_CONVENTION_WEBGL);
    }
  }

  _deleteGpuObjects() {
    const gl = this.gl;
    if (!gl) return;
    this._deleteFbos();
    for (const p of Object.values(this.progs)) {
      if (p?.prog) gl.deleteProgram(p.prog);
    }
    this.progs = {};
    for (const buf of [this.voxelVbo, this.debrisCubeVbo, this.debrisInstVbo, this.hudVbo]) {
      if (buf) gl.deleteBuffer(buf);
    }
    this.voxelVbo = this.debrisCubeVbo = this.debrisInstVbo = this.hudVbo = null;
    for (const vao of [this.voxelVao, this.debrisVao, this.fsVao, this.hudVao]) {
      if (vao) gl.deleteVertexArray(vao);
    }
    this.voxelVao = this.debrisVao = this.fsVao = this.hudVao = null;
    if (this.fontTex) {
      gl.deleteTexture(this.fontTex);
      this.fontTex = null;
    }
  }

  dispose() {
    this._rebuildToken++;
    this._gpuReady = false;
    if (this._resizeObserver) {
      this._resizeObserver.disconnect();
      this._resizeObserver = null;
    }
    if (this.canvas && this._onContextLost) {
      this.canvas.removeEventListener("webglcontextlost", this._onContextLost);
      this._onContextLost = null;
    }
    if (this.canvas && this._onContextRestored) {
      this.canvas.removeEventListener("webglcontextrestored", this._onContextRestored);
      this._onContextRestored = null;
    }
    this._deleteGpuObjects();
    this.gl = null;
  }

  async _rebuildGpuState() {
    const token = ++this._rebuildToken;
    this._gpuReady = false;
    if (!this.gl || this.contextLost) return;
    this._deleteGpuObjects();
    this._initGlCapabilities();
    await this._compileAllProgramsParallel(null);
    if (token !== this._rebuildToken || !this.gl || this.contextLost) return;
    await this._loadFontTexture("gen/font_atlas.png");
    if (token !== this._rebuildToken || !this.gl || this.contextLost) return;
    this._setupGeometryBuffers();
    this._allocateFramebuffers();
    this._runDummyPrewarmDraw();
    if (token === this._rebuildToken && this.gl && !this.contextLost) {
      this._gpuReady = true;
    }
  }

  /** Q35:A KHR_parallel_shader_compile non-blocking parallel compile & link! */
  async _compileAllProgramsParallel(onProgress) {
    const gl = this.gl;
    const extPar = gl.getExtension("KHR_parallel_shader_compile");
    const specs = [
      ["thermal", FULLSCREEN_VS, THERMAL_PDE_FS],
      ["shadow", SHADOW_VS, SHADOW_FS],
      ["voxel", VOXEL_GBUFFER_VS, VOXEL_GBUFFER_FS],
      ["debris", DEBRIS_GBUFFER_VS, DEBRIS_GBUFFER_FS],
      ["pbr", FULLSCREEN_VS, DEFERRED_PBR_FS],
      ["rcgi", FULLSCREEN_VS, RC_GI_FS],
      ["bloom", FULLSCREEN_VS, BLOOM_FS],
      ["composite", FULLSCREEN_VS, COMPOSITE_ACES_FS],
      ["hud", HUD_2D_VS, HUD_2D_FS],
    ];

    // Step 1: Fire all shader compiles first (no getShaderParameter blocking!)
    const compiled = specs.map(([name, vsSrc, fsSrc]) => {
      const vs = gl.createShader(gl.VERTEX_SHADER);
      gl.shaderSource(vs, vsSrc);
      gl.compileShader(vs);
      const fs = gl.createShader(gl.FRAGMENT_SHADER);
      gl.shaderSource(fs, fsSrc);
      gl.compileShader(fs);
      const prog = gl.createProgram();
      gl.attachShader(prog, vs);
      gl.attachShader(prog, fs);
      return { name, vs, fs, prog };
    });

    // Step 2: Link all programs in parallel
    for (const item of compiled) {
      gl.linkProgram(item.prog);
    }

    // Step 3: Non-blocking poll via COMPLETION_STATUS_KHR
    if (extPar) {
      for (let attempt = 0; attempt < 180; attempt++) {
        let ready = 0;
        for (const item of compiled) {
          if (gl.getProgramParameter(item.prog, extPar.COMPLETION_STATUS_KHR)) ready++;
        }
        if (onProgress) onProgress(0.15 + 0.38 * (ready / compiled.length), "シェーダ並列最適化中...");
        if (ready === compiled.length) break;
        await new Promise((r) => requestAnimationFrame(r));
      }
    }

    // Step 4: Verify LINK_STATUS only after completion, cache uniform locations, eagerly delete shader handles
    try {
      for (const item of compiled) {
        if (!gl.getProgramParameter(item.prog, gl.LINK_STATUS)) {
          const log = gl.getProgramInfoLog(item.prog);
          const vsLog = gl.getShaderInfoLog(item.vs);
          const fsLog = gl.getShaderInfoLog(item.fs);
          throw new Error(`Shader link failed (${item.name}): ${log}\nVS:${vsLog}\nFS:${fsLog}`);
        }
      }
      for (const item of compiled) {
        gl.deleteShader(item.vs);
        gl.deleteShader(item.fs);
        this.progs[item.name] = this._wrapProgram(item.prog);
      }
    } catch (err) {
      for (const item of compiled) {
        gl.deleteShader(item.vs);
        gl.deleteShader(item.fs);
        gl.deleteProgram(item.prog);
      }
      throw err;
    }
  }

  _wrapProgram(prog) {
    const gl = this.gl;
    const uniforms = {};
    const count = gl.getProgramParameter(prog, gl.ACTIVE_UNIFORMS);
    for (let i = 0; i < count; i++) {
      const info = gl.getActiveUniform(prog, i);
      if (!info) continue;
      const cleanName = info.name.replace(/\[0\]$/, "");
      uniforms[cleanName] = gl.getUniformLocation(prog, info.name);
    }
    return { prog, u: uniforms };
  }

  _loadFontTexture(url) {
    const expectedGl = this.gl;
    return new Promise((resolve, reject) => {
      const img = new Image();
      img.onload = async () => {
        try {
          if (typeof img.decode === "function") await img.decode().catch(() => {});
          if (!this.gl || this.gl !== expectedGl || this.contextLost) {
            reject(new Error("WebGL context unavailable after font atlas load"));
            return;
          }
          if (!(img.naturalWidth > 0) || !(img.naturalHeight > 0)) {
            reject(new Error("Invalid font atlas dimensions"));
            return;
          }
          const gl = this.gl;
          if (this.fontTex) {
            gl.deleteTexture(this.fontTex);
            this.fontTex = null;
          }
          const tex = gl.createTexture();
          gl.bindTexture(gl.TEXTURE_2D, tex);
          gl.texStorage2D(gl.TEXTURE_2D, 1, gl.RGBA8, img.naturalWidth, img.naturalHeight);
          gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, gl.RGBA, gl.UNSIGNED_BYTE, img);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
          this.fontTex = tex;
          resolve();
        } catch (err) {
          reject(err);
        }
      };
      img.onerror = () => reject(new Error(`Font atlas failed: ${url}`));
      img.onabort = () => reject(new Error(`Font atlas aborted: ${url}`));
      img.src = url;
    });
  }

  _setupGeometryBuffers() {
    const gl = this.gl;
    // 1. Static packed 16-byte voxel vertex buffer (palace + all 10 characters)
    this.voxelVbo = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, this.voxelVbo);
    gl.bufferData(gl.ARRAY_BUFFER, this.voxelRawBytes, gl.STATIC_DRAW);

    this.voxelVao = gl.createVertexArray();
    gl.bindVertexArray(this.voxelVao);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.voxelVbo);
    // loc 0: int16x3 posFixed -> float
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 3, gl.SHORT, false, 16, 0);
    // loc 1: uint16 flags -> uint
    gl.enableVertexAttribArray(1);
    gl.vertexAttribIPointer(1, 1, gl.UNSIGNED_SHORT, 16, 6);
    // loc 2: uint8x4 color+matFlags -> normalized
    gl.enableVertexAttribArray(2);
    gl.vertexAttribPointer(2, 4, gl.UNSIGNED_BYTE, true, 16, 8);
    // loc 3: uint8x4 metallic, roughness, emissive, translucency -> normalized
    gl.enableVertexAttribArray(3);
    gl.vertexAttribPointer(3, 4, gl.UNSIGNED_BYTE, true, 16, 12);

    // 2. Instanced 3D Voxel Debris VAO
    this.debrisCubeVbo = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, this.debrisCubeVbo);
    gl.bufferData(gl.ARRAY_BUFFER, buildUnitCubeVerts(), gl.STATIC_DRAW);

    this.debrisInstVbo = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, this.debrisInstVbo);
    gl.bufferData(gl.ARRAY_BUFFER, this.debrisInstData.byteLength, gl.DYNAMIC_DRAW);

    this.debrisVao = gl.createVertexArray();
    gl.bindVertexArray(this.debrisVao);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.debrisCubeVbo);
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 3, gl.FLOAT, false, 24, 0);
    gl.enableVertexAttribArray(1);
    gl.vertexAttribPointer(1, 3, gl.FLOAT, false, 24, 12);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.debrisInstVbo);
    const instStride = DEBRIS_STRIDE * 4;
    gl.enableVertexAttribArray(2);
    gl.vertexAttribPointer(2, 4, gl.FLOAT, false, instStride, 0);
    gl.vertexAttribDivisor(2, 1);
    gl.enableVertexAttribArray(3);
    gl.vertexAttribPointer(3, 4, gl.FLOAT, false, instStride, 16);
    gl.vertexAttribDivisor(3, 1);
    gl.enableVertexAttribArray(4);
    gl.vertexAttribPointer(4, 3, gl.FLOAT, false, instStride, 32);
    gl.vertexAttribDivisor(4, 1);

    // 3. Fullscreen Triangle empty VAO
    this.fsVao = gl.createVertexArray();

    // 4. Layer-3 HUD dynamic VAO
    this.hudVbo = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, this.hudVbo);
    gl.bufferData(gl.ARRAY_BUFFER, this.hudVerts.byteLength, gl.STREAM_DRAW);
    this.hudVao = gl.createVertexArray();
    gl.bindVertexArray(this.hudVao);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.hudVbo);
    const hs = HUD_FLOATS_PER_VERT * 4;
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 2, gl.FLOAT, false, hs, 0);
    gl.enableVertexAttribArray(1);
    gl.vertexAttribPointer(1, 2, gl.FLOAT, false, hs, 8);
    gl.enableVertexAttribArray(2);
    gl.vertexAttribPointer(2, 4, gl.FLOAT, false, hs, 16);
    gl.enableVertexAttribArray(3);
    gl.vertexAttribPointer(3, 1, gl.FLOAT, false, hs, 32);
    gl.bindVertexArray(null);
  }

  _setupResizeObserver() {
    if (this._resizeObserver) {
      this._resizeObserver.disconnect();
      this._resizeObserver = null;
    }
    const updateSize = (w, h) => {
      if (w < 64 || h < 64) return;
      if (w === this.devW && h === this.devH) return;
      this.devW = w;
      this.devH = h;
      this.canvas.width = w;
      this.canvas.height = h;
      const baseW = this.qualityTier >= 2 ? 320 : 360;
      this.vpInfo = computeIntegerVirtualViewport(w, h, baseW);
      if (this.gl && !this.contextLost) {
        this._allocateFramebuffers();
      }
    };

    const rect = this.canvas.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    updateSize(Math.round(rect.width * dpr) || 1080, Math.round(rect.height * dpr) || 2400);

    if (typeof ResizeObserver !== "undefined") {
      const ro = new ResizeObserver((entries) => {
        for (const entry of entries) {
          if (entry.devicePixelContentBoxSize && entry.devicePixelContentBoxSize[0]) {
            const box = entry.devicePixelContentBoxSize[0];
            updateSize(Math.round(box.inlineSize), Math.round(box.blockSize));
          } else {
            const cr = entry.contentRect;
            const ratio = window.devicePixelRatio || 1;
            updateSize(Math.round(cr.width * ratio), Math.round(cr.height * ratio));
          }
        }
      });
      try {
        ro.observe(this.canvas, { box: "device-pixel-content-box" });
      } catch {
        ro.observe(this.canvas);
      }
      this._resizeObserver = ro;
    }
  }

  _createTex(internalFmt, w, h, filter = this.gl.NEAREST) {
    const gl = this.gl;
    const t = gl.createTexture();
    gl.bindTexture(gl.TEXTURE_2D, t);
    gl.texStorage2D(gl.TEXTURE_2D, 1, internalFmt, w, h); // levels=1 avoids +33% mip overhead!
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, filter);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, filter);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    return t;
  }

  _deleteFbos() {
    const gl = this.gl;
    for (const item of Object.values(this.fbos)) {
      if (item.fbo) gl.deleteFramebuffer(item.fbo);
      for (const tex of item.textures || []) gl.deleteTexture(tex);
    }
    this.fbos = {};
  }

  _allocateFramebuffers() {
    const gl = this.gl;
    this._deleteFbos();
    const hdrFmt = this.floatFboSupported ? gl.RGBA16F : gl.RGBA8;
    const { virtW, virtH } = this.vpInfo;
    const giW = Math.max(64, virtW >> 1);
    const giH = Math.max(64, virtH >> 1);
    const bloomW = Math.max(48, virtW >> 2);
    const bloomH = Math.max(48, virtH >> 2);
    const shSize = this.qualityTier >= 2 ? 256 : 512;

    // 1. 64x64 Thermal PDE ping-pong FBOs (Novel Idea #1)
    for (let i = 0; i < 2; i++) {
      const fbo = gl.createFramebuffer();
      const tex = this._createTex(gl.RGBA8, 64, 64, gl.LINEAR);
      gl.bindFramebuffer(gl.FRAMEBUFFER, fbo);
      gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, tex, 0);
      gl.clearColor(0.58, 0.0, 0.0, 1.0); // slight warm Baghdad golden initial temp
      gl.clear(gl.COLOR_BUFFER_BIT);
      this.fbos[`thermal${i}`] = { fbo, tex, textures: [tex], w: 64, h: 64 };
    }

    // 2. Shadow Map FBO
    {
      const fbo = gl.createFramebuffer();
      const depthTex = this._createTex(gl.DEPTH_COMPONENT24, shSize, shSize, gl.NEAREST);
      gl.bindFramebuffer(gl.FRAMEBUFFER, fbo);
      gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.TEXTURE_2D, depthTex, 0);
      gl.drawBuffers([gl.NONE]);
      this.fbos.shadow = { fbo, depthTex, textures: [depthTex], w: shSize, h: shSize };
    }

    // 3. MRT G-Buffer FBO (RT0 Albedo+Metal, RT1 Normal+Rough+AO, RT2 Emissive+Trans, Depth24)
    {
      const fbo = gl.createFramebuffer();
      const rt0 = this._createTex(gl.RGBA8, virtW, virtH, gl.NEAREST);
      const rt1 = this._createTex(hdrFmt, virtW, virtH, gl.NEAREST);
      const rt2 = this._createTex(hdrFmt, virtW, virtH, gl.NEAREST);
      const depth = this._createTex(gl.DEPTH_COMPONENT24, virtW, virtH, gl.NEAREST);
      gl.bindFramebuffer(gl.FRAMEBUFFER, fbo);
      gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, rt0, 0);
      gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT1, gl.TEXTURE_2D, rt1, 0);
      gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT2, gl.TEXTURE_2D, rt2, 0);
      gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.TEXTURE_2D, depth, 0);
      gl.drawBuffers([gl.COLOR_ATTACHMENT0, gl.COLOR_ATTACHMENT1, gl.COLOR_ATTACHMENT2]);
      this.fbos.gbuf = { fbo, rt0, rt1, rt2, depth, textures: [rt0, rt1, rt2, depth], w: virtW, h: virtH };
      if (this.floatFboSupported && gl.checkFramebufferStatus(gl.FRAMEBUFFER) !== gl.FRAMEBUFFER_COMPLETE) {
        this.floatFboSupported = false;
        this._allocateFramebuffers();
        return;
      }
    }

    // 4. HDR Lit Scene FBO
    {
      const fbo = gl.createFramebuffer();
      const tex = this._createTex(hdrFmt, virtW, virtH, gl.NEAREST);
      gl.bindFramebuffer(gl.FRAMEBUFFER, fbo);
      gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, tex, 0);
      this.fbos.hdr = { fbo, tex, textures: [tex], w: virtW, h: virtH };
      if (this.floatFboSupported && gl.checkFramebufferStatus(gl.FRAMEBUFFER) !== gl.FRAMEBUFFER_COMPLETE) {
        this.floatFboSupported = false;
        this._allocateFramebuffers();
        return;
      }
    }

    // 5. 2D Radiance Cascades GI Ping-Pong FBOs
    for (let i = 0; i < 2; i++) {
      const fbo = gl.createFramebuffer();
      const tex = this._createTex(hdrFmt, giW, giH, gl.LINEAR);
      gl.bindFramebuffer(gl.FRAMEBUFFER, fbo);
      gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, tex, 0);
      gl.clearColor(0, 0, 0, 1);
      gl.clear(gl.COLOR_BUFFER_BIT);
      this.fbos[`gi${i}`] = { fbo, tex, textures: [tex], w: giW, h: giH };
    }

    // 6. Dual-Filter Bloom FBOs
    for (let i = 0; i < 2; i++) {
      const fbo = gl.createFramebuffer();
      const bw = i === 0 ? bloomW : Math.max(32, bloomW >> 1);
      const bh = i === 0 ? bloomH : Math.max(32, bloomH >> 1);
      const tex = this._createTex(hdrFmt, bw, bh, gl.LINEAR);
      gl.bindFramebuffer(gl.FRAMEBUFFER, fbo);
      gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, tex, 0);
      gl.clearColor(0, 0, 0, 1);
      gl.clear(gl.COLOR_BUFFER_BIT);
      this.fbos[`bloom${i}`] = { fbo, tex, textures: [tex], w: bw, h: bh };
    }
    gl.bindFramebuffer(gl.FRAMEBUFFER, null);
  }

  _runDummyPrewarmDraw() {
    const gl = this.gl;
    gl.viewport(0, 0, 1, 1);
    gl.bindVertexArray(this.fsVao);
    for (const key of ["thermal", "pbr", "rcgi", "bloom", "composite"]) {
      gl.useProgram(this.progs[key].prog);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    }
    gl.bindVertexArray(null);
    gl.flush();
  }

  // --- Gameplay Visual FX Triggers ---
  injectThermalBurst(normX, normZ, radius, delta) {
    this.pendingThermalInject = [normX, normZ, radius, delta];
  }

  triggerCameraPunch(shake, hitStopSec = 0) {
    this.shakeAmp = Math.max(this.shakeAmp, shake);
    this.hitStopTimer = Math.max(this.hitStopTimer, hitStopSec);
  }

  triggerSummonBurst(charId, element, originX = 0, originY = 1, originZ = -2, shatterFirst = false) {
    this.summonPopAnim = 0.0;
    const col =
      element === "cryo" ? [0.22, 0.88, 1.0] : element === "heat" ? [1.0, 0.36, 0.14] : [1.0, 0.82, 0.25];
    if (this.flashLights.length >= 16) {
      this.flashLights.shift();
    }
    this.flashLights.push({ x: originX, y: originY + 12, z: originZ + 4, r: 34, col, intensity: 2.8, life: 0.45 });
    if (shatterFirst) {
      this.spawnCharacterShatter(charId, originX, originY, originZ, 1.15);
    } else {
      this.spawnSparkles(originX, originY + 10, originZ, col, 36);
    }
  }

  /** Q20:A Full Voxel Physical Collapse & Reconstruction using exact sculpted character cells! */
  spawnCharacterShatter(charId, ox = 0, oy = 1, oz = -2, power = 1.0, rebuildAfter = false) {
    const chars = this.voxelCatalog?.characters;
    const ch = chars && Object.hasOwn(chars, charId) ? chars[charId] : null;
    if (!ch || !ch.debris) return;
    const cap = this.qualityTier === 0 ? MAX_DEBRIS : this.qualityTier === 1 ? 2048 : this.qualityTier === 2 ? 1024 : 320;
    const cells = ch.debris;
    for (let i = 0; i < cells.length; i++) {
      let idx;
      if (this.debrisCount < cap) {
        idx = this.debrisCount++;
      } else {
        // Ring overwrite oldest particle without truncating active pool count
        idx = this.debrisWriteCursor % cap;
        this.debrisWriteCursor = (idx + 1) % cap;
      }
      const [cx, cy, cz, r, g, b, em] = cells[i];
      const wx = ox + cx * 0.65;
      const wy = oy + cy * 0.65;
      const wz = oz + cz * 0.65;
      const base = idx * DEBRIS_STRIDE;
      this.debrisInstData[base] = wx;
      this.debrisInstData[base + 1] = wy;
      this.debrisInstData[base + 2] = wz;
      this.debrisInstData[base + 3] = 0.65;
      this.debrisInstData[base + 4] = r / 255;
      this.debrisInstData[base + 5] = g / 255;
      this.debrisInstData[base + 6] = b / 255;
      this.debrisInstData[base + 7] = Math.max(0.2, em / 255);
      this.debrisInstData[base + 8] = 0;
      this.debrisInstData[base + 9] = 0;
      this.debrisInstData[base + 10] = 0;

      const vb = idx * 3;
      const ang = (i * 2.39996) % 6.28318;
      const spd = (8 + (i % 9) * 2.4) * power;
      this.debrisVel[vb] = Math.cos(ang) * spd;
      this.debrisVel[vb + 1] = (10 + (i % 7) * 2.8) * power;
      this.debrisVel[vb + 2] = Math.sin(ang) * spd;
      this.debrisHome[vb] = wx;
      this.debrisHome[vb + 1] = wy;
      this.debrisHome[vb + 2] = wz;
      this.debrisLife[idx] = rebuildAfter ? 2.6 : 3.2;
    }
    this.debrisRebuilding = rebuildAfter;
    this.debrisRebuildTimer = rebuildAfter ? 0.95 : 0;
  }

  spawnSparkles(ox, oy, oz, rgb, count = 24) {
    const cap = this.qualityTier >= 3 ? 256 : MAX_DEBRIS;
    for (let i = 0; i < count && this.debrisCount < cap; i++) {
      const idx = this.debrisCount++;
      const sx = ox + ((i % 7) - 3) * 0.9;
      const sy = oy + ((i % 5) - 2) * 0.9;
      const sz = oz + (((i * 3) % 7) - 3) * 0.8;
      const base = idx * DEBRIS_STRIDE;
      this.debrisInstData[base] = sx;
      this.debrisInstData[base + 1] = sy;
      this.debrisInstData[base + 2] = sz;
      this.debrisInstData[base + 3] = 0.45;
      this.debrisInstData[base + 4] = rgb[0];
      this.debrisInstData[base + 5] = rgb[1];
      this.debrisInstData[base + 6] = rgb[2];
      this.debrisInstData[base + 7] = 0.95;
      this.debrisInstData[base + 8] = i;
      this.debrisInstData[base + 9] = i * 0.7;
      this.debrisInstData[base + 10] = 0;

      const vb = idx * 3;
      const ang = i * 1.618 * 6.283;
      this.debrisVel[vb] = Math.cos(ang) * (6 + (i % 5) * 2);
      this.debrisVel[vb + 1] = 8 + (i % 6) * 2.5;
      this.debrisVel[vb + 2] = Math.sin(ang) * (6 + (i % 5) * 2);
      this.debrisHome[vb] = sx;
      this.debrisHome[vb + 1] = sy;
      this.debrisHome[vb + 2] = sz;
      this.debrisLife[idx] = 1.9;
    }
  }

  setHostEffectiveFps(fps) {
    if (typeof fps === "number" && Number.isFinite(fps) && fps >= 15 && fps <= 240) {
      this.hostEffectiveFps = fps;
    }
  }

  setQualityOverride(mode) {
    this.qualityOverride = mode;
    this._updateQualityTier(0);
  }

  _updateQualityTier(frameMs) {
    if (Number.isFinite(frameMs) && frameMs > 0) {
      this.frameTimes[this.frameCursor] = frameMs;
      this.frameCursor = (this.frameCursor + 1) % this.frameTimes.length;
      if (this.frameSampleCount < this.frameTimes.length) {
        this.frameSampleCount++;
      }
    }
    let nextTier = this.qualityTier;
    if (this.qualityOverride === "ultra") {
      nextTier = 0;
    } else if (this.qualityOverride === "balanced") {
      nextTier = 1;
    } else if (this.qualityOverride === "performance") {
      nextTier = 2;
    } else if (this.frameCounter % 30 === 0 && this.frameSampleCount > 0) {
      const n = this.frameSampleCount;
      const slice = this.frameTimesScratch.subarray(0, n);
      for (let i = 0; i < n; i++) slice[i] = this.frameTimes[i];
      slice.sort();
      const p95Idx = Math.min(n - 1, Math.floor((n - 1) * 0.95));
      this.frameP95Ms = slice[p95Idx] || 6.0;
      if (this.hostEffectiveFps <= 60) {
        nextTier = 3;
      } else if (this.frameP95Ms > 8.1) {
        nextTier = Math.min(3, this.qualityTier + 1);
      } else if (this.frameP95Ms < 5.2 && this.qualityTier > 0) {
        nextTier = this.qualityTier - 1;
      }
    }
    if (nextTier !== this.qualityTier) {
      const prevBase = this.qualityTier >= 2 ? 320 : 360;
      const nextBase = nextTier >= 2 ? 320 : 360;
      this.qualityTier = nextTier;
      if (prevBase !== nextBase) {
        this.vpInfo = computeIntegerVirtualViewport(this.devW, this.devH, nextBase);
        if (this.gl && !this.contextLost) {
          this._allocateFramebuffers();
        }
      }
    }
  }

  _stepDebrisPhysics(dt) {
    const safeDt = typeof dt === "number" && Number.isFinite(dt) ? Math.max(0, Math.min(0.1, dt)) : 0;
    if (safeDt === 0) return;
    if (this.debrisRebuilding) {
      this.debrisRebuildTimer -= safeDt;
    }
    let write = 0;
    for (let i = 0; i < this.debrisCount; i++) {
      const life = this.debrisLife[i] - safeDt;
      if (life <= 0) continue;
      const base = i * DEBRIS_STRIDE;
      const vb = i * 3;
      let x = this.debrisInstData[base];
      let y = this.debrisInstData[base + 1];
      let z = this.debrisInstData[base + 2];
      let vx = this.debrisVel[vb];
      let vy = this.debrisVel[vb + 1];
      let vz = this.debrisVel[vb + 2];

      if (this.debrisRebuilding && this.debrisRebuildTimer <= 0) {
        // Magnetic voxel reconstruction!
        const hx = this.debrisHome[vb];
        const hy = this.debrisHome[vb + 1];
        const hz = this.debrisHome[vb + 2];
        const k = Math.min(1, safeDt * 11.0);
        x += (hx - x) * k;
        y += (hy - y) * k;
        z += (hz - z) * k;
        this.debrisInstData[base + 8] *= 0.84;
        this.debrisInstData[base + 9] *= 0.84;
        this.debrisInstData[base + 10] *= 0.84;
      } else {
        vy -= 44.0 * safeDt;
        x += vx * safeDt;
        y += vy * safeDt;
        z += vz * safeDt;
        if (y < 0.35) {
          y = 0.35;
          vy = -vy * 0.42;
          vx *= 0.76;
          vz *= 0.76;
        }
        this.debrisInstData[base + 8] += vx * safeDt * 0.4;
        this.debrisInstData[base + 9] += vy * safeDt * 0.4;
        this.debrisInstData[base + 10] += vz * safeDt * 0.3;
      }

      if (write !== i) {
        this.debrisInstData.copyWithin(write * DEBRIS_STRIDE, base, base + DEBRIS_STRIDE);
        this.debrisVel[write * 3] = vx;
        this.debrisVel[write * 3 + 1] = vy;
        this.debrisVel[write * 3 + 2] = vz;
        this.debrisHome[write * 3] = this.debrisHome[vb];
        this.debrisHome[write * 3 + 1] = this.debrisHome[vb + 1];
        this.debrisHome[write * 3 + 2] = this.debrisHome[vb + 2];
      }
      const wb = write * DEBRIS_STRIDE;
      this.debrisInstData[wb] = x;
      this.debrisInstData[wb + 1] = y;
      this.debrisInstData[wb + 2] = z;
      this.debrisVel[write * 3] = vx;
      this.debrisVel[write * 3 + 1] = vy;
      this.debrisVel[write * 3 + 2] = vz;
      this.debrisLife[write] = life;
      write++;
    }
    this.debrisCount = write;
    if (this.debrisCount === 0) this.debrisRebuilding = false;
  }

  /** Renders a complete 120Hz frame of the 2.5D voxel world + Layer-3 independent HUD. */
  renderFrame(dt, frameMs, state) {
    if (!this.gl || this.contextLost || !this._gpuReady || !this.voxelCatalog) return;
    const gl = this.gl;
    const safeDt = typeof dt === "number" && Number.isFinite(dt) ? Math.max(0, Math.min(0.1, dt)) : 0;
    this.frameCounter++;
    this._updateQualityTier(frameMs);

    const effDt = this.hitStopTimer > 0 ? safeDt * 0.12 : safeDt;
    if (this.hitStopTimer > 0) this.hitStopTimer = Math.max(0, this.hitStopTimer - safeDt);
    this.shakeAmp *= Math.exp(-safeDt * 14.0);
    this.summonPopAnim = Math.min(1.0, this.summonPopAnim + safeDt * 5.2);
    this.feverFlash = state.feverActive ? Math.min(1, this.feverFlash + safeDt * 5) : Math.max(0, this.feverFlash - safeDt * 3);
    const avgTemp = Number.isFinite(state.avgTemperature) ? state.avgTemperature : 0;
    const targetCryo = avgTemp < -0.05 ? Math.min(1, -avgTemp * 1.4) : 0;
    this.cryoMix += (targetCryo - this.cryoMix) * Math.min(1, safeDt * 6);
    this._stepDebrisPhysics(effDt);

    for (let i = this.flashLights.length - 1; i >= 0; i--) {
      this.flashLights[i].life -= safeDt;
      if (this.flashLights[i].life <= 0) this.flashLights.splice(i, 1);
    }

    // --- Pass 0: GPU 64x64 Thermal Cellular Automaton PDE ---
    this._runThermalPass();

    // --- Camera Setup (Pixel-Snapped Orthographic 2.5D Isometric or 360 Bestiary Turntable) ---
    const { virtW, virtH, drawW, drawH, offsetX, offsetY } = this.vpInfo;
    const aspect = virtW / Math.max(1, virtH);
    const zoomBase = this.viewerMode ? 17.5 / Math.max(0.55, Math.min(2.2, this.orbitZoom)) : 29.0;
    const halfW = zoomBase * aspect;
    const halfH = zoomBase;
    mat4Ortho(this.mProj, -halfW, halfW, -halfH, halfH, -120, 140);

    const shakeX = this.shakeAmp > 0.01 ? Math.sin(this.frameCounter * 1.7) * this.shakeAmp : 0;
    const shakeY = this.shakeAmp > 0.01 ? Math.cos(this.frameCounter * 2.3) * this.shakeAmp : 0;
    const yaw = this.viewerMode ? this.orbitYaw : Math.sin(state.timeSec * 0.32) * 0.09 + this.orbitYaw;
    const pitch = this.viewerMode ? this.orbitPitch : 0.44;
    const targetY = this.viewerMode ? 12.5 : 8.5;
    const dist = 56.0;
    const eye = [
      Math.sin(yaw) * Math.cos(pitch) * dist + shakeX,
      targetY + Math.sin(pitch) * dist + shakeY,
      Math.cos(yaw) * Math.cos(pitch) * dist,
    ];
    const center = [shakeX * 0.3, targetY + shakeY * 0.3, this.viewerMode ? 0 : -2.0];
    mat4LookAt(this.mView, eye, center, [0, 1, 0]);
    mat4Mul(this.mVP, this.mProj, this.mView);

    // Pixel-snap ortho translation when stationary so voxel edges never shimmer!
    if (!this.viewerMode && this.shakeAmp < 0.02) {
      const pxW = 2.0 / virtW;
      const pxH = 2.0 / virtH;
      this.mVP[12] = Math.round(this.mVP[12] / pxW) * pxW;
      this.mVP[13] = Math.round(this.mVP[13] / pxH) * pxH;
    }
    invertMat4(this.mInvVP, this.mVP);

    // Light view-proj for shadow map
    mat4Ortho(this.mLightProj, -34, 34, -34, 34, 2, 120);
    mat4LookAt(this.mLightView, [24, 46, 26], [0, 6, -4], [0, 1, 0]);
    mat4Mul(this.mLightVP, this.mLightProj, this.mLightView);

    // --- Pass 1: Shadow Depth Pass ---
    if (this.qualityTier < 3) {
      this._runShadowPass(state);
    }

    // --- Pass 2: MRT G-Buffer Pass (Palace + Characters + Instanced Debris) ---
    this._runGbufferPass(state);

    // --- Pass 3: Deferred Simplified PBR + Multi-Light ---
    this._runDeferredPbrPass(state, eye, center);

    // --- Pass 4: 2D Radiance Cascades GI (4 cascades Tier 0, 2 cascades Tier 1, off Tier 2+) ---
    const giTex = this._runRadianceCascadesPass();

    // --- Pass 5: Selective Dual-Filter Bloom ---
    const bloomTex = this._runBloomPass();

    // --- Pass 6: ACES Filmic + Display-P3 AMOLED Composite to Default Backbuffer ---
    gl.bindFramebuffer(gl.FRAMEBUFFER, null);
    gl.viewport(0, 0, this.devW, this.devH);
    gl.disable(gl.DEPTH_TEST);
    gl.disable(gl.BLEND);
    gl.clearColor(0, 0, 0, 1);
    gl.clear(gl.COLOR_BUFFER_BIT);

    gl.viewport(offsetX, offsetY, drawW, drawH);
    const comp = this.progs.composite;
    gl.useProgram(comp.prog);
    this._bindTexUnit(0, this.fbos.hdr.tex, comp.u.uHdrTex);
    this._bindTexUnit(1, giTex, comp.u.uGiTex);
    this._bindTexUnit(2, bloomTex, comp.u.uBloomTex);
    gl.uniform2f(comp.u.uVirtSize, virtW, virtH);
    gl.uniform1f(comp.u.uGiStrength, this.qualityTier <= 1 ? 0.62 : 0.0);
    gl.uniform1f(comp.u.uBloomStrength, this.qualityTier <= 2 ? 0.58 : 0.28);
    gl.uniform1f(comp.u.uFeverFlash, this.feverFlash);
    gl.uniform1f(comp.u.uDisplayP3, this.displayP3Active ? 1.0 : 0.0);
    gl.bindVertexArray(this.fsVao);
    gl.drawArrays(gl.TRIANGLES, 0, 3);

    // --- Pass 7: Layer-3 Independent Native-Res Rhythm HUD & Voxel Speech Bubbles (Q32:A) ---
    if (state.hudOverlay) {
      this._runLayer3HudPass(state.hudOverlay);
    }
    gl.bindVertexArray(null);
  }

  _bindTexUnit(unit, tex, loc) {
    const gl = this.gl;
    gl.activeTexture(gl.TEXTURE0 + unit);
    gl.bindTexture(gl.TEXTURE_2D, tex);
    if (loc) gl.uniform1i(loc, unit);
  }

  _runThermalPass() {
    const gl = this.gl;
    const src = this.fbos[`thermal${this.thermalPing}`];
    const dstIdx = 1 - this.thermalPing;
    const dst = this.fbos[`thermal${dstIdx}`];
    gl.bindFramebuffer(gl.FRAMEBUFFER, dst.fbo);
    gl.viewport(0, 0, 64, 64);
    gl.disable(gl.DEPTH_TEST);
    const p = this.progs.thermal;
    gl.useProgram(p.prog);
    this._bindTexUnit(0, src.tex, p.u.uPrevThermal);
    gl.uniform2f(p.u.uTexelSize, 1 / 64, 1 / 64);
    gl.uniform4f(p.u.uInject, ...this.pendingThermalInject);
    gl.uniform1f(p.u.uDecay, 0.9965);
    gl.bindVertexArray(this.fsVao);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    this.pendingThermalInject[3] = 0;
    this.thermalPing = dstIdx;
  }

  _buildCharacterRigMatrices(charId, timeSec, beatPhase, voiceEnv, isCryo, popScale) {
    const sway = Math.sin(timeSec * 3.8) * 0.06;
    const gelWobble = isCryo ? Math.sin(timeSec * 14.0) * 0.075 : 0;
    const bounce = Math.abs(Math.sin(beatPhase * Math.PI)) * 0.75;
    const popS = 0.25 + 0.75 * Math.min(1, popScale * 1.15 - Math.max(0, popScale - 0.85) * 0.6);

    // Part 0: Body (waist bounce + gel wobble)
    mat4PartTransform(this.mTmp, 0, bounce, 0, gelWobble * 0.5, sway, gelWobble, popS, popS, popS, 0, 0, 0);
    this.partMatsFlat.set(this.mTmp, 0);

    // Part 1: Head (secondary bob + fan-blade spin for fan_rasheed!)
    const headYaw = charId === "fan_rasheed" ? Math.sin(timeSec * 5.0) * 0.55 : sway * 1.5;
    const headPitch = -voiceEnv * 0.14 + Math.sin(timeSec * 5.4) * 0.04;
    mat4PartTransform(this.mTmp, 0, bounce * 1.12, 0, headPitch, headYaw, gelWobble * 1.4, popS, popS, popS, 0, 12, 0);
    this.partMatsFlat.set(this.mTmp, 16);

    // Part 2: Accessory (secondary spring trail — turban/crown/flame/astrolabe spin!)
    const accSpin = charId === "scribe_bot" ? timeSec * 4.2 : sway * 2.1;
    mat4PartTransform(this.mTmp, 0, bounce * 1.25, 0, headPitch * 1.3, accSpin, gelWobble * 1.9, popS, popS, popS, 0, 20, 0);
    this.partMatsFlat.set(this.mTmp, 32);

    // Part 3: Prop (beat swing)
    mat4PartTransform(this.mTmp, 0, bounce * 1.05, 0, Math.sin(beatPhase * Math.PI * 2) * 0.18, sway, 0, popS, popS, popS, 7, 8, 0);
    this.partMatsFlat.set(this.mTmp, 48);

    // Part 4: Jaw / Mouth (120Hz AnalyserNode RMS lip-sync — Q21:A!)
    const jawDrop = -voiceEnv * 1.35;
    mat4PartTransform(this.mTmp, 0, bounce * 1.12 + jawDrop, voiceEnv * 0.35, headPitch, headYaw, 0, popS, popS, popS, 0, 13, 4);
    this.partMatsFlat.set(this.mTmp, 64);
  }

  _drawCharacterParts(progObj, partsMap, isShadow, baseX, baseY, baseZ, scale, yawRad, timeSec, beatPhase, voiceEnv, popScale) {
    const gl = this.gl;
    const mainId = partsMap.head || "harun";
    const headChar = Object.hasOwn(CHARACTERS, mainId) ? CHARACTERS[mainId] : null;
    const bodyChar = Object.hasOwn(CHARACTERS, partsMap.body) ? CHARACTERS[partsMap.body] : null;
    const isCryo = headChar?.element === "cryo" || bodyChar?.element === "cryo";
    this._buildCharacterRigMatrices(mainId, timeSec, beatPhase, voiceEnv, isCryo, popScale);
    mat4PartTransform(this.mModel, baseX, baseY, baseZ, 0, yawRad, 0, scale, scale, scale, 0, 0, 0);

    gl.uniformMatrix4fv(progObj.u.uModel, false, this.mModel);
    gl.uniformMatrix4fv(progObj.u.uPartMats, false, this.partMatsFlat);
    gl.uniform1f(progObj.u.uUseParts, 1.0);
    if (!isShadow) gl.uniform1f(progObj.u.uIsPalace, 0.0);

    const partOrder = [
      ["0", partsMap.body],
      ["1", partsMap.head],
      ["2", partsMap.accessory],
      ["3", partsMap.prop],
      ["4", partsMap.jaw],
    ];
    const chars = this.voxelCatalog.characters;
    for (const [pKey, cid] of partOrder) {
      const meta = chars && Object.hasOwn(chars, cid) ? chars[cid]?.parts?.[pKey] : null;
      if (!meta || meta.vertexCount === 0) continue;
      gl.drawArrays(gl.TRIANGLES, meta.byteOffset / 16, meta.vertexCount);
    }
  }

  _runShadowPass(state) {
    const gl = this.gl;
    const sh = this.fbos.shadow;
    gl.bindFramebuffer(gl.FRAMEBUFFER, sh.fbo);
    gl.viewport(0, 0, sh.w, sh.h);
    gl.enable(gl.DEPTH_TEST);
    gl.depthFunc(gl.LESS);
    gl.enable(gl.CULL_FACE);
    gl.clear(gl.DEPTH_BUFFER_BIT);

    const p = this.progs.shadow;
    gl.useProgram(p.prog);
    gl.uniformMatrix4fv(p.u.uLightVP, false, this.mLightVP);
    gl.bindVertexArray(this.voxelVao);

    // Palace shadow
    if (!this.viewerMode) {
      gl.uniformMatrix4fv(p.u.uModel, false, this.mIdentity);
      gl.uniform1f(p.u.uUseParts, 0.0);
      const pm = this.voxelCatalog.palace;
      gl.drawArrays(gl.TRIANGLES, pm.byteOffset / 16, pm.vertexCount);
    }

    // Active summoned character shadow
    const active = state.activeSummon;
    if (active && (!this.viewerMode || !this.debrisRebuilding)) {
      this._drawCharacterParts(
        p,
        active.parts,
        true,
        0,
        this.viewerMode ? 0 : 1,
        this.viewerMode ? 0 : -2,
        this.viewerMode ? 0.95 : 0.72,
        0,
        state.timeSec,
        state.beatPhase,
        state.voiceEnv,
        this.summonPopAnim,
      );
    }
  }

  _runGbufferPass(state) {
    const gl = this.gl;
    const gb = this.fbos.gbuf;
    gl.bindFramebuffer(gl.FRAMEBUFFER, gb.fbo);
    gl.viewport(0, 0, gb.w, gb.h);
    gl.enable(gl.DEPTH_TEST);
    gl.depthFunc(gl.LESS);
    gl.enable(gl.CULL_FACE);
    gl.cullFace(gl.BACK);
    gl.clearColor(0, 0, 0, 0);
    gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);

    const p = this.progs.voxel;
    gl.useProgram(p.prog);
    gl.uniformMatrix4fv(p.u.uVP, false, this.mVP);
    this._bindTexUnit(0, this.fbos[`thermal${this.thermalPing}`].tex, p.u.uThermalTex);
    gl.uniform1f(p.u.uGlobalCryoMix, this.cryoMix);
    gl.bindVertexArray(this.voxelVao);

    // 1. Palace Diorama
    if (!this.viewerMode) {
      gl.uniformMatrix4fv(p.u.uModel, false, this.mIdentity);
      gl.uniform1f(p.u.uUseParts, 0.0);
      gl.uniform1f(p.u.uIsPalace, 1.0);
      const pm = this.voxelCatalog.palace;
      gl.drawArrays(gl.TRIANGLES, pm.byteOffset / 16, pm.vertexCount);
    }

    // 2. Main summoned character (Harun al-Rashid / Haruyo Netsusama-sheet / Hybrid!)
    const active = state.activeSummon;
    if (active && !(this.viewerMode && this.debrisRebuilding && this.debrisRebuildTimer > 0.15)) {
      this._drawCharacterParts(
        p,
        active.parts,
        false,
        0,
        this.viewerMode ? 0 : 1,
        this.viewerMode ? 0 : -2,
        this.viewerMode ? 0.95 : 0.76,
        0,
        state.timeSec,
        state.beatPhase,
        state.voiceEnv,
        this.summonPopAnim,
      );
    }

    // 3. Player caller silhouette in foreground (gameplay mode only)
    if (!this.viewerMode) {
      const playerParts = { body: "player", head: "player", accessory: "player", prop: "player", jaw: "player" };
      this._drawCharacterParts(
        p,
        playerParts,
        false,
        -10.5,
        0,
        8.2,
        0.54,
        2.55,
        state.timeSec,
        state.beatPhase,
        state.playerCallEnv || 0,
        1.0,
      );
    }

    // 4. Instanced 3D Voxel Debris Pool (up to 4,096 cubes — Q20:A)
    if (this.debrisCount > 0) {
      const dp = this.progs.debris;
      gl.useProgram(dp.prog);
      gl.uniformMatrix4fv(dp.u.uVP, false, this.mVP);
      gl.bindVertexArray(this.debrisVao);
      gl.bindBuffer(gl.ARRAY_BUFFER, this.debrisInstVbo);
      gl.bufferSubData(gl.ARRAY_BUFFER, 0, this.debrisInstData.subarray(0, this.debrisCount * DEBRIS_STRIDE));
      gl.drawArraysInstanced(gl.TRIANGLES, 0, 36, this.debrisCount);
    }
  }

  _runDeferredPbrPass(state, eye, center) {
    const gl = this.gl;
    const gb = this.fbos.gbuf;
    const hdr = this.fbos.hdr;
    gl.bindFramebuffer(gl.FRAMEBUFFER, hdr.fbo);
    gl.viewport(0, 0, hdr.w, hdr.h);
    gl.disable(gl.DEPTH_TEST);
    gl.disable(gl.CULL_FACE);

    const p = this.progs.pbr;
    gl.useProgram(p.prog);
    this._bindTexUnit(0, gb.rt0, p.u.gAlbedoMetal);
    this._bindTexUnit(1, gb.rt1, p.u.gNormalRoughAo);
    this._bindTexUnit(2, gb.rt2, p.u.gEmissiveTrans);
    this._bindTexUnit(3, gb.depth, p.u.gDepth);
    this._bindTexUnit(4, this.fbos.shadow.depthTex, p.u.uShadowMap);
    gl.uniformMatrix4fv(p.u.uInvVP, false, this.mInvVP);
    gl.uniformMatrix4fv(p.u.uLightVP, false, this.mLightVP);

    const cdx = center[0] - eye[0], cdy = center[1] - eye[1], cdz = center[2] - eye[2];
    const clen = Math.hypot(cdx, cdy, cdz) || 1;
    gl.uniform3f(p.u.uCamDir, cdx / clen, cdy / clen, cdz / clen);
    gl.uniform3f(p.u.uSunDir, 0.45, 0.82, 0.48);

    const isCryoPreset = (this.viewerMode && this.lightingPreset === "cryo") || this.cryoMix > 0.45;
    const isStudio = this.viewerMode && this.lightingPreset === "studio";
    if (isStudio) {
      gl.uniform3f(p.u.uSunColor, 1.9, 1.9, 1.95);
      gl.uniform3f(p.u.uSkyTint, 0.65, 0.75, 0.9);
    } else if (isCryoPreset) {
      gl.uniform3f(p.u.uSunColor, 1.15, 1.85, 2.35);
      gl.uniform3f(p.u.uSkyTint, 0.25, 0.78, 1.0);
    } else {
      const tint = state.ambientTint || [1.0, 0.78, 0.42];
      gl.uniform3f(p.u.uSunColor, 2.25 * tint[0], 1.85 * tint[1], 1.35 * tint[2]);
      gl.uniform3f(p.u.uSkyTint, tint[0] * 0.85, tint[1] * 0.75, tint[2] * 0.95);
    }
    gl.uniform1f(p.u.uShadowEnabled, this.qualityTier < 3 ? 1.0 : 0.0);

    // Pack up to 10 dynamic point lights (4 palace lanterns + center character aura + burst lights)
    const posRad = this.lightPosRad;
    const colInt = this.lightColInt;
    posRad.fill(0);
    colInt.fill(0);
    let lc = 0;
    const flicker = 0.92 + 0.08 * Math.sin(state.timeSec * 11.0);
    const warmR = isCryoPreset ? 0.22 : 1.0;
    const warmG = isCryoPreset ? 0.82 : 0.64;
    const warmB = isCryoPreset ? 1.0 : 0.18;
    const lanternIntensity = 2.0 * flicker;
    const writeLight = (x, y, z, r, cr, cg, cb, intensity) => {
      const o = lc * 4;
      posRad[o] = x;
      posRad[o + 1] = y;
      posRad[o + 2] = z;
      posRad[o + 3] = r;
      colInt[o] = cr;
      colInt[o + 1] = cg;
      colInt[o + 2] = cb;
      colInt[o + 3] = intensity;
      lc++;
    };
    writeLight(-16, 18.5, -10, 32, warmR, warmG, warmB, lanternIntensity);
    writeLight(16, 18.5, -10, 32, warmR, warmG, warmB, lanternIntensity);
    writeLight(-18, 18.5, 4, 32, warmR, warmG, warmB, lanternIntensity);
    writeLight(18, 18.5, 4, 32, warmR, warmG, warmB, lanternIntensity);

    // Summon center aura light
    const el = state.activeSummon?.element || "gold";
    const acR = el === "cryo" ? 0.2 : 1.0;
    const acG = el === "cryo" ? 0.9 : el === "heat" ? 0.35 : 0.82;
    const acB = el === "cryo" ? 1.0 : el === "heat" ? 0.1 : 0.28;
    writeLight(0, 11, 2, 28, acR, acG, acB, 1.85 + state.voiceEnv * 1.4);

    for (const fl of this.flashLights) {
      if (lc >= 10) break;
      writeLight(fl.x, fl.y, fl.z, fl.r, fl.col[0], fl.col[1], fl.col[2], fl.intensity * (fl.life / 0.45));
    }

    gl.uniform1i(p.u.uLightCount, lc);
    gl.uniform4fv(p.u.uLightPosRad, posRad);
    gl.uniform4fv(p.u.uLightColInt, colInt);

    gl.bindVertexArray(this.fsVao);
    gl.drawArrays(gl.TRIANGLES, 0, 3);

    // MDN Adreno Tiled GPU optimization: discard G-Buffer albedo/normal/depth tiles we no longer need
    gl.bindFramebuffer(gl.FRAMEBUFFER, gb.fbo);
    gl.invalidateFramebuffer(gl.FRAMEBUFFER, [gl.COLOR_ATTACHMENT0, gl.COLOR_ATTACHMENT1]);
  }

  _runRadianceCascadesPass() {
    const gl = this.gl;
    const invalidateGbufTail = () => {
      gl.bindFramebuffer(gl.FRAMEBUFFER, this.fbos.gbuf.fbo);
      gl.invalidateFramebuffer(gl.FRAMEBUFFER, [gl.COLOR_ATTACHMENT2, gl.DEPTH_ATTACHMENT]);
    };
    if (this.qualityTier >= 2) {
      invalidateGbufTail();
      return this.fbos.gi0.tex;
    }
    // Tier 1 runs GI every 2nd frame for 120Hz budget discipline
    if (this.qualityTier === 1 && (this.frameCounter & 1) === 1) {
      invalidateGbufTail();
      return this.fbos.gi0.tex;
    }

    const cascades = this.qualityTier === 0 ? 4 : 2;
    const p = this.progs.rcgi;
    gl.useProgram(p.prog);
    gl.bindVertexArray(this.fsVao);

    let readIdx = 0;
    for (let c = cascades - 1; c >= 0; c--) {
      const writeIdx = 1 - readIdx;
      const dst = this.fbos[`gi${writeIdx}`];
      const upper = this.fbos[`gi${readIdx}`];
      gl.bindFramebuffer(gl.FRAMEBUFFER, dst.fbo);
      gl.viewport(0, 0, dst.w, dst.h);
      this._bindTexUnit(0, this.fbos.hdr.tex, p.u.uHdrTex);
      this._bindTexUnit(1, this.fbos.gbuf.rt2, p.u.gEmissiveTrans);
      this._bindTexUnit(2, this.fbos.gbuf.depth, p.u.gDepth);
      this._bindTexUnit(3, upper.tex, p.u.uUpperCascade);
      gl.uniform2f(p.u.uInvRes, 1 / dst.w, 1 / dst.h);
      gl.uniform1f(p.u.uCascadeIdx, c);
      gl.uniform1f(p.u.uHasUpper, c < cascades - 1 ? 1.0 : 0.0);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
      readIdx = writeIdx;
    }

    // Discard remaining G-Buffer depth & emissive tiles after GI finishes
    invalidateGbufTail();
    return this.fbos[`gi${readIdx}`].tex;
  }

  _runBloomPass() {
    const gl = this.gl;
    const p = this.progs.bloom;
    gl.useProgram(p.prog);
    gl.bindVertexArray(this.fsVao);

    // Downsample + bright threshold -> bloom0
    const b0 = this.fbos.bloom0;
    gl.bindFramebuffer(gl.FRAMEBUFFER, b0.fbo);
    gl.viewport(0, 0, b0.w, b0.h);
    this._bindTexUnit(0, this.fbos.hdr.tex, p.u.uSrc);
    gl.uniform2f(p.u.uTexel, 1 / this.fbos.hdr.w, 1 / this.fbos.hdr.h);
    gl.uniform1f(p.u.uMode, 0.0);
    gl.drawArrays(gl.TRIANGLES, 0, 3);

    // Second blur pass -> bloom1
    const b1 = this.fbos.bloom1;
    gl.bindFramebuffer(gl.FRAMEBUFFER, b1.fbo);
    gl.viewport(0, 0, b1.w, b1.h);
    this._bindTexUnit(0, b0.tex, p.u.uSrc);
    gl.uniform2f(p.u.uTexel, 1.5 / b0.w, 1.5 / b0.h);
    gl.uniform1f(p.u.uMode, 1.0);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    return b1.tex;
  }

  // --- Layer-3 Independent Native-Res HUD / MSDF Voxel Speech Bubbles (Q32:A, Q34:A) ---
  _pushHudQuad(x, y, w, h, u0, v0, u1, v1, r, g, b, a, mode) {
    if (this.hudVertCount + 6 > HUD_MAX_VERTS) return;
    const v = this.hudVerts;
    let k = this.hudVertCount * HUD_FLOATS_PER_VERT;
    const pts = [
      [x, y, u0, v0],
      [x + w, y, u1, v0],
      [x + w, y + h, u1, v1],
      [x, y, u0, v0],
      [x + w, y + h, u1, v1],
      [x, y + h, u0, v1],
    ];
    for (const [px, py, pu, pv] of pts) {
      v[k++] = px; v[k++] = py; v[k++] = pu; v[k++] = pv;
      v[k++] = r; v[k++] = g; v[k++] = b; v[k++] = a; v[k++] = mode;
    }
    this.hudVertCount += 6;
  }

  _pushVoxelText(text, centerX, topY, scalePx, rgba) {
    if (!text) return;
    const glyphs = FONT_METRICS.glyphs;
    const atlas = FONT_METRICS.atlasSize;
    const cell = FONT_METRICS.cellSize;
    if (!(atlas > 0) || !(cell > 0)) return;
    const ratio = scalePx / cell;
    const spaceGlyph = glyphs[" "];
    const fallbackAdv = spaceGlyph ? spaceGlyph[2] : 14;
    let totalW = 0;
    for (const ch of text) {
      const m = glyphs[ch];
      totalW += (m ? m[2] : fallbackAdv) * ratio;
    }
    let penX = centerX - totalW * 0.5;
    for (const ch of text) {
      const m = glyphs[ch];
      if (!m) {
        penX += fallbackAdv * ratio;
        continue;
      }
      const [gx, gy, adv] = m;
      this._pushHudQuad(
        penX,
        topY,
        scalePx,
        scalePx,
        gx / atlas,
        gy / atlas,
        (gx + cell) / atlas,
        (gy + cell) / atlas,
        rgba[0],
        rgba[1],
        rgba[2],
        rgba[3],
        1.0,
      );
      penX += adv * ratio;
    }
  }

  _runLayer3HudPass(hud) {
    const gl = this.gl;
    this.hudVertCount = 0;
    const W = this.devW;
    const H = this.devH;
    const s = W / 360; // logical CSS-like scale

    // 1. Voxel Speech Bubble (top-center of 60% stage zone)
    if (hud.bubbleText) {
      const bw = Math.min(W * 0.88, Math.max(170 * s, hud.bubbleText.length * 24 * s + 36 * s));
      const bh = 44 * s;
      const bx = (W - bw) * 0.5;
      const by = H * 0.085;
      const accent = hud.bubbleCryo ? [0.25, 0.86, 1.0, 0.96] : [0.98, 0.8, 0.28, 0.96];
      // Outer pixel border
      this._pushHudQuad(bx - 3 * s, by - 3 * s, bw + 6 * s, bh + 6 * s, 0, 0, 0, 0, ...accent, 0.0);
      // Inner high-contrast dark backing
      this._pushHudQuad(bx, by, bw, bh, 0, 0, 0, 0, 0.04, 0.05, 0.09, 0.92, 0.0);
      this._pushVoxelText(hud.bubbleText, W * 0.5, by + 7 * s, 30 * s, [1, 1, 1, 1]);
    }

    // 2. Player Call Bubble (lower-left of stage zone)
    if (hud.playerBubbleText) {
      const bw = Math.min(W * 0.58, hud.playerBubbleText.length * 20 * s + 28 * s);
      const bh = 34 * s;
      const bx = W * 0.05;
      const by = H * 0.48;
      this._pushHudQuad(bx - 2 * s, by - 2 * s, bw + 4 * s, bh + 4 * s, 0, 0, 0, 0, 0.35, 0.92, 1.0, 0.95, 0.0);
      this._pushHudQuad(bx, by, bw, bh, 0, 0, 0, 0, 0.05, 0.08, 0.12, 0.9, 0.0);
      this._pushVoxelText(hud.playerBubbleText, bx + bw * 0.5, by + 5 * s, 23 * s, [0.85, 0.98, 1.0, 1]);
    }

    // 3. Layer-3 Rhythm Judgment Track (Middle 15% Band: Y = 0.60H .. 0.74H, immune to VFX/shake!)
    if (hud.notes) {
      const laneTop = H * 0.605;
      const laneH = H * 0.115;
      const judgeX = W * 0.22;
      const trackRight = W * 0.94;
      // High-contrast strip backing
      this._pushHudQuad(W * 0.04, laneTop, W * 0.92, laneH, 0, 0, 0, 0, 0.03, 0.03, 0.06, 0.86, 0.0);
      // Target judgment line
      this._pushHudQuad(judgeX - 2.5 * s, laneTop + 4 * s, 5 * s, laneH - 8 * s, 0, 0, 0, 0, 1.0, 0.95, 0.55, 0.95, 0.0);

      // Approaching notes with Colorblind Dual-Coding (Shape + Color + Syllable glyph)
      const horizonSec = 1.65;
      const startIdx =
        Number.isInteger(hud.nextNoteCursor) && hud.nextNoteCursor > 0
          ? Math.max(0, hud.nextNoteCursor - 4)
          : 0;
      for (let i = startIdx; i < hud.notes.length; i++) {
        const n = hud.notes[i];
        const dtSec = n.targetSec - hud.songSec;
        if (dtSec > horizonSec) break;
        if (dtSec < -0.15 || n.judged) continue;
        const frac = dtSec / horizonSec;
        const nx = judgeX + frac * (trackRight - judgeX);
        const ny = laneTop + laneH * 0.5;
        const size = (n.isPhraseEnd ? 34 : 27) * s;

        // Dual coding: gold=square+inner gold, cryo=tall diamond-band cyan, tsukkomi=coral alert bar
        let col = [0.98, 0.78, 0.24, 0.98];
        if (n.intent === "cryo") col = [0.25, 0.88, 1.0, 0.98];
        else if (n.intent === "tsukkomi") col = [1.0, 0.36, 0.38, 0.98];

        this._pushHudQuad(nx - size * 0.5, ny - size * 0.5, size, size, 0, 0, 0, 0, col[0], col[1], col[2], col[3], 0.0);
        // Shape marker bar for colorblind accessibility (Q32:A)
        if (n.intent === "cryo") {
          this._pushHudQuad(nx - size * 0.62, ny - 3 * s, size * 1.24, 6 * s, 0, 0, 0, 0, 0.85, 0.98, 1.0, 0.95, 0.0);
        } else if (n.intent === "tsukkomi") {
          this._pushHudQuad(nx - 3 * s, ny - size * 0.68, 6 * s, size * 1.36, 0, 0, 0, 0, 1.0, 0.92, 0.3, 0.95, 0.0);
        }
        this._pushHudQuad(nx - size * 0.38, ny - size * 0.38, size * 0.76, size * 0.76, 0, 0, 0, 0, 0.05, 0.05, 0.09, 0.92, 0.0);
        this._pushVoxelText(n.syllable, nx, ny - 11 * s, 21 * s, [1, 1, 1, 1]);
      }

      // Judgment feedback & combo popup
      if (hud.judgeText) {
        const jCol = hud.judgeText.includes("冷却")
          ? [0.35, 0.94, 1.0, 1]
          : hud.judgeText.includes("MISS")
            ? [1.0, 0.36, 0.36, 1]
            : [1.0, 0.88, 0.32, 1];
        this._pushVoxelText(hud.judgeText, W * 0.5, laneTop - 30 * s, 26 * s, jCol);
      }
      if (hud.combo >= 2) {
        this._pushVoxelText(`${hud.combo} COMBO`, W * 0.8, H * 0.52, 24 * s, [1.0, 0.86, 0.38, 1]);
      }
    }

    if (this.hudVertCount === 0) return;

    gl.viewport(0, 0, W, H);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
    const hp = this.progs.hud;
    gl.useProgram(hp.prog);
    gl.uniform2f(hp.u.uViewport, W, H);
    this._bindTexUnit(0, this.fontTex, hp.u.uFontAtlas);
    gl.bindVertexArray(this.hudVao);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.hudVbo);
    gl.bufferSubData(gl.ARRAY_BUFFER, 0, this.hudVerts.subarray(0, this.hudVertCount * HUD_FLOATS_PER_VERT));
    gl.drawArrays(gl.TRIANGLES, 0, this.hudVertCount);
    gl.disable(gl.BLEND);
  }
}
