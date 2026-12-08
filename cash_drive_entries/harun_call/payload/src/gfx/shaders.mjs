// SPDX-License-Identifier: GPL-3.0-or-later
// All 8 GLSL ES 3.00 (#version 300 es) shader programs for Harun Call's 120Hz WebGL2
// 2.5D Orthographic Voxel Pipeline:
//   1. Thermal Cellular Automaton PDE (64x64 GPU diffusion — Novel Idea #1)
//   2. Orthographic Shadow Depth Pass
//   3. Hierarchical Voxel MRT G-Buffer (Albedo+Metal, OctNormal+Rough+AO, Emissive+Translucency)
//   4. Instanced 3D Voxel Debris MRT G-Buffer (up to 4,096 physical cubes — Q20:A)
//   5. Deferred Simplified PBR + Multi-Light + Shadow PCF + Cryo Subsurface Wrap
//   6. 2D Radiance Cascades Global Illumination (4-tier noiseless bounce GI — Q17:A)
//   7. Selective Dual-Filter HDR Bloom
//   8. ACES Filmic + Display-P3 AMOLED Composite + Layer-3 Independent MSDF/HUD Pass

export const FULLSCREEN_VS = `#version 300 es
precision highp float;
precision highp int;
precision highp sampler2D;
out vec2 vUv;
void main() {
  vec2 pos = vec2((gl_VertexID << 1) & 2, gl_VertexID & 2);
  vUv = pos;
  gl_Position = vec4(pos * 2.0 - 1.0, 0.0, 1.0);
}
`;

// 1. Novel Idea #1: 64x64 Thermal Cellular Automaton PDE ping-pong diffusion
export const THERMAL_PDE_FS = `#version 300 es
precision highp float;
precision highp int;
precision highp sampler2D;
uniform sampler2D uPrevThermal;
uniform vec2 uTexelSize;
uniform vec4 uInject; // xy = uv, z = radius, w = delta (-1 cryo .. +1 heat)
uniform float uDecay;
in vec2 vUv;
out vec4 fragColor;
void main() {
  float c = texture(uPrevThermal, vUv).r * 2.0 - 1.0;
  float l = texture(uPrevThermal, vUv - vec2(uTexelSize.x, 0.0)).r * 2.0 - 1.0;
  float r = texture(uPrevThermal, vUv + vec2(uTexelSize.x, 0.0)).r * 2.0 - 1.0;
  float d = texture(uPrevThermal, vUv - vec2(0.0, uTexelSize.y)).r * 2.0 - 1.0;
  float u = texture(uPrevThermal, vUv + vec2(0.0, uTexelSize.y)).r * 2.0 - 1.0;
  float lap = (l + r + d + u - 4.0 * c);
  float nextT = (c + 0.18 * lap) * uDecay;
  if (abs(uInject.w) > 0.001 && uInject.z > 1e-4) {
    float dist = length(vUv - uInject.xy);
    if (dist < uInject.z) {
      float w = 1.0 - dist / uInject.z;
      nextT += uInject.w * w * w;
    }
  }
  nextT = clamp(nextT, -1.0, 1.0);
  fragColor = vec4(nextT * 0.5 + 0.5, 0.0, 0.0, 1.0);
}
`;

// 2. Orthographic Shadow Depth Pass
export const SHADOW_VS = `#version 300 es
precision highp float;
precision highp int;
precision highp sampler2D;
layout(location = 0) in vec3 aPosFixed;
layout(location = 1) in uint aFlags;
uniform mat4 uLightVP;
uniform mat4 uModel;
uniform mat4 uPartMats[5];
uniform float uUseParts;
void main() {
  vec3 pos = aPosFixed / 16.0;
  uint partId = (aFlags >> 8u) & 7u;
  vec4 local = uUseParts > 0.5 ? (uPartMats[min(partId, 4u)] * vec4(pos, 1.0)) : vec4(pos, 1.0);
  gl_Position = uLightVP * uModel * local;
}
`;

export const SHADOW_FS = `#version 300 es
precision highp float;
void main() {}
`;

// 3. Hierarchical 3D Orthographic Voxel MRT G-Buffer
export const VOXEL_GBUFFER_VS = `#version 300 es
precision highp float;
precision highp int;
precision highp sampler2D;
layout(location = 0) in vec3 aPosFixed;
layout(location = 1) in uint aFlags;
layout(location = 2) in vec4 aColorMat;
layout(location = 3) in vec4 aPbr;

uniform mat4 uVP;
uniform mat4 uModel;
uniform mat4 uPartMats[5];
uniform float uUseParts;
uniform float uIsPalace;

out vec3 vWorldPos;
out vec3 vNormal;
out vec3 vAlbedo;
out vec4 vPbr;
out float vAo;
out float vIsPalace;

vec3 decodeFaceNormal(uint nIdx) {
  if (nIdx == 0u) return vec3(1.0, 0.0, 0.0);
  if (nIdx == 1u) return vec3(-1.0, 0.0, 0.0);
  if (nIdx == 2u) return vec3(0.0, 1.0, 0.0);
  if (nIdx == 3u) return vec3(0.0, -1.0, 0.0);
  if (nIdx == 4u) return vec3(0.0, 0.0, 1.0);
  return vec3(0.0, 0.0, -1.0);
}

void main() {
  vec3 pos = aPosFixed / 16.0;
  uint partId = (aFlags >> 8u) & 7u;
  uint nIdx = (aFlags >> 4u) & 7u;
  uint aoInt = aFlags & 3u;

  mat4 partM = uUseParts > 0.5 ? uPartMats[min(partId, 4u)] : mat4(1.0);
  mat4 worldM = uModel * partM;
  vec4 worldPos = worldM * vec4(pos, 1.0);

  vWorldPos = worldPos.xyz;
  vec3 rawN = mat3(worldM) * decodeFaceNormal(nIdx);
  float rawNLen = length(rawN);
  vNormal = rawNLen > 1e-5 ? rawN / rawNLen : vec3(0.0, 1.0, 0.0);
  vAlbedo = pow(aColorMat.rgb, vec3(2.2)); // sRGB -> linear
  vPbr = aPbr;
  vAo = 0.42 + 0.58 * (float(aoInt) / 3.0);
  vIsPalace = uIsPalace;

  gl_Position = uVP * worldPos;
}
`;

export const VOXEL_GBUFFER_FS = `#version 300 es
precision highp float;
precision highp int;
precision highp sampler2D;
uniform sampler2D uThermalTex;
uniform float uGlobalCryoMix;

in vec3 vWorldPos;
in vec3 vNormal;
in vec3 vAlbedo;
in vec4 vPbr; // x=metallic, y=roughness, z=emissive, w=translucency
in float vAo;
in float vIsPalace;

layout(location = 0) out vec4 gAlbedoMetal;
layout(location = 1) out vec4 gNormalRoughAo;
layout(location = 2) out vec4 gEmissiveTrans;

vec2 octEncode(vec3 n) {
  n /= (abs(n.x) + abs(n.y) + abs(n.z) + 1e-5);
  if (n.z < 0.0) {
    vec2 s = vec2(n.x >= 0.0 ? 1.0 : -1.0, n.y >= 0.0 ? 1.0 : -1.0);
    n.xy = (1.0 - abs(n.yx)) * s;
  }
  return n.xy * 0.5 + 0.5;
}

void main() {
  vec3 albedo = vAlbedo;
  float metallic = vPbr.x;
  float roughness = vPbr.y;
  float emissiveAmt = vPbr.z;
  float translucency = vPbr.w;

  // Novel Idea #1 + Q22:A: Real-time palace thermal voxel morphing (Gold Palace <-> Cryo Drugstore Tiles)
  if (vIsPalace > 0.5) {
    vec2 tuv = clamp((vWorldPos.xz + vec2(26.0, 18.0)) / vec2(52.0, 32.0), 0.0, 1.0);
    float localTemp = texture(uThermalTex, tuv).r * 2.0 - 1.0;
    float cryo = clamp((-localTemp) * 1.15 + uGlobalCryoMix * 0.65, 0.0, 1.0);
    float heat = clamp(localTemp * 1.15, 0.0, 1.0);

    // Subtle crisp tile grid modulation for frosted drugstore aesthetic when cooled
    vec2 cell = floor(vWorldPos.xz * 0.5);
    float checker = mod(cell.x + cell.y, 2.0);
    vec3 cryoTile = mix(vec3(0.76, 0.94, 1.0), vec3(0.14, 0.68, 0.96), checker * 0.65);
    albedo = mix(albedo, cryoTile, cryo * 0.86);
    roughness = mix(roughness, 0.14, cryo * 0.75);
    translucency = max(translucency, cryo * 0.62);
    emissiveAmt = max(emissiveAmt, cryo * 0.32 * (1.0 - checker * 0.5));

    // Overheat molten gold sheen
    vec3 moltenTint = vec3(1.0, 0.45, 0.12);
    albedo = mix(albedo, mix(albedo, moltenTint, 0.45), heat * 0.55);
    emissiveAmt = max(emissiveAmt, heat * 0.25 * metallic);
  }

  float vnLen = length(vNormal);
  vec3 n = vnLen > 1e-5 ? vNormal / vnLen : vec3(0.0, 1.0, 0.0);
  vec3 emissiveCol = albedo * (emissiveAmt * 3.2);
  gAlbedoMetal = vec4(albedo, metallic);
  gNormalRoughAo = vec4(octEncode(n), roughness, vAo);
  gEmissiveTrans = vec4(emissiveCol, translucency);
}
`;

// 4. Instanced 3D Voxel Debris Physics MRT Pass (Q20:A)
export const DEBRIS_GBUFFER_VS = `#version 300 es
precision highp float;
precision highp int;
precision highp sampler2D;
layout(location = 0) in vec3 aCubePos;
layout(location = 1) in vec3 aCubeNorm;
layout(location = 2) in vec4 aInstPosScale; // xyz = world pos, w = size
layout(location = 3) in vec4 aInstColorEm;  // rgb = srgb color, a = emissive
layout(location = 4) in vec3 aInstRot;      // euler angles

uniform mat4 uVP;
out vec3 vNormal;
out vec3 vAlbedo;
out float vEmissive;

mat3 rotMat(vec3 r) {
  float cx = cos(r.x), sx = sin(r.x);
  float cy = cos(r.y), sy = sin(r.y);
  float cz = cos(r.z), sz = sin(r.z);
  // Column-major exact orthonormal R = Ry * Rz * Rx
  return mat3(
    cy * cz, sz, -sy * cz,
    -cy * sz * cx + sy * sx, cz * cx, sy * sz * cx + cy * sx,
    cy * sz * sx + sy * cx, -cz * sx, -sy * sz * sx + cy * cx
  );
}

void main() {
  mat3 rm = rotMat(aInstRot);
  vec3 worldPos = aInstPosScale.xyz + rm * (aCubePos * aInstPosScale.w);
  vec3 rawN = rm * aCubeNorm;
  float rawNLen = length(rawN);
  vNormal = rawNLen > 1e-5 ? rawN / rawNLen : vec3(0.0, 1.0, 0.0);
  vAlbedo = pow(aInstColorEm.rgb, vec3(2.2));
  vEmissive = aInstColorEm.a;
  gl_Position = uVP * vec4(worldPos, 1.0);
}
`;

export const DEBRIS_GBUFFER_FS = `#version 300 es
precision highp float;
precision highp int;
precision highp sampler2D;
in vec3 vNormal;
in vec3 vAlbedo;
in float vEmissive;
layout(location = 0) out vec4 gAlbedoMetal;
layout(location = 1) out vec4 gNormalRoughAo;
layout(location = 2) out vec4 gEmissiveTrans;

vec2 octEncode(vec3 n) {
  n /= (abs(n.x) + abs(n.y) + abs(n.z) + 1e-5);
  if (n.z < 0.0) {
    vec2 s = vec2(n.x >= 0.0 ? 1.0 : -1.0, n.y >= 0.0 ? 1.0 : -1.0);
    n.xy = (1.0 - abs(n.yx)) * s;
  }
  return n.xy * 0.5 + 0.5;
}

void main() {
  gAlbedoMetal = vec4(vAlbedo, 0.35);
  float vnLen = length(vNormal);
  vec3 n = vnLen > 1e-5 ? vNormal / vnLen : vec3(0.0, 1.0, 0.0);
  gNormalRoughAo = vec4(octEncode(n), 0.38, 0.92);
  gEmissiveTrans = vec4(vAlbedo * (vEmissive * 3.4), vEmissive * 0.4);
}
`;

// 5. Deferred Simplified PBR + Multi-Light + Shadow PCF + Cryo Subsurface Wrap
export const DEFERRED_PBR_FS = `#version 300 es
precision highp float;
precision highp int;
precision highp sampler2D;

uniform sampler2D gAlbedoMetal;
uniform sampler2D gNormalRoughAo;
uniform sampler2D gEmissiveTrans;
uniform sampler2D gDepth;
uniform sampler2D uShadowMap;
uniform mat4 uInvVP;
uniform mat4 uLightVP;
uniform vec3 uCamDir;
uniform vec3 uSunDir;
uniform vec3 uSunColor;
uniform vec3 uSkyTint;
uniform float uShadowEnabled;
uniform int uLightCount;
uniform vec4 uLightPosRad[10]; // xyz = world pos, w = radius
uniform vec4 uLightColInt[10]; // rgb = linear color, w = intensity

in vec2 vUv;
out vec4 fragColor;

vec3 octDecode(vec2 e) {
  e = e * 2.0 - 1.0;
  vec3 v = vec3(e.x, e.y, 1.0 - abs(e.x) - abs(e.y));
  if (v.z < 0.0) {
    vec2 s = vec2(v.x >= 0.0 ? 1.0 : -1.0, v.y >= 0.0 ? 1.0 : -1.0);
    v.xy = (1.0 - abs(v.yx)) * s;
  }
  float len = length(v);
  return len > 1e-5 ? v / len : vec3(0.0, 1.0, 0.0);
}

float calcShadow(vec3 worldPos, vec3 N) {
  if (uShadowEnabled < 0.5) return 1.0;
  vec4 lp = uLightVP * vec4(worldPos + N * 0.22, 1.0);
  if (abs(lp.w) < 1e-5) return 1.0;
  vec3 proj = (lp.xyz / lp.w) * 0.5 + 0.5;
  if (proj.x < 0.0 || proj.x > 1.0 || proj.y < 0.0 || proj.y > 1.0 || proj.z < 0.0 || proj.z > 1.0) return 1.0;
  vec2 ts = 1.0 / vec2(textureSize(uShadowMap, 0));
  float vis = 0.0;
  for (int x = -1; x <= 1; x++) {
    for (int y = -1; y <= 1; y++) {
      float sd = texture(uShadowMap, proj.xy + vec2(x, y) * ts).r;
      vis += (proj.z - 0.0028 <= sd) ? 1.0 : 0.0;
    }
  }
  return mix(0.28, 1.0, vis / 9.0);
}

vec3 evalPbrLight(vec3 N, vec3 V, vec3 L, vec3 radiance, vec3 albedo, float metallic, float rough, float trans) {
  vec3 hv = V + L;
  float hLen = length(hv);
  vec3 H = hLen > 1e-5 ? hv / hLen : N;
  float ndl = max(dot(N, L), 0.0);
  // Cryo cooling gel subsurface wrap approximation
  float wrapNdl = max(0.0, (dot(N, L) + trans * 0.55) / (1.0 + trans * 0.55));
  float diffTerm = mix(ndl, wrapNdl, trans);

  float ndh = max(dot(N, H), 0.0);
  float ndv = max(dot(N, V), 0.001);
  float a2 = max(0.02, rough * rough);
  float denom = (ndh * ndh * (a2 - 1.0) + 1.0);
  float D = a2 / (3.14159265 * denom * denom + 1e-4);
  vec3 F0 = mix(vec3(0.04), albedo, metallic);
  vec3 F = F0 + (1.0 - F0) * pow(clamp(1.0 - max(dot(H, V), 0.0), 0.0, 1.0), 5.0);
  vec3 kD = (1.0 - F) * (1.0 - metallic);
  vec3 spec = (D * F) / (4.0 * ndv * max(ndl, 0.05) + 0.12);
  return (kD * albedo / 3.14159265 * diffTerm + spec * ndl) * radiance;
}

void main() {
  float depth = texture(gDepth, vUv).r;
  if (depth >= 0.9999) {
    // Rich AMOLED near-black Baghdad starry night gradient
    float gy = smoothstep(0.0, 1.0, vUv.y);
    vec3 sky = mix(vec3(0.004, 0.004, 0.010), uSkyTint * 0.065, gy);
    fragColor = vec4(sky, 1.0);
    return;
  }

  vec4 am = texture(gAlbedoMetal, vUv);
  vec4 nra = texture(gNormalRoughAo, vUv);
  vec4 et = texture(gEmissiveTrans, vUv);

  vec3 albedo = am.rgb;
  float metallic = am.a;
  vec3 N = octDecode(nra.xy);
  float rough = max(0.08, nra.z);
  float ao = nra.w;
  vec3 emissive = et.rgb;
  float trans = et.a;

  vec4 ndc = vec4(vUv * 2.0 - 1.0, depth * 2.0 - 1.0, 1.0);
  vec4 wp = uInvVP * ndc;
  vec3 worldPos = abs(wp.w) > 1e-5 ? (wp.xyz / wp.w) : wp.xyz;
  float camLen = length(uCamDir);
  vec3 V = camLen > 1e-5 ? (-uCamDir / camLen) : vec3(0.0, 0.0, 1.0);
  float sunLen = length(uSunDir);
  vec3 sunL = sunLen > 1e-5 ? (uSunDir / sunLen) : vec3(0.0, 1.0, 0.0);

  float shadow = calcShadow(worldPos, N);
  vec3 col = evalPbrLight(N, V, sunL, uSunColor * shadow, albedo, metallic, rough, trans);

  // Dynamic point lights (palace lanterns, golden summons, cryo flashes)
  for (int i = 0; i < 10; i++) {
    if (i >= uLightCount) break;
    vec3 toL = uLightPosRad[i].xyz - worldPos;
    float d = length(toL);
    float rad = max(1.0, uLightPosRad[i].w);
    if (d < rad) {
      float att = pow(clamp(1.0 - d / rad, 0.0, 1.0), 2.0) * uLightColInt[i].w;
      col += evalPbrLight(N, V, toL / max(d, 0.001), uLightColInt[i].rgb * att, albedo, metallic, rough, trans);
    }
  }

  // Hemisphere ambient + Voxel AO + subtle rim highlight for crisp voxel edges
  float hemi = N.y * 0.5 + 0.5;
  vec3 amb = mix(vec3(0.025, 0.022, 0.045), uSkyTint * 0.24, hemi) * albedo * ao;
  float rim = pow(clamp(1.0 - max(dot(N, V), 0.0), 0.0, 1.0), 3.0) * (0.14 + trans * 0.35);
  col += amb + emissive + uSkyTint * rim * ao;

  fragColor = vec4(col, 1.0);
}
`;

// 6. 2D Radiance Cascades Global Illumination (Q17:A — noiseless 4-cascade screen-space bounce GI)
export const RC_GI_FS = `#version 300 es
precision highp float;
precision highp int;
precision highp sampler2D;
uniform sampler2D uHdrTex;
uniform sampler2D gEmissiveTrans;
uniform sampler2D gDepth;
uniform sampler2D uUpperCascade;
uniform vec2 uInvRes;
uniform float uCascadeIdx;
uniform float uHasUpper;
in vec2 vUv;
out vec4 fragColor;

void main() {
  float baseDist = pow(2.0, uCascadeIdx) * 3.5;
  float stepLen = pow(2.0, uCascadeIdx) * 1.45;
  int dirs = 8;
  vec3 accum = vec3(0.0);
  float visibility = 0.0;
  float centerDepth = texture(gDepth, vUv).r;

  for (int i = 0; i < 8; i++) {
    float ang = (float(i) + 0.5 + uCascadeIdx * 0.25) * (6.2831853 / float(dirs));
    vec2 dir = vec2(cos(ang), sin(ang)) * uInvRes;
    vec3 rayRad = vec3(0.0);
    float trans = 1.0;

    for (int s = 1; s <= 4; s++) {
      vec2 suv = vUv + dir * (baseDist + float(s) * stepLen);
      if (suv.x < 0.0 || suv.x > 1.0 || suv.y < 0.0 || suv.y > 1.0) break;
      float d = texture(gDepth, suv).r;
      vec3 em = texture(gEmissiveTrans, suv).rgb;
      vec3 bounced = texture(uHdrTex, suv).rgb * 0.16;
      float occ = (d < centerDepth - 0.015) ? 0.55 : 0.14;
      rayRad += (em * 0.65 + bounced) * trans * (1.0 / (1.0 + float(s) * 0.55));
      trans *= (1.0 - occ);
      if (trans < 0.08) break;
    }
    accum += rayRad;
    visibility += trans;
  }

  vec3 localGi = accum / float(dirs);
  float avgVis = visibility / float(dirs);
  if (uHasUpper > 0.5) {
    vec3 upper = texture(uUpperCascade, vUv).rgb;
    localGi += upper * avgVis * 0.72;
  }
  fragColor = vec4(localGi, 1.0);
}
`;

// 7. Selective Dual-Filter Bloom
export const BLOOM_FS = `#version 300 es
precision highp float;
precision highp int;
precision highp sampler2D;
uniform sampler2D uSrc;
uniform vec2 uTexel;
uniform float uMode; // 0 = bright threshold downsample, 1 = blur downsample/upsample
in vec2 vUv;
out vec4 fragColor;

void main() {
  vec3 c = texture(uSrc, vUv).rgb * 4.0;
  c += texture(uSrc, vUv + vec2( uTexel.x,  uTexel.y)).rgb;
  c += texture(uSrc, vUv + vec2(-uTexel.x,  uTexel.y)).rgb;
  c += texture(uSrc, vUv + vec2( uTexel.x, -uTexel.y)).rgb;
  c += texture(uSrc, vUv + vec2(-uTexel.x, -uTexel.y)).rgb;
  c /= 8.0;
  if (uMode < 0.5) {
    float lum = dot(c, vec3(0.2126, 0.7152, 0.0722));
    float knee = smoothstep(0.88, 1.65, lum);
    c *= knee;
  }
  fragColor = vec4(c, 1.0);
}
`;

// 8. ACES Filmic + Display-P3 AMOLED Composite (pixel-snapped nearest HDR + smooth GI/Bloom)
export const COMPOSITE_ACES_FS = `#version 300 es
precision highp float;
precision highp int;
precision highp sampler2D;
uniform sampler2D uHdrTex;
uniform sampler2D uGiTex;
uniform sampler2D uBloomTex;
uniform vec2 uVirtSize;
uniform float uGiStrength;
uniform float uBloomStrength;
uniform float uFeverFlash;
uniform float uDisplayP3;

in vec2 vUv;
out vec4 fragColor;

vec3 acesFilmic(vec3 x) {
  vec3 v = max(x, vec3(0.0));
  const float a = 2.51;
  const float b = 0.03;
  const float c = 2.43;
  const float d = 0.59;
  const float e = 0.14;
  return clamp((v * (a * v + b)) / (v * (c * v + d) + e), 0.0, 1.0);
}

void main() {
  // Strict pixel-snapped nearest UV for razor-sharp 2D voxel silhouettes
  vec2 snapUv = (floor(vUv * uVirtSize) + 0.5) / uVirtSize;
  vec3 hdr = texture(uHdrTex, snapUv).rgb;
  vec3 gi = texture(uGiTex, vUv).rgb * uGiStrength;
  vec3 bloom = texture(uBloomTex, vUv).rgb * uBloomStrength;

  vec3 col = hdr + gi + bloom;
  // Subtle fever golden/cryo edge gleam
  float vig = smoothstep(0.95, 0.25, length(vUv - 0.5));
  col *= mix(0.86, 1.03, vig);
  col += vec3(0.06, 0.12, 0.16) * uFeverFlash * (1.0 - vig);

  col = acesFilmic(col * 1.12);
  // Display-P3 gamut saturation lift & AMOLED true-black toe crush
  if (uDisplayP3 > 0.5) {
    float luma = dot(col, vec3(0.2126, 0.7152, 0.0722));
    col = mix(vec3(luma), col, 1.10);
  }
  col = max(col - vec3(0.008), vec3(0.0)) / 0.992;
  col = pow(clamp(col, 0.0, 1.0), vec3(1.0 / 2.2));
  fragColor = vec4(col, 1.0);
}
`;

// 9. Layer-3 Independent Native-Res HUD / Voxel MSDF Text & Dual-Coded Shapes (Q32:A, Q34:A)
export const HUD_2D_VS = `#version 300 es
precision highp float;
precision highp int;
precision highp sampler2D;
layout(location = 0) in vec2 aPosPx;
layout(location = 1) in vec2 aUv;
layout(location = 2) in vec4 aColor;
layout(location = 3) in float aMode; // 0=solid rect, 1=font atlas, 2=ring/shape

uniform vec2 uViewport;
out vec2 vUv;
out vec4 vColor;
out float vMode;

void main() {
  vec2 ndc = (aPosPx / max(uViewport, vec2(1.0))) * 2.0 - 1.0;
  ndc.y = -ndc.y;
  vUv = aUv;
  vColor = aColor;
  vMode = aMode;
  gl_Position = vec4(ndc, 0.0, 1.0);
}
`;

export const HUD_2D_FS = `#version 300 es
precision highp float;
precision highp int;
precision highp sampler2D;
uniform sampler2D uFontAtlas;
in vec2 vUv;
in vec4 vColor;
in float vMode;
out vec4 fragColor;

void main() {
  if (vMode > 0.5 && vMode < 1.5) {
    // Voxel bitmap + crisp dark outline + subtle SDF glow from font_atlas.png
    vec4 t = texture(uFontAtlas, vUv);
    float fill = t.r;
    float outline = t.g;
    float glow = t.b;
    vec3 outCol = mix(vec3(0.03, 0.03, 0.06), vColor.rgb, fill);
    float alpha = max(outline, glow * 0.45) * vColor.a;
    if (alpha < 0.02) discard;
    fragColor = vec4(outCol + vColor.rgb * glow * 0.18 * (1.0 - fill), alpha);
  } else {
    fragColor = vColor;
  }
}
`;
