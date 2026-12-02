#version 450
// SimBench v1.0 HDR Composite + Karis Bloom Mix + ACES Filmic Tone Mapping Fragment Shader

layout(location = 0) in vec2 vUv;
layout(location = 0) out vec4 outColor;

layout(set = 0, binding = 0) uniform sampler2D uHdrScene;
layout(set = 0, binding = 1) uniform sampler2D uBloomTex;

layout(push_constant) uniform CompositePush {
    float bloomStrength;
    float exposure;
    uint useAces;
} pc;

vec3 sanitizeVec3(vec3 v) {
    return vec3(
        (isnan(v.x) || isinf(v.x)) ? 0.0 : max(v.x, 0.0),
        (isnan(v.y) || isinf(v.y)) ? 0.0 : max(v.y, 0.0),
        (isnan(v.z) || isinf(v.z)) ? 0.0 : max(v.z, 0.0)
    );
}

vec3 acesFilmic(vec3 x) {
    const float a = 2.51;
    const float b = 0.03;
    const float c = 2.43;
    const float d = 0.59;
    const float e = 0.14;
    vec3 safe = min(max(x, vec3(0.0)), vec3(1000.0));
    return clamp((safe * (a * safe + b)) / (safe * (c * safe + d) + e), 0.0, 1.0);
}

float linearToSrgb(float c) {
    float v = clamp(c, 0.0, 1.0);
    return (v <= 0.0031308) ? (v * 12.92) : (1.055 * pow(v, 1.0 / 2.4) - 0.055);
}

void main() {
    float bloomGain = (isnan(pc.bloomStrength) || isinf(pc.bloomStrength)) ? 0.0 : clamp(pc.bloomStrength, 0.0, 4.0);
    float exposure = (isnan(pc.exposure) || isinf(pc.exposure)) ? 1.0 : clamp(pc.exposure, 0.0, 16.0);
    vec3 sceneRgb = sanitizeVec3(texture(uHdrScene, vUv).rgb);
    vec3 bloomRgb = sanitizeVec3(texture(uBloomTex, vUv).rgb);
    vec3 hdr = (sceneRgb + bloomRgb * bloomGain) * exposure;
    vec3 mapped = (pc.useAces != 0u) ? acesFilmic(hdr) : clamp(hdr, 0.0, 1.0);
    vec3 srgb = vec3(linearToSrgb(mapped.r), linearToSrgb(mapped.g), linearToSrgb(mapped.b));
    outColor = vec4(srgb, 1.0);
}
