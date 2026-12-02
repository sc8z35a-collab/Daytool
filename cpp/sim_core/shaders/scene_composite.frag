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

vec3 acesFilmic(vec3 x) {
    const float a = 2.51;
    const float b = 0.03;
    const float c = 2.43;
    const float d = 0.59;
    const float e = 0.14;
    return clamp((x * (a * x + b)) / (x * (c * x + d) + e), 0.0, 1.0);
}

void main() {
    vec3 hdr = texture(uHdrScene, vUv).rgb + texture(uBloomTex, vUv).rgb * pc.bloomStrength;
    hdr *= pc.exposure;
    vec3 mapped = (pc.useAces != 0u) ? acesFilmic(max(hdr, vec3(0.0))) : clamp(hdr, 0.0, 1.0);
    vec3 srgb = pow(mapped, vec3(1.0 / 2.2));
    outColor = vec4(srgb, 1.0);
}
