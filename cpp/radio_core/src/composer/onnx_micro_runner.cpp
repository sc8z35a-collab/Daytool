#include "onnx_micro_runner.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <filesystem>
#include <vector>

#if defined(RADIO_ENABLE_ONNXRUNTIME)
#include <onnxruntime_c_api.h>
#endif

namespace daytool::radio {

struct OnnxMicroRunner::Impl {
    bool onnx_loaded{false};
    bool has_multi_heads{false};
    std::string loaded_path;
#if defined(RADIO_ENABLE_ONNXRUNTIME)
    const OrtApi* api{nullptr};
    OrtEnv* env{nullptr};
    OrtSessionOptions* opts{nullptr};
    OrtSession* session{nullptr};
    OrtMemoryInfo* mem_info{nullptr};
#endif

    void release() noexcept {
#if defined(RADIO_ENABLE_ONNXRUNTIME)
        if (api != nullptr) {
            if (session != nullptr) api->ReleaseSession(session);
            if (opts != nullptr) api->ReleaseSessionOptions(opts);
            if (mem_info != nullptr) api->ReleaseMemoryInfo(mem_info);
            if (env != nullptr) api->ReleaseEnv(env);
        }
        session = nullptr;
        opts = nullptr;
        mem_info = nullptr;
        env = nullptr;
#endif
        onnx_loaded = false;
        has_multi_heads = false;
        loaded_path.clear();
    }

    ~Impl() { release(); }
};

OnnxMicroRunner::OnnxMicroRunner()
    : impl_(new Impl()) {
    resetContext();
}

OnnxMicroRunner::~OnnxMicroRunner() {
    std::lock_guard<std::mutex> lock(runner_mutex_);
    onnx_active_.store(false, std::memory_order_release);
    delete impl_;
    impl_ = nullptr;
}

void OnnxMicroRunner::resetContext() noexcept {
    std::lock_guard<std::mutex> lock(runner_mutex_);
    recent_lead_pcs_.fill(0);
    recent_cursor_ = 0;
    hidden_contour_ = 0.0f;
}

bool OnnxMicroRunner::isOnnxSessionActive() const noexcept {
    return onnx_active_.load(std::memory_order_acquire);
}

bool OnnxMicroRunner::loadModelIfPresent(const std::string& pack_root_dir, bool ultra_tier) {
    std::lock_guard<std::mutex> lock(runner_mutex_);
    ultra_tier_ = ultra_tier;
    onnx_active_.store(false, std::memory_order_release);
    if (impl_ == nullptr) return false;
    impl_->release();

    if (pack_root_dir.empty() || pack_root_dir.find('\0') != std::string::npos) {
        return false;
    }

    std::error_code ec;
    const std::filesystem::path root(pack_root_dir);
    if (!std::filesystem::exists(root, ec) || !std::filesystem::is_directory(root, ec)) {
        return false;
    }

    const std::array<const char*, 5> candidates = ultra_tier
        ? std::array<const char*, 5>{
              "radio_ultra_int8.onnx",
              "radio_ultra_int4.onnx",
              "radio_standard_int8.onnx",
              "radio_standard_int4.onnx",
              "radio_symbolic.onnx"}
        : std::array<const char*, 5>{
              "radio_standard_int8.onnx",
              "radio_standard_int4.onnx",
              "radio_ultra_int8.onnx",
              "radio_ultra_int4.onnx",
              "radio_symbolic.onnx"};

    constexpr std::uintmax_t kMaxOnnxModelBytes = 128ULL * 1024ULL * 1024ULL;
    std::filesystem::path chosen;
    for (const char* name : candidates) {
        const std::filesystem::path p = root / name;
        ec.clear();
        if (!std::filesystem::is_regular_file(p, ec) || ec) continue;
        ec.clear();
        if (std::filesystem::is_symlink(p, ec) || ec) continue;
        ec.clear();
        const std::uintmax_t sz = std::filesystem::file_size(p, ec);
        if (ec || sz == 0U || sz > kMaxOnnxModelBytes) continue;
        chosen = p;
        break;
    }
    if (chosen.empty()) {
        return false;
    }

#if defined(RADIO_ENABLE_ONNXRUNTIME)
    const OrtApiBase* api_base = OrtGetApiBase();
    if (api_base == nullptr) return false;
    impl_->api = api_base->GetApi(ORT_API_VERSION);
    if (impl_->api == nullptr) return false;

    OrtStatus* st = impl_->api->CreateEnv(ORT_LOGGING_LEVEL_WARNING, "daytool_radio", &impl_->env);
    if (st != nullptr) {
        impl_->api->ReleaseStatus(st);
        impl_->release();
        return false;
    }
    st = impl_->api->CreateSessionOptions(&impl_->opts);
    if (st != nullptr) {
        impl_->api->ReleaseStatus(st);
        impl_->release();
        return false;
    }
    // Bounded thread count for POCO F7 big/medium cores without starving RT audio.
    auto checkOrtOpt = [&](OrtStatus* s) -> bool {
        if (s != nullptr) {
            impl_->api->ReleaseStatus(s);
            return false;
        }
        return true;
    };
    (void)checkOrtOpt(impl_->api->SetIntraOpNumThreads(impl_->opts, ultra_tier ? 4 : 2));
    (void)checkOrtOpt(impl_->api->SetInterOpNumThreads(impl_->opts, 1));
    (void)checkOrtOpt(impl_->api->SetSessionGraphOptimizationLevel(impl_->opts, ORT_ENABLE_ALL));
    (void)checkOrtOpt(impl_->api->SetSessionExecutionMode(impl_->opts, ORT_SEQUENTIAL));

    st = impl_->api->CreateSession(impl_->env, chosen.c_str(), impl_->opts, &impl_->session);
    if (st != nullptr) {
        impl_->api->ReleaseStatus(st);
        impl_->release();
        return false;
    }
    st = impl_->api->CreateCpuMemoryInfo(OrtArenaAllocator, OrtMemTypeDefault, &impl_->mem_info);
    if (st != nullptr) {
        impl_->api->ReleaseStatus(st);
        impl_->release();
        return false;
    }

    // Validate model has >= 1 input and >= 1 output, and detect 3-head models.
    size_t in_count = 0;
    size_t out_count = 0;
    OrtStatus* st_in_cnt = impl_->api->SessionGetInputCount(impl_->session, &in_count);
    OrtStatus* st_out_cnt = impl_->api->SessionGetOutputCount(impl_->session, &out_count);
    if (st_in_cnt != nullptr || st_out_cnt != nullptr || in_count < 1U || out_count < 1U) {
        if (st_in_cnt != nullptr) impl_->api->ReleaseStatus(st_in_cnt);
        if (st_out_cnt != nullptr) impl_->api->ReleaseStatus(st_out_cnt);
        impl_->release();
        return false;
    }
    impl_->has_multi_heads = (out_count >= 3U);

    impl_->onnx_loaded = true;
    impl_->loaded_path = chosen.string();
    onnx_active_.store(true, std::memory_order_release);
    return true;
#else
    (void)chosen;
    return false;
#endif
}

void OnnxMicroRunner::inferStepLogits(const BarPlan& bar,
                                      uint32_t step_in_bar_16th,
                                      TrackRole role,
                                      uint8_t prev_midi_note,
                                      SymbolicStepLogits& out_logits) {
    std::lock_guard<std::mutex> lock(runner_mutex_);
    out_logits.pitch_class_logits.fill(-4.0f);
    out_logits.octave_logits = {-1.8f, -0.3f, 1.2f, -0.2f, -1.6f};
    out_logits.duration_logits = {-0.6f, 0.5f, 0.8f, 0.2f};
    out_logits.velocity_logits = {-0.8f, 0.4f, 0.9f, 0.1f};
    out_logits.instrument_logits.fill(-6.0f);

    const uint32_t safe_step = step_in_bar_16th % 16U;

    // 1. Scale & functional chord priors
    for (int i = 0; i < 7; ++i) {
        out_logits.pitch_class_logits[bar.scale_pcs[i] % 12U] = 0.6f;
    }
    const bool strong_beat = ((safe_step % 4U) == 0U);
    const float chord_boost = strong_beat ? 2.4f : 1.15f;
    for (int i = 0; i < 4; ++i) {
        const uint8_t pc = bar.chord.tones[i] % 12U;
        out_logits.pitch_class_logits[pc] += chord_boost - 0.18f * static_cast<float>(i);
    }

    // 2. Voice-leading smoothness + melodic contour momentum (prevents chaotic leaps & flat drones)
    const uint8_t prev_pc = prev_midi_note % 12U;
    if (role == TrackRole::Lead) {
        const uint64_t wrapped_step = ((bar.bar_index % 1024ULL) * 16ULL) + static_cast<uint64_t>(safe_step);
        const float base_contour = std::isfinite(hidden_contour_) ? std::clamp(hidden_contour_, -1.0f, 1.0f) : 0.0f;
        const float next_contour = 0.72f * base_contour +
                                   0.28f * std::sin(0.39269908f * static_cast<float>(wrapped_step));
        hidden_contour_ = std::isfinite(next_contour) ? std::clamp(next_contour, -1.0f, 1.0f) : 0.0f;
        for (uint8_t pc = 0; pc < 12; ++pc) {
            int diff = static_cast<int>(pc) - static_cast<int>(prev_pc);
            if (diff > 6) diff -= 12;
            if (diff < -6) diff += 12;
            const int abs_d = std::abs(diff);
            if (abs_d == 0) {
                out_logits.pitch_class_logits[pc] -= 1.35f; // discourage static repetition
            } else if (abs_d <= 3) {
                out_logits.pitch_class_logits[pc] += 1.05f; // stepwise / third motion
            } else if (abs_d == 5 || abs_d == 7) {
                out_logits.pitch_class_logits[pc] += 0.45f; // consonant leap
            } else {
                out_logits.pitch_class_logits[pc] -= 0.70f;
            }
            // Directional contour bias
            if ((hidden_contour_ > 0.15f && diff > 0) || (hidden_contour_ < -0.15f && diff < 0)) {
                out_logits.pitch_class_logits[pc] += 0.35f;
            }
        }

        // Anti-stagnation penalty against recently overused pitch classes
        std::array<int, 12> counts{};
        for (uint8_t r : recent_lead_pcs_) {
            counts[r % 12U]++;
        }
        for (uint8_t pc = 0; pc < 12; ++pc) {
            if (counts[pc] >= 4) {
                out_logits.pitch_class_logits[pc] -= 0.45f * static_cast<float>(counts[pc] - 3);
            }
        }
        recent_lead_pcs_[recent_cursor_ & 15U] = prev_pc;
        ++recent_cursor_;
    } else if (role == TrackRole::Bass) {
        out_logits.pitch_class_logits[bar.chord.root_pc % 12U] += 2.6f;
        out_logits.pitch_class_logits[bar.chord.tones[2] % 12U] += 1.2f; // fifth
    }

    // 3. Duration & velocity dynamics shaped by macro energy and tier richness
    const float e = std::isfinite(bar.energy) ? std::clamp(bar.energy, 0.0f, 1.0f) : 0.5f;
    out_logits.velocity_logits = {
        1.2f - 2.2f * e,
        0.9f - 0.5f * e,
        0.5f + 1.1f * e,
        -1.2f + 2.4f * e
    };
    if (role == TrackRole::Pad || role == TrackRole::Harmony) {
        out_logits.duration_logits = {-2.2f, -0.4f, 0.8f, 1.8f};
    } else if (role == TrackRole::Bass) {
        out_logits.duration_logits = {-1.8f, 0.4f, 1.4f, 1.1f};
    } else if (role == TrackRole::Lead) {
        out_logits.duration_logits = {
            ultra_tier_ ? (-0.2f + 0.8f * e) : (-0.7f + 0.5f * e),
            0.85f + 0.5f * e,
            1.05f - 0.2f * e,
            0.30f - 0.5f * e
        };
    }

    // 4. Station & section-aware instrument preference logits (will be masked by Idea #2 Ensemble Pit)
    const StationProfile& st = stationProfile(bar.station_id);
    const uint32_t safe_section = std::min<uint32_t>(static_cast<uint32_t>(bar.section), 4U);
    auto boostGroup = [&](const uint8_t* ids, std::size_t count, float base_logit) {
        if (ids == nullptr || count == 0U) return;
        for (std::size_t i = 0; i < count; ++i) {
            const uint8_t id = ids[i];
            if (id < 64U) {
                // Rotate subtle ensemble color across macro sections
                const float sec_bias = ((safe_section + i) % count == 0U) ? 0.85f : 0.0f;
                out_logits.instrument_logits[id] = base_logit + sec_bias;
            }
        }
    };

    switch (role) {
        case TrackRole::Lead:    boostGroup(st.lead_instruments, 4, 2.2f); break;
        case TrackRole::Harmony: boostGroup(st.harmony_instruments, 4, 2.0f); break;
        case TrackRole::Bass:    boostGroup(st.bass_instruments, 2, 2.4f); break;
        case TrackRole::Perc:    boostGroup(st.perc_instruments, 2, 2.0f); break;
        case TrackRole::Pad:     boostGroup(st.pad_instruments, 2, 2.0f); break;
        default:                 boostGroup(st.lead_instruments, 4, 2.0f); break;
    }

#if defined(RADIO_ENABLE_ONNXRUNTIME)
    // Real ONNX Runtime INT8 neural residual logit modulation when a compatible `.onnx` is loaded.
    // Runs strictly on the non-RT Composer thread; output is clamped and masked downstream by Idea #2 Pit.
    if (impl_ != nullptr && impl_->onnx_loaded && impl_->session != nullptr &&
        impl_->api != nullptr && impl_->mem_info != nullptr) {
        const uint32_t safe_station = bar.station_id % kStationCount;
        const uint32_t safe_role = std::min<uint32_t>(static_cast<uint32_t>(role), 4U);
        const float safe_bpm = std::isfinite(bar.bpm) ? std::clamp(bar.bpm, 40.0f, 240.0f) : 84.0f;
        float features[8] = {
            static_cast<float>(safe_station) / 5.0f,
            static_cast<float>(safe_section) / 4.0f,
            e,
            static_cast<float>(safe_step) / 16.0f,
            static_cast<float>(bar.chord.root_pc % 12U) / 12.0f,
            static_cast<float>(prev_pc) / 12.0f,
            static_cast<float>(safe_role) / 4.0f,
            safe_bpm / 140.0f
        };
        const int64_t dims[2] = {1, 8};
        OrtValue* in_tensor = nullptr;
        OrtStatus* st_in = impl_->api->CreateTensorWithDataAsOrtValue(
            impl_->mem_info, features, sizeof(features), dims, 2,
            ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT, &in_tensor);
        if (st_in == nullptr && in_tensor != nullptr) {
            const char* in_names[1] = {"features"};
            const char* out_names_3[3] = {"pitch_logits", "duration_logits", "velocity_logits"};
            const size_t n_outs = impl_->has_multi_heads ? 3U : 1U;
            OrtValue* out_tensors[3] = {nullptr, nullptr, nullptr};

            auto extractFloatTensor = [&](OrtValue* val, size_t min_elems) -> const float* {
                if (val == nullptr) return nullptr;
                int is_tensor = 0;
                OrtStatus* st_chk = impl_->api->IsTensor(val, &is_tensor);
                if (st_chk != nullptr) {
                    impl_->api->ReleaseStatus(st_chk);
                    return nullptr;
                }
                if (!is_tensor) return nullptr;
                OrtTensorTypeAndShapeInfo* info = nullptr;
                OrtStatus* st_info = impl_->api->GetTensorTypeAndShape(val, &info);
                if (st_info != nullptr || info == nullptr) {
                    if (st_info != nullptr) impl_->api->ReleaseStatus(st_info);
                    return nullptr;
                }
                ONNXTensorElementDataType elem_type = ONNX_TENSOR_ELEMENT_DATA_TYPE_UNDEFINED;
                OrtStatus* st_type = impl_->api->GetTensorElementType(info, &elem_type);
                size_t elem_count = 0;
                OrtStatus* st_cnt = impl_->api->GetTensorShapeElementCount(info, &elem_count);
                impl_->api->ReleaseTensorTypeAndShapeInfo(info);
                if (st_type != nullptr || st_cnt != nullptr ||
                    elem_type != ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT ||
                    elem_count < min_elems) {
                    if (st_type != nullptr) impl_->api->ReleaseStatus(st_type);
                    if (st_cnt != nullptr) impl_->api->ReleaseStatus(st_cnt);
                    return nullptr;
                }
                float* data = nullptr;
                OrtStatus* st_data = impl_->api->GetTensorMutableData(val, reinterpret_cast<void**>(&data));
                if (st_data != nullptr || data == nullptr) {
                    if (st_data != nullptr) impl_->api->ReleaseStatus(st_data);
                    return nullptr;
                }
                return data;
            };

            OrtStatus* st_run = impl_->api->Run(
                impl_->session, nullptr, in_names, &in_tensor, 1, out_names_3, n_outs, out_tensors);
            if (st_run == nullptr) {
                if (const float* p_data = extractFloatTensor(out_tensors[0], 12U)) {
                    for (int pc = 0; pc < 12; ++pc) {
                        if (std::isfinite(p_data[pc])) {
                            out_logits.pitch_class_logits[pc] += 0.65f * std::clamp(p_data[pc], -2.5f, 2.5f);
                        }
                    }
                }
                if (n_outs >= 3U) {
                    if (const float* d_data = extractFloatTensor(out_tensors[1], 4U)) {
                        for (int k = 0; k < 4; ++k) {
                            if (std::isfinite(d_data[k])) {
                                out_logits.duration_logits[k] += 0.50f * std::clamp(d_data[k], -2.0f, 2.0f);
                            }
                        }
                    }
                    if (const float* v_data = extractFloatTensor(out_tensors[2], 4U)) {
                        for (int k = 0; k < 4; ++k) {
                            if (std::isfinite(v_data[k])) {
                                out_logits.velocity_logits[k] += 0.50f * std::clamp(v_data[k], -2.0f, 2.0f);
                            }
                        }
                    }
                }
            } else {
                impl_->api->ReleaseStatus(st_run);
            }
            for (size_t i = 0; i < n_outs; ++i) {
                if (out_tensors[i] != nullptr) {
                    impl_->api->ReleaseValue(out_tensors[i]);
                }
            }
            impl_->api->ReleaseValue(in_tensor);
        } else if (st_in != nullptr) {
            impl_->api->ReleaseStatus(st_in);
        }
    }
#endif
}

} // namespace daytool::radio
