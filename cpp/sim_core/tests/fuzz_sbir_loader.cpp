#include <cstddef>
#include <cstdint>

#include "core/sim_sbir_reader.hpp"
#include "sim_engine_c_api.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    simbench::SceneBlueprint bp;
    if (simbench::ParseSbir1Buffer(data, size, &bp)) {
        SimEngineHandle* h = sim_engine_create(SIM_TIER_FLUID_120, 48000);
        if (h != nullptr) {
            if (sim_engine_load_sbir1(h, data, size) == 0) {
                sim_engine_step(h, 1.0f / 60.0f);
            }
            sim_engine_destroy(h);
        }
    }
    return 0;
}
