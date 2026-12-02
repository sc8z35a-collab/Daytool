#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "core/sim_types.hpp"

namespace simbench {

uint32_t ComputeCrc32Ieee(const uint8_t* data, size_t len);

bool ParseSbir1Buffer(
    const uint8_t* data,
    size_t len,
    SceneBlueprint* out_blueprint,
    std::string* out_error = nullptr
);

}  // namespace simbench
