#pragma once

#include <cstdint>
#include <string>

#include "core/sim_types.hpp"

namespace simbench {

uint32_t GetBuiltinPresetCount();
const char* GetBuiltinPresetId(uint32_t index);
bool BuildBuiltinPresetBlueprint(const std::string& preset_id, SceneBlueprint* out_bp);

}  // namespace simbench
