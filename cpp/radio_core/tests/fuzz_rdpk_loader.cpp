#include "rdpk/rdpk_loader.hpp"

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    (void)daytool::radio::RdpkLoader::validateBuffer(data, size);
    return 0;
}
