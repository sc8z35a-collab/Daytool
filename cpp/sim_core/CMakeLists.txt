cmake_minimum_required(VERSION 3.22)
project(sim_core VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(SIM_ENABLE_SANITIZERS "Enable ASan + UBSan on host builds" OFF)
option(SIM_BUILD_TESTS "Build host regression and stability tests" ON)
option(SIM_BUILD_FUZZER "Build libFuzzer SBIR1 fuzz target" OFF)
option(SIM_USE_BOX2D_V3 "Fetch and link Box2D v3.2 (MIT)" OFF)

set(SIM_CORE_SOURCES
    src/core/sim_sbir_reader.cpp
    src/physics/sim_rigid_world.cpp
    src/physics/sim_fluid_thermal.cpp
    src/optics/sim_optics_gi.cpp
    src/audio/sim_modal_audio.cpp
    src/audio/sim_oboe_output.cpp
    src/vulkan/sim_vulkan_renderer.cpp
    src/engine/sim_presets.cpp
    src/engine/sim_orchestrator.cpp
)

if(ANDROID)
    list(APPEND SIM_CORE_SOURCES src/jni/sim_jni_bridge.cpp)
    add_library(sim_core SHARED ${SIM_CORE_SOURCES})
else()
    add_library(sim_core STATIC ${SIM_CORE_SOURCES})
endif()

target_include_directories(sim_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

if(MSVC)
    target_compile_options(sim_core PRIVATE /W4 /WX)
else()
    target_compile_options(sim_core PRIVATE
        -Wall -Wextra -Wpedantic
        -fno-omit-frame-pointer
    )
endif()

if(SIM_ENABLE_SANITIZERS AND NOT ANDROID AND NOT MSVC)
    target_compile_options(sim_core PUBLIC -fsanitize=address,undefined -fno-sanitize-recover=all)
    target_link_options(sim_core PUBLIC -fsanitize=address,undefined)
endif()

if(SIM_USE_BOX2D_V3)
    include(FetchContent)
    FetchContent_Declare(
        box2d
        GIT_REPOSITORY https://github.com/erincatto/box2d.git
        GIT_TAG v3.2.0
        GIT_SHALLOW TRUE
    )
    set(BOX2D_SAMPLES OFF CACHE BOOL "" FORCE)
    set(BOX2D_UNIT_TESTS OFF CACHE BOOL "" FORCE)
    set(BOX2D_BENCHMARKS OFF CACHE BOOL "" FORCE)
    set(BOX2D_DOCS OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(box2d)
    target_link_libraries(sim_core PRIVATE box2d)
    target_compile_definitions(sim_core PRIVATE SIM_HAS_BOX2D_V3=1)
endif()

if(ANDROID)
    include(FetchContent)
    FetchContent_Declare(
        oboe
        GIT_REPOSITORY https://github.com/google/oboe.git
        GIT_TAG 1.11.2
        GIT_SHALLOW TRUE
    )
    FetchContent_MakeAvailable(oboe)
    find_library(ANDROID_LIB android REQUIRED)
    find_library(LOG_LIB log REQUIRED)
    find_library(VULKAN_LIB vulkan REQUIRED)
    target_link_libraries(sim_core PRIVATE oboe ${ANDROID_LIB} ${LOG_LIB} ${VULKAN_LIB})
    target_compile_definitions(sim_core PRIVATE SIM_ANDROID=1 SIM_HAS_VULKAN=1 SIM_HAS_OBOE=1)
    # Android 16+ 16 KB page-size ELF alignment requirement
    target_link_options(sim_core PRIVATE
        "-Wl,-z,max-page-size=16384"
        "-Wl,-z,common-page-size=16384"
    )
endif()

# Offline GLSL 450 -> SPIR-V 1.6 compilation & spirv-val validation when NDK glslc or glslangValidator is present
find_program(SIM_GLSLC glslc HINTS "${ANDROID_NDK}/shader-tools/linux-x86_64" "${ANDROID_NDK}/shader-tools/darwin-x86_64")
find_program(SIM_SPIRV_VAL spirv-val HINTS "${ANDROID_NDK}/shader-tools/linux-x86_64" "${ANDROID_NDK}/shader-tools/darwin-x86_64")
find_program(GLSLANG_VALIDATOR glslangValidator)
if(SIM_GLSLC OR GLSLANG_VALIDATOR)
    set(SHADER_FILES
        shaders/fluid_p2g_g2p.comp
        shaders/radiance_cascades.comp
        shaders/scene_composite.frag
    )
    set(SPV_OUTPUTS)
    foreach(SHADER ${SHADER_FILES})
        get_filename_component(SHADER_NAME ${SHADER} NAME)
        set(SPV_OUT "${CMAKE_CURRENT_BINARY_DIR}/spirv/${SHADER_NAME}.spv")
        if(SIM_GLSLC)
            set(COMPILE_CMD ${SIM_GLSLC} --target-env=vulkan1.3 -O "${CMAKE_CURRENT_SOURCE_DIR}/${SHADER}" -o "${SPV_OUT}")
        else()
            set(COMPILE_CMD ${GLSLANG_VALIDATOR} -V --target-env vulkan1.3 "${CMAKE_CURRENT_SOURCE_DIR}/${SHADER}" -o "${SPV_OUT}")
        endif()
        if(SIM_SPIRV_VAL)
            add_custom_command(
                OUTPUT ${SPV_OUT}
                COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/spirv"
                COMMAND ${COMPILE_CMD}
                COMMAND ${SIM_SPIRV_VAL} --target-env vulkan1.3 "${SPV_OUT}"
                DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/${SHADER}"
                COMMENT "Compiling & spirv-val validating GLSL 450 shader ${SHADER_NAME}"
            )
        else()
            add_custom_command(
                OUTPUT ${SPV_OUT}
                COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/spirv"
                COMMAND ${COMPILE_CMD}
                DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/${SHADER}"
                COMMENT "Compiling GLSL 450 shader ${SHADER_NAME} to SPIR-V"
            )
        endif()
        list(APPEND SPV_OUTPUTS ${SPV_OUT})
    endforeach()
    add_custom_target(sim_shaders ALL DEPENDS ${SPV_OUTPUTS})
endif()

if(SIM_BUILD_TESTS AND NOT ANDROID)
    enable_testing()
    add_executable(sim_core_tests tests/sim_core_tests.cpp)
    target_include_directories(sim_core_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_link_libraries(sim_core_tests PRIVATE sim_core)
    add_test(NAME sim_core_tests COMMAND sim_core_tests)
endif()

if(SIM_BUILD_FUZZER AND NOT ANDROID)
    add_executable(fuzz_sbir_loader tests/fuzz_sbir_loader.cpp)
    target_include_directories(fuzz_sbir_loader PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_link_libraries(fuzz_sbir_loader PRIVATE sim_core)
    target_compile_options(fuzz_sbir_loader PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_sbir_loader PRIVATE -fsanitize=fuzzer,address,undefined)
endif()
