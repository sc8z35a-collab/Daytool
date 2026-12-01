cmake_minimum_required(VERSION 3.22)
project(daytool_radio_core LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(RADIO_BUILD_TESTS "Build host unit tests and headless auditor" ON)
option(RADIO_ENABLE_SANITIZERS "Enable ASan + UBSan on host builds" OFF)
option(RADIO_ENABLE_FUZZER "Build libFuzzer target for RDPK loader" OFF)
option(RADIO_FETCH_FLAC "Fetch Xiph libFLAC 1.5.0 via FetchContent (default ON on Android)" OFF)
set(RADIO_ONNXRUNTIME_DIR "" CACHE PATH "Optional ONNX Runtime headers/lib directory")

include(FetchContent)

# ---------------------------------------------------------------------------
# Dependencies: libFLAC (1.5.0 via FetchContent on Android, system libFLAC on host)
#               Oboe 1.11.2 (Android only, fixes 1.11.0 AAudio callback bug)
# ---------------------------------------------------------------------------
if(ANDROID OR RADIO_FETCH_FLAC)
    set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
    set(BUILD_CXXLIBS OFF CACHE BOOL "" FORCE)
    set(BUILD_PROGRAMS OFF CACHE BOOL "" FORCE)
    set(BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
    set(BUILD_DOCS OFF CACHE BOOL "" FORCE)
    set(INSTALL_MANPAGES OFF CACHE BOOL "" FORCE)
    set(WITH_OGG OFF CACHE BOOL "" FORCE)
    set(ENABLE_MULTITHREADING ON CACHE BOOL "" FORCE)

    FetchContent_Declare(
        flac
        GIT_REPOSITORY https://github.com/xiph/flac.git
        GIT_TAG        1.5.0
        GIT_SHALLOW    TRUE
    )
    FetchContent_MakeAvailable(flac)
    set(RADIO_FLAC_TARGET FLAC::FLAC)
else()
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(SYSTEM_FLAC REQUIRED IMPORTED_TARGET flac)
        set(RADIO_FLAC_TARGET PkgConfig::SYSTEM_FLAC)
    else()
        find_library(FLAC_LIB NAMES FLAC REQUIRED)
        find_path(FLAC_INC NAMES FLAC/stream_encoder.h REQUIRED)
        add_library(system_flac INTERFACE)
        target_link_libraries(system_flac INTERFACE "${FLAC_LIB}")
        target_include_directories(system_flac INTERFACE "${FLAC_INC}")
        set(RADIO_FLAC_TARGET system_flac)
    endif()
endif()

if(ANDROID)
    FetchContent_Declare(
        oboe
        GIT_REPOSITORY https://github.com/google/oboe.git
        GIT_TAG        1.11.2
        GIT_SHALLOW    TRUE
    )
    FetchContent_MakeAvailable(oboe)
endif()

# ---------------------------------------------------------------------------
# Core Library Sources
# ---------------------------------------------------------------------------
set(RADIO_CORE_SOURCES
    src/rdpk/rdpk_loader.cpp
    src/composer/macro_form_planner.cpp
    src/composer/onnx_micro_runner.cpp
    src/composer/ensemble_pit_controller.cpp
    src/synth/radio_synth_core.cpp
    src/dsp/auto_spatial_mixer.cpp
    src/recorder/aircheck_flac_recorder.cpp
    src/audio/oboe_dual_path_output.cpp
    src/engine/radio_orchestrator.cpp
)

if(ANDROID)
    list(APPEND RADIO_CORE_SOURCES src/jni/radio_jni_bridge.cpp)
    add_library(radio_core SHARED ${RADIO_CORE_SOURCES})
else()
    add_library(radio_core STATIC ${RADIO_CORE_SOURCES})
endif()

target_include_directories(radio_core
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
    PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_compile_options(radio_core PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Wno-unused-parameter
)

if(ANDROID)
    target_compile_definitions(radio_core PRIVATE RADIO_ENABLE_OBOE=1)
    # Enforce 16 KB ELF LOAD alignment for Android 15/16/17+ 64-bit devices
    target_link_options(radio_core PRIVATE
        -Wl,-z,max-page-size=16384
        -Wl,-z,common-page-size=16384
    )
    target_link_libraries(radio_core PRIVATE
        oboe
        ${RADIO_FLAC_TARGET}
        log
        android
    )
else()
    find_package(Threads REQUIRED)
    target_link_libraries(radio_core PUBLIC
        ${RADIO_FLAC_TARGET}
        Threads::Threads
    )
endif()

# Optional ONNX Runtime C API integration (Linux x64 & Android arm64-v8a/x86_64)
if(RADIO_ONNXRUNTIME_DIR AND EXISTS "${RADIO_ONNXRUNTIME_DIR}/include/onnxruntime_c_api.h")
    if(ANDROID)
        set(_ORT_LIB_HINTS
            "${RADIO_ONNXRUNTIME_DIR}/lib/android/${ANDROID_ABI}"
            "${RADIO_ONNXRUNTIME_DIR}/lib/${ANDROID_ABI}"
            "${RADIO_ONNXRUNTIME_DIR}/lib"
        )
    else()
        set(_ORT_LIB_HINTS
            "${RADIO_ONNXRUNTIME_DIR}/lib/linux-x64"
            "${RADIO_ONNXRUNTIME_DIR}/lib"
        )
    endif()
    find_library(ORT_LIB NAMES onnxruntime PATHS ${_ORT_LIB_HINTS} NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH)
    if(ORT_LIB)
        get_filename_component(ORT_LIB_DIR "${ORT_LIB}" DIRECTORY)
        target_compile_definitions(radio_core PUBLIC RADIO_ENABLE_ONNXRUNTIME=1)
        target_include_directories(radio_core PRIVATE "${RADIO_ONNXRUNTIME_DIR}/include")
        target_link_libraries(radio_core PUBLIC "${ORT_LIB}")
        if(NOT ANDROID)
            set(CMAKE_BUILD_RPATH "${ORT_LIB_DIR}")
        endif()
        message(STATUS "DAYTOOL Radio: ONNX Runtime enabled (${ORT_LIB})")
    else()
        message(FATAL_ERROR "RADIO_ONNXRUNTIME_DIR=${RADIO_ONNXRUNTIME_DIR} set, but libonnxruntime.so not found in ${_ORT_LIB_HINTS}")
    endif()
endif()

if(RADIO_ENABLE_SANITIZERS AND NOT ANDROID)
    target_compile_options(radio_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(radio_core PUBLIC -fsanitize=address,undefined)
endif()

if(RADIO_ENABLE_FUZZER AND NOT ANDROID)
    target_compile_options(radio_core PRIVATE -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer)
endif()

# ---------------------------------------------------------------------------
# Host Unit Tests, Idea #C Headless Auditor, and Optional libFuzzer Target
# ---------------------------------------------------------------------------
if(RADIO_BUILD_TESTS AND NOT ANDROID)
    enable_testing()

    add_executable(radio_core_tests
        tests/radio_core_tests.cpp
    )
    target_include_directories(radio_core_tests PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
    )
    target_link_libraries(radio_core_tests PRIVATE radio_core)
    add_test(NAME radio_core_unit_tests COMMAND radio_core_tests)

    add_executable(radio_headless_auditor
        tests/headless_auditor_main.cpp
    )
    target_include_directories(radio_headless_auditor PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
    )
    target_link_libraries(radio_headless_auditor PRIVATE radio_core)

    if(RADIO_ENABLE_FUZZER)
        add_executable(fuzz_rdpk_loader tests/fuzz_rdpk_loader.cpp)
        target_include_directories(fuzz_rdpk_loader PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/include"
            "${CMAKE_CURRENT_SOURCE_DIR}/src"
        )
        target_compile_options(fuzz_rdpk_loader PRIVATE -fsanitize=fuzzer,address,undefined)
        target_link_options(fuzz_rdpk_loader PRIVATE -fsanitize=fuzzer,address,undefined)
        target_link_libraries(fuzz_rdpk_loader PRIVATE radio_core)
    endif()
endif()
