# Linux Unified Collector (LUC)
# Copyright (c) 2026 Linux Unified Collector Contributors
# Licensed under the MIT License.

cmake_minimum_required(VERSION 3.20)
project(luc-native VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# --- Dependencies (Managed via vcpkg) ---
find_package(spdlog REQUIRED)
find_package(glaze REQUIRED)
find_package(CLI11 REQUIRED)
find_package(nlohmann_json REQUIRED)
find_package(LibArchive REQUIRED)
find_package(CURL REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(GTest REQUIRED)

# bshoshany-thread-pool is header-only
find_path(BSHOSHANY_THREAD_POOL_INCLUDE_DIRS "BS_thread_pool.hpp")

# --- Includes ---
include_directories(include)
include_directories(src)
include_directories(${BSHOSHANY_THREAD_POOL_INCLUDE_DIRS})

# --- Sources ---
file(GLOB_RECURSE SOURCES 
    "src/core/*.cpp"
    "src/collectors/*.cpp"
    "src/adapters/*.cpp"
    "src/utils/*.cpp"
)

# --- Executable ---
add_executable(luc-native src/main.cpp ${SOURCES})

if(VCPKG_TARGET_TRIPLET MATCHES "-static$")
    target_link_options(luc-native PRIVATE -static-libgcc -static-libstdc++)
endif()

target_link_libraries(luc-native PRIVATE 
    spdlog::spdlog
    glaze::glaze
    CLI11::CLI11
    nlohmann_json::nlohmann_json
    LibArchive::LibArchive
    CURL::libcurl
    OpenSSL::Crypto
)

# --- Tests ---
enable_testing()
add_executable(luc-tests
    tests/unit/test_main.cpp
    tests/unit/test_config.cpp
    tests/unit/test_output.cpp
    tests/unit/test_base_collectors.cpp
    tests/unit/test_engine.cpp
    tests/unit/test_utils.cpp
    ${SOURCES}
)
target_link_libraries(luc-tests PRIVATE 
    GTest::gtest_main
    spdlog::spdlog
    glaze::glaze
    CLI11::CLI11
    nlohmann_json::nlohmann_json
    LibArchive::LibArchive
    CURL::libcurl
    OpenSSL::Crypto
)
add_test(NAME unit-tests COMMAND luc-tests)
