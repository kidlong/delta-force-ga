cmake_minimum_required(VERSION 3.20)
project(DeltaForceGarena VERSION 1.0.0 LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# -----------------------------------------------------------------------------
# Options
# -----------------------------------------------------------------------------
option(BUILD_DRIVER "Build the kernel driver (requires WDK)" OFF)
option(BUILD_TESTS "Build unit tests" ON)
option(ENABLE_SANITIZERS "Enable ASan/UBSan for tests" OFF)

# -----------------------------------------------------------------------------
# Global settings
# -----------------------------------------------------------------------------
if(MSVC)
    add_compile_options(/W4 /permissive- /Zc:__cplusplus)
    add_compile_definitions(NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

# Vendored nlohmann/json
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
set(NLOHMANN_JSON_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/nlohmann")

# -----------------------------------------------------------------------------
# DeltaForce DLL
# -----------------------------------------------------------------------------
add_library(delta_force SHARED
    src/main.cpp
    src/hack_core.cpp
    src/anti_detect.cpp
    src/memory_utils.cpp
    src/tls_callback.cpp
)

target_include_directories(delta_force PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${NLOHMANN_JSON_DIR}/..
)

target_link_libraries(delta_force PRIVATE
    ntdll.lib
    psapi.lib
)

# Export symbols for injection
set_target_properties(delta_force PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
    LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
    ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib
)

# -----------------------------------------------------------------------------
# Kernel Driver (WDK)
# -----------------------------------------------------------------------------
if(BUILD_DRIVER)
    # Require WDK environment variables
    if(NOT DEFINED ENV{WDKContentRoot})
        message(FATAL_ERROR "WDKContentRoot environment variable not set. Please run from a WDK build environment.")
    endif()

    message(STATUS "WDK detected at: $ENV{WDKContentRoot}")

    add_library(DeltaForceDrv MODULE
        src/driver/delta_force_driver.c
    )

    target_compile_options(DeltaForceDrv PRIVATE
        /kernel /W4 /WX
    )

    set_target_properties(DeltaForceDrv PROPERTIES
        SUFFIX ".sys"
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
    )
endif()

# -----------------------------------------------------------------------------
# Testing
# -----------------------------------------------------------------------------
if(BUILD_TESTS AND NOT BUILD_DRIVER)
    # On non-Windows hosts we can still compile user-mode logic tests.
    # On Windows hosts we can run full integration tests.
    enable_testing()
    add_subdirectory(tests)
endif()

# -----------------------------------------------------------------------------
# Install
# -----------------------------------------------------------------------------
install(TARGETS delta_force RUNTIME DESTINATION .)
install(FILES config/settings.json config/signatures.json config/cache.json DESTINATION config)
install(FILES injector/inject.py DESTINATION injector)
