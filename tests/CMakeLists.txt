cmake_minimum_required(VERSION 3.20)

# Fetch GoogleTest
include(FetchContent)
FetchContent_Declare(
    googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG        v1.14.0
)
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)

enable_testing()

# Test target for portable logic (signature parsing, config, etc.)
# We compile the non-Windows-specific parts or mock them.
add_executable(delta_force_tests
    test_signature_parser.cpp
    test_config_loader.cpp
    test_thread_safety.cpp
)

target_include_directories(delta_force_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/third_party/nlohmann/..
)

target_link_libraries(delta_force_tests PRIVATE
    GTest::gtest_main
    GTest::gmock
)

include(GoogleTest)
gtest_discover_tests(delta_force_tests)
