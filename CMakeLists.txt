cmake_minimum_required(VERSION 3.16)
project(BUGBUSTER VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Export compile commands for tooling
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Common warning flags
set(BB_WARN_FLAGS -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion)

# Target runtime library (linked into investigated target programs)
# Must NOT be compiled with -finstrument-functions or sanitizers.
add_library(bb_runtime STATIC
    src/runtime.c
)
target_include_directories(bb_runtime PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_options(bb_runtime PRIVATE ${BB_WARN_FLAGS} -O2 -g)
find_package(Threads REQUIRED)
target_link_libraries(bb_runtime PUBLIC Threads::Threads ${CMAKE_DL_LIBS})

# Core BUGBUSTER analysis library (shared by CLI and tests)
add_library(bb_core STATIC
    src/utilities.c
    src/compiler.c
    src/process.c
    src/event_store.c
    src/memory_tracker.c
    src/function_tracer.c
    src/analyzer.c
    src/causal_engine.c
    src/report_generator.c
    src/cli.c
)
target_include_directories(bb_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_definitions(bb_core PUBLIC
    BB_PROJECT_ROOT="${CMAKE_CURRENT_SOURCE_DIR}"
    BB_BUILD_LIB_DIR="${CMAKE_CURRENT_BINARY_DIR}"
    BB_INCLUDE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_compile_options(bb_core PRIVATE ${BB_WARN_FLAGS} -g)
target_link_libraries(bb_core PUBLIC Threads::Threads)

# Main CLI binary
add_executable(bugbuster
    src/main.c
)
target_compile_options(bugbuster PRIVATE ${BB_WARN_FLAGS} -g)
target_link_libraries(bugbuster PRIVATE bb_core)
add_dependencies(bugbuster bb_runtime)

# Tests
enable_testing()

add_executable(test_unit tests/unit/test_unit.c)
target_compile_options(test_unit PRIVATE ${BB_WARN_FLAGS} -g)
target_link_libraries(test_unit PRIVATE bb_core)
add_test(NAME unit_tests COMMAND test_unit)

add_executable(test_integration tests/integration/test_integration.c)
target_compile_options(test_integration PRIVATE ${BB_WARN_FLAGS} -g)
target_link_libraries(test_integration PRIVATE bb_core)
add_test(NAME integration_tests COMMAND test_integration)

add_executable(test_regression tests/regression/test_regression.c)
target_compile_options(test_regression PRIVATE ${BB_WARN_FLAGS} -g)
target_link_libraries(test_regression PRIVATE bb_core)
add_test(NAME regression_tests COMMAND test_regression)
