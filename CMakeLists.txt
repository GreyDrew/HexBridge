cmake_minimum_required(VERSION 3.20)
project(HexBridge VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Single-config generators default to an unoptimised build; prefer Release.
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

include(FetchContent)
FetchContent_Declare(
    Corrosion
    GIT_REPOSITORY https://github.com/corrosion-rs/corrosion.git
    GIT_TAG v0.5
    GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(Corrosion)

# Build the Rust static library (the cxx bridge; it depends on ./engine).
corrosion_import_crate(MANIFEST_PATH core_engine/Cargo.toml)

# Build the `hxb-cli` command line tool (also depends on ./engine). The GUI's
# Tools > Open in Terminal looks for it next to the HexBridge executable.
corrosion_import_crate(MANIFEST_PATH cli/Cargo.toml)

# Generate the C++ side of the cxx bridge. This creates the `hexbridge_bridge`
# target; its header is included as "hexbridge_bridge/lib.rs.h".
corrosion_add_cxxbridge(hexbridge_bridge
    CRATE hexbridge_core
    FILES lib.rs
)

add_subdirectory(ui_layer)

# `ctest` runs the Rust unit tests of the engine and cli crates.
enable_testing()
if(DEFINED Rust_CARGO)
    foreach(crate engine cli core_engine)
        add_test(NAME ${crate}_tests
            COMMAND ${Rust_CARGO} test --manifest-path ${CMAKE_CURRENT_SOURCE_DIR}/${crate}/Cargo.toml)
    endforeach()
endif()
