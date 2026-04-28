cmake_minimum_required(VERSION 3.20)
project(retSpoof LANGUAGES CXX)

# ── compiler requirements ──────────────────────────────────────────────────────
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Windows x64 only
if(NOT WIN32)
    message(FATAL_ERROR "retSpoof targets Windows x64 only.")
endif()

# ── executable ────────────────────────────────────────────────────────────────
add_executable(retSpoof main.cpp)

target_include_directories(retSpoof PRIVATE include)

# Link Windows libraries required by the demos
target_link_libraries(retSpoof PRIVATE
    kernel32
    user32
)

# ── MSVC / Clang-cl flags ──────────────────────────────────────────────────────
if(MSVC)
    target_compile_options(retSpoof PRIVATE
        /W4          # high warning level
        /WX          # warnings as errors
        /permissive- # strict conformance
        /GS-         # disable buffer security check (not needed for this demo)
        /EHsc        # C++ exceptions
    )

    # Optimised release build
    target_compile_options(retSpoof PRIVATE
        $<$<CONFIG:Release>:/O2 /Oi /GL>
    )
    target_link_options(retSpoof PRIVATE
        $<$<CONFIG:Release>:/LTCG>
    )
endif()
