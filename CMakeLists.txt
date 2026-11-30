cmake_minimum_required(VERSION 3.24)
project(aeschat
    VERSION 0.1.0
    DESCRIPTION "Encrypted client-server chat with a hand-written AES-128 (CTR + CMAC)"
    LANGUAGES CXX)

# ---------------------------------------------------------------------------
# Language standard and global options
# ---------------------------------------------------------------------------
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

option(AESCHAT_BUILD_TESTS "Build the GoogleTest test suite" ON)
option(AESCHAT_BUILD_CLIENT "Build the FTXUI client" ON)
option(AESCHAT_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(AESCHAT_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

# Version string shared by both executables (--version).
set(AESCHAT_VERSION "${PROJECT_VERSION}")

# ---------------------------------------------------------------------------
# Warnings / sanitizers, applied per target through this helper.
# ---------------------------------------------------------------------------
function(aeschat_set_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /permissive-)
        if(AESCHAT_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE /WX)
        endif()
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wconversion)
        if(AESCHAT_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE -Werror)
        endif()
    endif()
endfunction()

if(AESCHAT_SANITIZE AND NOT MSVC)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------
include(FetchContent)

# Boost.Asio is header-only (Boost::headers); Program_options is compiled.
find_package(Boost 1.81 REQUIRED COMPONENTS program_options)

if(AESCHAT_BUILD_CLIENT)
    set(FTXUI_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(FTXUI_BUILD_DOCS OFF CACHE BOOL "" FORCE)
    set(FTXUI_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(FTXUI_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(ftxui
        GIT_REPOSITORY https://github.com/ArthurSonzogni/FTXUI
        GIT_TAG        v7.0.3
        GIT_SHALLOW    TRUE)
    FetchContent_MakeAvailable(ftxui)
endif()

# ---------------------------------------------------------------------------
# Project modules
# ---------------------------------------------------------------------------
add_subdirectory(crypto)
add_subdirectory(protocol)
add_subdirectory(server)
if(AESCHAT_BUILD_CLIENT)
    add_subdirectory(client)
endif()

if(AESCHAT_BUILD_TESTS)
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)  # MSVC: match the runtime library
    FetchContent_Declare(googletest
        GIT_REPOSITORY https://github.com/google/googletest
        GIT_TAG        v1.18.0
        GIT_SHALLOW    TRUE)
    FetchContent_MakeAvailable(googletest)
    enable_testing()
    add_subdirectory(tests)
endif()
