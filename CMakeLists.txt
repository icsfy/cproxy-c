cmake_minimum_required(VERSION 3.13)

# Extract version from include/cproxy.h (single source of truth)
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/include/cproxy.h" _cproxy_ver_line
     REGEX "^#define CPROXY_VERSION \"[0-9]+\\.[0-9]+\\.[0-9]+\"")
string(REGEX REPLACE ".*\"([0-9]+\\.[0-9]+\\.[0-9]+)\".*" "\\1" CPROXY_VER "${_cproxy_ver_line}")

project(cproxy VERSION ${CPROXY_VER} LANGUAGES C)

# Prevent in-tree builds to safeguard the custom Makefile
if(${CMAKE_SOURCE_DIR} STREQUAL ${CMAKE_BINARY_DIR})
    message(FATAL_ERROR "In-tree builds are not allowed. Please create a build directory (e.g. 'build') and run cmake from there, or use the provided Makefile.")
endif()

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Source files
set(SOURCES
    src/main.c
    src/util.c
    src/cmd.c
    src/cgroup.c
    src/iptables.c
    src/args.c
    src/proc.c
)

# Executable target
add_executable(cproxy ${SOURCES})

target_include_directories(cproxy PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_compile_definitions(cproxy PRIVATE _GNU_SOURCE)

# Hardening & Security Compilation Flags (matching Makefile)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cproxy PRIVATE
        -Wall -Wextra -Wstrict-prototypes -Wmissing-prototypes -Wshadow -Wformat=2 -Werror
        $<$<NOT:$<CONFIG:Debug>>:-O2>
        $<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=2>
        -fstack-protector-strong
        -fPIE
    )
    target_link_options(cproxy PRIVATE
        -Wl,-z,relro,-z,now
        -pie
    )
endif()

# Installation
include(GNUInstallDirs)
install(TARGETS cproxy RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
