cmake_minimum_required(VERSION 3.5)
project (kptools)

file(GLOB_RECURSE LIB_SOURCES "lib/*.c")
# Vendored zstd is used only when the target has no zstd package. Otherwise
# these sources would duplicate symbols from the system library.
list(FILTER LIB_SOURCES EXCLUDE REGEX ".*/lib/zstd/lib/.*\\.c$")

include_directories(${CMAKE_CURRENT_BINARY_DIR})
add_definitions(-DZSTD_DISABLE_ASM)
add_definitions(-DXZ_DEC_ANY_CHECK)
set(SOURCES
    image.c
    kallsym.c
    kptools.c
    order.c
    insn.c
    patch.c
    symbol.c
    kpm.c
    common.c
    bootimg.c
    x86_64.c
    x86_32.c
)

add_executable(
    kptools 
    ${SOURCES}
    ${LIB_SOURCES}
)

file(GLOB_RECURSE ALL_HEADERS "lib/*.h")
set(LIB_INCLUDE_DIRS "")
foreach(_header_file ${ALL_HEADERS})
    get_filename_component(_dir ${_header_file} DIRECTORY)
    list(APPEND LIB_INCLUDE_DIRS ${_dir})
endforeach()
list(REMOVE_DUPLICATES LIB_INCLUDE_DIRS)

target_include_directories(kptools PRIVATE ${LIB_INCLUDE_DIRS})
target_compile_definitions(kptools PRIVATE BZ_NO_STDIO XZ_DEC_X86)
find_package(ZLIB REQUIRED)
set(ZSTD_LINK_TARGET zstd::libzstd)
find_package(zstd QUIET)
# CMake package names differ across distributions. MSYS2 exports
# zstd::libzstd, while Debian/Ubuntu export shared/static targets instead.
if(zstd_FOUND AND NOT TARGET zstd::libzstd)
    if(TARGET zstd::libzstd_shared)
        set(ZSTD_LINK_TARGET zstd::libzstd_shared)
    elseif(TARGET zstd::libzstd_static)
        set(ZSTD_LINK_TARGET zstd::libzstd_static)
    else()
        set(zstd_FOUND FALSE)
    endif()
endif()
if(NOT zstd_FOUND)
    if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/lib/zstd/lib/zstd.h")
        message(FATAL_ERROR "No zstd package and no vendored lib/zstd sources")
    endif()
    file(GLOB_RECURSE ZSTD_SOURCES
        "${CMAKE_CURRENT_SOURCE_DIR}/lib/zstd/lib/common/*.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/lib/zstd/lib/compress/*.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/lib/zstd/lib/decompress/*.c")
    # Zstd prefixes its XXH symbols (ZSTD_XXH*), so its xxhash.c can coexist
    # with the independent copy bundled under lib/lz4.
    target_sources(kptools PRIVATE ${ZSTD_SOURCES})
    add_library(zstd::libzstd INTERFACE IMPORTED)
endif()
target_include_directories(kptools PRIVATE ${ZLIB_INCLUDE_DIRS})

target_link_libraries(kptools PRIVATE ${ZLIB_LIBRARIES} ${ZSTD_LINK_TARGET})
