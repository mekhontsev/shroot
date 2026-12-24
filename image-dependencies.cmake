# Archive code belongs to the offline image tool, never the syscall adapter.
include(FetchContent)
include(${CMAKE_CURRENT_LIST_DIR}/digest-dependencies.cmake)
FetchContent_Declare(guest_zlib
    URL https://github.com/madler/zlib/releases/download/v1.3.2/zlib-1.3.2.tar.gz
    URL_HASH SHA256=bb329a0a2cd0274d05519d61c667c062e06990d72e125ee2dfa8de64f0119d16
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
set(ZLIB_BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(ZLIB_BUILD_SHARED OFF CACHE BOOL "" FORCE)
set(ZLIB_BUILD_STATIC ON CACHE BOOL "" FORCE)
set(ZLIB_INSTALL OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(guest_zlib)
set(ZLIB_INCLUDE_DIR "${guest_zlib_SOURCE_DIR};${guest_zlib_BINARY_DIR}" CACHE STRING "" FORCE)
set(ZLIB_LIBRARY zlibstatic CACHE STRING "" FORCE)

FetchContent_Declare(guest_zstd
    URL https://github.com/facebook/zstd/releases/download/v1.5.7/zstd-1.5.7.tar.gz
    URL_HASH SHA256=eb33e51f49a15e023950cd7825ca74a4a2b43db8354825ac24fc1b7ee09e6fa3
    SOURCE_SUBDIR build/cmake
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
set(ZSTD_BUILD_SHARED OFF CACHE BOOL "" FORCE)
set(ZSTD_BUILD_STATIC ON CACHE BOOL "" FORCE)
set(ZSTD_BUILD_PROGRAMS OFF CACHE BOOL "" FORCE)
set(ZSTD_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(ZSTD_MULTITHREAD_SUPPORT OFF CACHE BOOL "" FORCE)
set(ZSTD_LEGACY_SUPPORT OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(guest_zstd)
set(ZSTD_INCLUDE_DIR "${guest_zstd_SOURCE_DIR}/lib" CACHE PATH "" FORCE)
set(ZSTD_LIBRARY libzstd_static CACHE STRING "" FORCE)

# Rootfs imports need the streaming XZ decoder, not the command-line tools,
# encoders or a host liblzma. Keep the decoder private to the tar reader.
FetchContent_Declare(guest_xz
    URL https://github.com/tukaani-project/xz/releases/download/v5.8.4/xz-5.8.4.tar.xz
    URL_HASH SHA256=4ce24038fd4221e0d13bc1a2de7a4db56e90b92b3bf75321f6c14be73f65de4b
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    SOURCE_SUBDIR shroot-no-auto-add)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
foreach(feature TOOL_XZ TOOL_XZDEC TOOL_LZMADEC TOOL_LZMAINFO DOC NLS MICROLZMA_ENCODER MICROLZMA_DECODER LZIP_DECODER)
    set(XZ_${feature} OFF CACHE BOOL "" FORCE)
endforeach()
set(XZ_THREADS no CACHE STRING "" FORCE)
set(XZ_ENCODERS "" CACHE STRING "" FORCE)
FetchContent_MakeAvailable(guest_xz)
function(shroot_add_xz_decoder)
    set(BUILD_TESTING OFF)
    add_subdirectory("${guest_xz_SOURCE_DIR}" "${guest_xz_BINARY_DIR}" EXCLUDE_FROM_ALL)
    target_include_directories(liblzma INTERFACE "$<BUILD_INTERFACE:${guest_xz_SOURCE_DIR}/src/liblzma/api>")
endfunction()
shroot_add_xz_decoder()

FetchContent_Declare(guest_archive
    URL https://github.com/libarchive/libarchive/releases/download/v3.8.9/libarchive-3.8.9.tar.xz
    URL_HASH SHA256=888c934f9d95648ecb9163dc8e23ab80a476ecb81a8f1154704a227b5b676dde
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
foreach(feature MBEDTLS NETTLE OPENSSL LIBB2 LZ4 LZO LZMA BZip2 LIBXML2 EXPAT WIN32_XMLLITE
        PCREPOSIX PCRE2POSIX CNG TAR CPIO CAT UNZIP TEST COVERAGE INSTALL ICONV ACL XATTR LIBGCC)
    set(ENABLE_${feature} OFF CACHE BOOL "" FORCE)
endforeach()
set(ENABLE_ZLIB ON CACHE BOOL "" FORCE)
set(ENABLE_ZSTD ON CACHE BOOL "" FORCE)
set(LIBMD_FOUND FALSE CACHE INTERNAL "No host crypto dependency" FORCE)
# These symbols are provided by the pinned source target. Configure-time link
# probes cannot link a build-tree target before it has been built.
set(HAVE_LIBZSTD 1 CACHE INTERNAL "Bundled zstd streaming decompressor" FORCE)
set(HAVE_ZSTD_compressStream 1 CACHE INTERNAL "Bundled zstd streaming compressor" FORCE)
set(HAVE_ZSTD_minCLevel 1 CACHE INTERNAL "Bundled zstd compression bounds" FORCE)
FetchContent_MakeAvailable(guest_archive)

# Linux paths are byte strings. Even in a UTF-8 locale libarchive normalizes
# distinct PAX names to NFC. Use its binary path when the caller has not
# requested conversion. Keep the pinned source tree (possibly shared) intact.
function(shroot_tar_reader)
    set(reader archive_read_support_format_tar.c)
    set(input "${guest_archive_SOURCE_DIR}/libarchive/${reader}")
    set(output "${CMAKE_CURRENT_BINARY_DIR}/${reader}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${input}")
    file(READ "${input}" source)
    # SCHILY names can take three bytes per Linux xattr name byte. The
    # read-ahead must also hold the decimal size, vendor prefix and '='.
    foreach(pattern IN ITEMS "if (!tar->pax_hdrcharset_utf8)" "name_length > 128" "max_size_name = 512;")
        string(FIND "${source}" "${pattern}" index)
        if(index EQUAL -1)
            message(FATAL_ERROR "Review PAX handling in the pinned libarchive: missing ${pattern}")
        endif()
    endforeach()
    string(REPLACE "if (!tar->pax_hdrcharset_utf8)"
        "if (!tar->pax_hdrcharset_utf8 || !tar->opt_sconv)" adapted "${source}")
    string(REPLACE "name_length > 128" "name_length > 3 * 255" adapted "${adapted}")
    string(REPLACE "max_size_name = 512;" "max_size_name = 1024;" adapted "${adapted}")
    get_target_property(files archive_static SOURCES)
    if(NOT reader IN_LIST files)
        message(FATAL_ERROR "Review the tar reader in the pinned libarchive")
    endif()
    file(CONFIGURE OUTPUT "${output}" CONTENT "@adapted@" @ONLY)
    list(REMOVE_ITEM files "${reader}")
    set_property(TARGET archive_static PROPERTY SOURCES ${files} "${output}")
endfunction()
shroot_tar_reader()

configure_file(${guest_zlib_SOURCE_DIR}/LICENSE ${shroot_license_directory}/zlib.txt COPYONLY)
configure_file(${guest_zstd_SOURCE_DIR}/LICENSE ${shroot_license_directory}/zstd.txt COPYONLY)
configure_file(${guest_xz_SOURCE_DIR}/COPYING.0BSD ${shroot_license_directory}/xz.txt COPYONLY)
configure_file(${guest_archive_SOURCE_DIR}/COPYING ${shroot_license_directory}/libarchive.txt COPYONLY)
