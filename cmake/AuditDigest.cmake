execute_process(COMMAND "${NM}" -g --defined-only --format=posix "${ARCHIVE}"
    COMMAND_ERROR_IS_FATAL ANY OUTPUT_VARIABLE symbols)
# Require the two consumers' entry points. No output or an unrecognised
# symbol listing is not evidence that the archive has a private namespace.
set(missing shroot_digest_sha256 shroot_digest_md_hmac)
string(REPLACE "\n" ";" lines "${symbols}")
foreach(line IN LISTS lines)
    if(line STREQUAL "" OR line MATCHES ":$")
        continue()
    endif()
    if(NOT line MATCHES "^(shroot_digest_[^ \t]+)[ \t]+[^ \t][ \t]+")
        message(FATAL_ERROR "Digest exports an unnamespaced symbol: ${line}")
    endif()
    list(REMOVE_ITEM missing "${CMAKE_MATCH_1}")
endforeach()
if(missing)
    list(JOIN missing ", " missing)
    message(FATAL_ERROR "Missing digest exports: ${missing}")
endif()
