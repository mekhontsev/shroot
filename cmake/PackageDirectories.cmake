# mkdir respects the packager's umask even when CPack supplies a mode.
# Apply distribution permissions only to the staged payload, never to the install prefix.
if(NOT IS_ABSOLUTE "${CPACK_TEMPORARY_DIRECTORY}" OR CPACK_TEMPORARY_DIRECTORY STREQUAL "/")
    message(FATAL_ERROR "Missing CPack staging directory")
endif()
set(payload "${CPACK_TEMPORARY_DIRECTORY}${CPACK_PACKAGING_INSTALL_PREFIX}")
cmake_path(IS_PREFIX CPACK_TEMPORARY_DIRECTORY "${payload}" NORMALIZE staged)
if(NOT staged OR NOT EXISTS "${payload}/bin/shroot")
    message(FATAL_ERROR "Missing staged Shroot payload: ${payload}")
endif()
file(CHMOD_RECURSE "${payload}" DIRECTORY_PERMISSIONS
    OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
