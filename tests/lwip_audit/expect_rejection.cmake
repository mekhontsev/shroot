execute_process(COMMAND "${CMAKE_COMMAND}" "-DNM=${NM}" "-DARCHIVE=${ARCHIVE}" -P "${AUDIT}"
    RESULT_VARIABLE status ERROR_VARIABLE diagnostic)
if(NOT status STREQUAL "1" OR NOT diagnostic MATCHES "lwIP has shared mutable state:[ \t\r\n]+${SYMBOL}[ \t\r\n]*\\|")
    message(FATAL_ERROR "Expected the state audit to reject ${SYMBOL}; exit=${status}\n${diagnostic}")
endif()
