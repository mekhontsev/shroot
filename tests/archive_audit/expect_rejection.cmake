execute_process(COMMAND "${CMAKE_COMMAND}" "-DNM=${NM}" "-DARCHIVE=${ARCHIVE}" -P "${AUDIT}"
    RESULT_VARIABLE status ERROR_VARIABLE diagnostic)
string(REGEX REPLACE "[ \t\r\n]+" " " diagnostic "${diagnostic}")
string(FIND "${diagnostic} " "${EXPECT} " found)
if(NOT status STREQUAL "1" OR found EQUAL -1)
    message(FATAL_ERROR "Expected '${EXPECT}'; exit=${status}\n${diagnostic}")
endif()
