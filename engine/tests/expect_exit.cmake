# Runs ENGINE with ARGS and fails unless the exit code equals EXPECTED.
# A crash yields a different code (or a string such as "Exit code 0xc0000005"),
# so this is stricter than ctest's WILL_FAIL.
execute_process(COMMAND ${ENGINE} ${ARGS} RESULT_VARIABLE rc OUTPUT_QUIET ERROR_QUIET)
if(NOT "${rc}" STREQUAL "${EXPECTED}")
  message(FATAL_ERROR "expected exit code ${EXPECTED}, got '${rc}'")
endif()
