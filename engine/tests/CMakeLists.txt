add_executable(netscope_engine_tests
  test_main.cpp
  test_build_info.cpp
  test_capture.cpp
  test_cli.cpp
  test_parser.cpp
  test_robustness.cpp)

target_link_libraries(netscope_engine_tests PRIVATE netscope_core netscope::doctest)
netscope_set_warnings(netscope_engine_tests)

get_filename_component(NETSCOPE_FIXTURE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../tests/fixtures/pcap" ABSOLUTE)
target_compile_definitions(netscope_engine_tests PRIVATE
  NETSCOPE_FIXTURE_DIR="${NETSCOPE_FIXTURE_DIR}"
  NETSCOPE_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")

# doctest's TEST_CASE macro expands __COUNTER__, which recent clang flags under
# -Wpedantic. Silence only that diagnostic, only for the test target.
include(CheckCXXCompilerFlag)
check_cxx_compiler_flag(-Wno-c2y-extensions NETSCOPE_HAS_WNO_C2Y_EXTENSIONS)
if(NETSCOPE_HAS_WNO_C2Y_EXTENSIONS)
  target_compile_options(netscope_engine_tests PRIVATE -Wno-c2y-extensions)
endif()

add_test(NAME netscope_engine_tests COMMAND netscope_engine_tests)

# Smoke-test the real executable.
add_test(NAME engine_cli_health COMMAND netscope-engine --health)
set_tests_properties(engine_cli_health PROPERTIES
  PASS_REGULAR_EXPRESSION "\"name\":\"netscope-engine\"")

# Usage errors must exit with code 2 exactly; WILL_FAIL alone would also pass
# on a crash (audit P3-9), so a CMake script checks the exit code.
add_test(NAME engine_cli_rejects_unknown_arg
  COMMAND ${CMAKE_COMMAND} -DENGINE=$<TARGET_FILE:netscope-engine> -DEXPECTED=2 -DARGS=--bogus
          -P ${CMAKE_CURRENT_SOURCE_DIR}/expect_exit.cmake)

add_test(NAME engine_cli_read_fixture
  COMMAND netscope-engine --read ${NETSCOPE_FIXTURE_DIR}/mixed.pcapng --packet-rate 0)
set_tests_properties(engine_cli_read_fixture PROPERTIES
  PASS_REGULAR_EXPRESSION "\"reason\":\"end_of_input\"")

add_test(NAME engine_cli_read_missing_exits_3
  COMMAND ${CMAKE_COMMAND} -DENGINE=$<TARGET_FILE:netscope-engine> -DEXPECTED=3 -DARGS=--read$<SEMICOLON>missing.pcap
          -P ${CMAKE_CURRENT_SOURCE_DIR}/expect_exit.cmake)

# Throughput benchmark (Milestone 7). Not a test: run it by hand, see docs/benchmarks.md.
add_executable(netscope_bench bench.cpp)
target_link_libraries(netscope_bench PRIVATE netscope_core)
netscope_set_warnings(netscope_bench)
target_compile_definitions(netscope_bench PRIVATE NETSCOPE_FIXTURE_DIR="${NETSCOPE_FIXTURE_DIR}")
