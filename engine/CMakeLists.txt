cmake_minimum_required(VERSION 3.24)

project(netscope_engine
  VERSION 1.0.0
  DESCRIPTION "NetScope packet capture and analysis engine"
  LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

option(NETSCOPE_BUILD_TESTS "Build engine unit tests" ON)
option(NETSCOPE_WITH_PCAP "Load Npcap (Windows) / libpcap (Linux) at runtime for live capture" ON)
option(NETSCOPE_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(NETSCOPE_ENABLE_SANITIZERS "Enable ASan/UBSan (GCC/Clang, non-Windows)" OFF)

include(NetScopeWarnings)
include(NetScopeDependencies)

# ---------------------------------------------------------------------------
# Live capture uses Npcap (Windows) / libpcap (Linux, macOS) loaded at RUNTIME
# (src/capture/pcap_runtime.cpp). No SDK is needed to build, and the binary
# starts on machines without a capture library: --health then reports
# live_capture=false with the reason, and offline .pcap analysis still works.
# ---------------------------------------------------------------------------
message(STATUS "NetScope: runtime capture library loading = ${NETSCOPE_WITH_PCAP}")

configure_file(
  ${CMAKE_CURRENT_SOURCE_DIR}/include/netscope/version.hpp.in
  ${CMAKE_CURRENT_BINARY_DIR}/generated/netscope/version.hpp
  @ONLY)

# ---------------------------------------------------------------------------
# Core library: everything except main(), so tests link the same code.
# ---------------------------------------------------------------------------
add_library(netscope_core STATIC
  src/core/aggregator.cpp
  src/core/build_info.cpp
  src/core/cli.cpp
  src/core/net_types.cpp
  src/core/session.cpp
  src/core/stdio_sink.cpp
  src/capture/pcap_file.cpp
  src/capture/pcap_live.cpp
  src/capture/pcap_runtime.cpp
  src/parser/application.cpp
  src/parser/parser.cpp)

target_include_directories(netscope_core
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_BINARY_DIR}/generated)

target_link_libraries(netscope_core PUBLIC netscope::json)
netscope_set_warnings(netscope_core)

find_package(Threads REQUIRED)
target_link_libraries(netscope_core PUBLIC Threads::Threads ${CMAKE_DL_LIBS})
if(NETSCOPE_WITH_PCAP)
  target_compile_definitions(netscope_core PRIVATE NETSCOPE_WITH_PCAP_RUNTIME=1)
else()
  target_compile_definitions(netscope_core PRIVATE NETSCOPE_WITH_PCAP_RUNTIME=0)
endif()

add_executable(netscope-engine src/main.cpp)
target_link_libraries(netscope-engine PRIVATE netscope_core)
netscope_set_warnings(netscope-engine)

if(NETSCOPE_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
