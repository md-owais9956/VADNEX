# Third-party dependencies, pinned by version and SHA-256.
#
# Both libraries are header-only. We download the release archives but do NOT
# add_subdirectory() their CMake projects (their old cmake_minimum_required
# values are rejected by CMake 4.x); instead we expose small INTERFACE targets.

include(FetchContent)

FetchContent_Declare(nlohmann_json
  URL https://github.com/nlohmann/json/releases/download/v3.11.3/include.zip
  URL_HASH SHA256=a22461d13119ac5c78f205d3df1db13403e58ce1bb1794edc9313677313f4a9d
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
  SOURCE_SUBDIR _netscope_no_cmake)
FetchContent_MakeAvailable(nlohmann_json)

add_library(netscope_json INTERFACE)
target_include_directories(netscope_json SYSTEM INTERFACE ${nlohmann_json_SOURCE_DIR}/include)
add_library(netscope::json ALIAS netscope_json)

if(NETSCOPE_BUILD_TESTS)
  FetchContent_Declare(doctest
    URL https://github.com/doctest/doctest/archive/refs/tags/v2.4.11.tar.gz
    URL_HASH SHA256=632ed2c05a7f53fa961381497bf8069093f0d6628c5f26286161fbd32a560186
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    SOURCE_SUBDIR _netscope_no_cmake)
  FetchContent_MakeAvailable(doctest)

  add_library(netscope_doctest INTERFACE)
  target_include_directories(netscope_doctest SYSTEM INTERFACE ${doctest_SOURCE_DIR})
  add_library(netscope::doctest ALIAS netscope_doctest)
endif()
