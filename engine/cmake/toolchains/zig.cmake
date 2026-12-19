# Admin-free C++20 toolchain: Zig's bundled clang/lld, installed from PyPI by
# scripts/bootstrap-toolchain.ps1 (Windows). Linux uses the system compiler.
# The bootstrap script writes small wrapper scripts into <repo>/.tools/bin.

get_filename_component(_ns_tools_bin "${CMAKE_CURRENT_LIST_DIR}/../../../.tools/bin" ABSOLUTE)

if(CMAKE_HOST_WIN32)
  set(_ns_ext ".cmd")
else()
  set(_ns_ext ".sh")
endif()

foreach(_tool cc c++ ar ranlib)
  if(NOT EXISTS "${_ns_tools_bin}/zig-${_tool}${_ns_ext}")
    message(FATAL_ERROR
      "Zig toolchain wrapper not found: ${_ns_tools_bin}/zig-${_tool}${_ns_ext}\n"
      "Run scripts/bootstrap-toolchain.ps1 first.")
  endif()
endforeach()

set(CMAKE_C_COMPILER   "${_ns_tools_bin}/zig-cc${_ns_ext}")
set(CMAKE_CXX_COMPILER "${_ns_tools_bin}/zig-c++${_ns_ext}")
set(CMAKE_AR           "${_ns_tools_bin}/zig-ar${_ns_ext}" CACHE FILEPATH "Archiver")
set(CMAKE_RANLIB       "${_ns_tools_bin}/zig-ranlib${_ns_ext}" CACHE FILEPATH "Ranlib")
