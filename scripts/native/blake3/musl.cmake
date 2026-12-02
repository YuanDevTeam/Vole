# Reuse the existing namespaces with the unmodified upstream CMake project.
set(PORT blake3)
include("${CMAKE_CURRENT_LIST_DIR}/namespace.cmake")
set(CMAKE_C_FLAGS "$ENV{CFLAGS}${VCPKG_C_FLAGS}" CACHE STRING "")
set(CMAKE_CXX_FLAGS "$ENV{CXXFLAGS}${VCPKG_CXX_FLAGS}" CACHE STRING "")
