cmake_minimum_required(VERSION 3.22)
project(apkwrapper LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(AW_BUILD_TESTS "Build host unit/integration tests" ON)
option(AW_BUILD_TOOLS "Build host command line tools" ON)

include(FetchContent)
# Zydis x86/x64 decoder, MIT license. Pinned to v4.1.1.
# Only the decoder is used; execution semantics are implemented by this project.
set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "" FORCE)
set(ZYDIS_FEATURE_ENCODER OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_SHARED_LIB OFF CACHE BOOL "" FORCE)
FetchContent_Declare(zydis
  GIT_REPOSITORY https://github.com/zyantific/zydis.git
  GIT_TAG a2278f1d254e492f6a6b39f6cb5d1f5d515659dc # v4.1.1
  GIT_SUBMODULES dependencies/zycore
  GIT_SHALLOW FALSE)
FetchContent_MakeAvailable(zydis)

add_subdirectory(runtime)

if(AW_BUILD_TOOLS AND NOT ANDROID)
  add_subdirectory(tools/awrun)
endif()

if(AW_BUILD_TESTS AND NOT ANDROID)
  enable_testing()
  add_subdirectory(tests)
endif()
