cmake_minimum_required(VERSION 3.22)
project(awjni LANGUAGES C CXX)

# The runtime lives at the repository root; tests and host tools are skipped
# automatically when building for Android.
set(AW_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/../../../..)
add_subdirectory(${AW_ROOT} awroot)

add_library(awjni SHARED jni.cpp)
target_link_libraries(awjni PRIVATE awrt log dl)
target_compile_options(awjni PRIVATE -Wall)
# 16 KiB page-size compatible ELF segments (Android 15+ devices).
target_link_options(awjni PRIVATE "-Wl,-z,max-page-size=16384")
