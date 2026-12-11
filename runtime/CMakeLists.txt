file(GLOB AW_RUNTIME_SOURCES CONFIGURE_DEPENDS
  ${CMAKE_CURRENT_SOURCE_DIR}/common/*.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/memory/*.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/pe/*.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/cpu/*.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/core/*.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/win32/*.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/abi/*.cpp)

add_library(awrt STATIC ${AW_RUNTIME_SOURCES})
target_include_directories(awrt PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/..)
target_link_libraries(awrt PUBLIC Zydis)
target_compile_options(awrt PRIVATE -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers
  # x86 rounds every SSE/x87 operation separately; never let the host compiler
  # fuse a*b+c into an FMA (GCC does so by default on AArch64).
  -ffp-contract=off)
find_package(Threads REQUIRED)
target_link_libraries(awrt PUBLIC Threads::Threads)
