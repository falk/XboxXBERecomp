cmake_minimum_required(VERSION 3.25)
project(xbe_recomp_host LANGUAGES C CXX)

include(FetchContent)
set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "" FORCE)
FetchContent_Declare(zydis GIT_REPOSITORY https://github.com/zyantific/zydis.git GIT_TAG v4.1.1 GIT_SHALLOW TRUE)
FetchContent_Declare(tomlplusplus GIT_REPOSITORY https://github.com/marzer/tomlplusplus.git GIT_TAG v3.4.0 GIT_SHALLOW TRUE)
FetchContent_MakeAvailable(zydis tomlplusplus)

file(GLOB sources CONFIGURE_DEPENDS *.cpp)
add_executable(xbe_recomp ${sources})
target_compile_features(xbe_recomp PRIVATE cxx_std_20)
target_include_directories(xbe_recomp PRIVATE ../../runtime .)
target_link_libraries(xbe_recomp PRIVATE Zydis tomlplusplus::tomlplusplus)

include(CTest)
if(BUILD_TESTING AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    find_package(Python3 COMPONENTS Interpreter REQUIRED)
    add_test(NAME a57_select COMMAND ${Python3_EXECUTABLE} -B
        ${CMAKE_CURRENT_SOURCE_DIR}/../../harness/recomp_fuzz/test_a57_select.py)
    add_test(NAME a57_generated COMMAND ${Python3_EXECUTABLE} -B
        ${CMAKE_CURRENT_SOURCE_DIR}/../../harness/recomp_fuzz/test_icall_target.py
        --automatic --host-stack --tool $<TARGET_FILE:xbe_recomp>
        --out ${CMAKE_CURRENT_BINARY_DIR}/a57_generated --cxx ${CMAKE_CXX_COMPILER})
    add_test(NAME switch_samples COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/../../harness/recomp_fuzz/test_switch_samples.py)
    add_test(NAME live_gprs COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/../../harness/recomp_fuzz/test_live_gprs.py
        --tool $<TARGET_FILE:xbe_recomp> --cxx ${CMAKE_CXX_COMPILER})
    add_test(NAME inline_leaf COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/../../harness/recomp_fuzz/test_inline_leaf.py
        --tool $<TARGET_FILE:xbe_recomp> --out ${CMAKE_CURRENT_BINARY_DIR}/inline_leaf
        --cxx ${CMAKE_CXX_COMPILER})
    add_test(NAME host_stack COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/../../harness/recomp_fuzz/test_host_stack.py
        --tool $<TARGET_FILE:xbe_recomp> --out ${CMAKE_CURRENT_BINARY_DIR}/host_stack
        --cxx ${CMAKE_CXX_COMPILER})
    add_test(NAME inline_ftol COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/../../harness/recomp_fuzz/test_inline_ftol.py
        --tool $<TARGET_FILE:xbe_recomp> --out ${CMAKE_CURRENT_BINARY_DIR}/inline_ftol
        --cxx ${CMAKE_CXX_COMPILER})
    if(Python3_VERSION VERSION_GREATER_EQUAL 3.11)
        add_test(NAME switch_config COMMAND ${Python3_EXECUTABLE} -B
            ${CMAKE_CURRENT_SOURCE_DIR}/../../harness/recomp_fuzz/test_switch_config.py)
    endif()
endif()
