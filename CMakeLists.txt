cmake_minimum_required(VERSION 3.12)
project(kirk_engine C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Compiler warnings and optimization flags
if(MSVC)
    add_compile_options(/W4 /O2 /utf-8 /wd4996)
else()
    add_compile_options(-Wall -Wextra -O2)
endif()

# Core static library
add_library(kirk STATIC
    libkirk/AES.c
    libkirk/SHA1.c
    libkirk/ecdsa.c
    libkirk/kirk_engine.c
)

target_include_directories(kirk PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/libkirk
)

# IPL Decrypter utility
add_executable(ipl-decrypt
    ipl_decrypt/main.c
)
target_link_libraries(ipl-decrypt PRIVATE kirk)
target_include_directories(ipl-decrypt PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/libkirk)

# Test Harness
add_executable(test_harness
    test_harness/main.c
)
target_link_libraries(test_harness PRIVATE kirk)
target_include_directories(test_harness PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/libkirk)

# Testing support
enable_testing()
add_test(NAME run_test_harness COMMAND test_harness)
