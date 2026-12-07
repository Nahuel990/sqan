cmake_minimum_required(VERSION 3.20)
project(legacy_wrap C)

set(CMAKE_C_STANDARD 11)
find_package(OpenSSL 3.0 REQUIRED)

add_executable(legacy_wrap legacy_wrap.c)
target_link_libraries(legacy_wrap PRIVATE OpenSSL::SSL OpenSSL::Crypto)
