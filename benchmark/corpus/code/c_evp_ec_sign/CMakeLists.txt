cmake_minimum_required(VERSION 3.20)
project(ecsign C)

set(CMAKE_C_STANDARD 11)
find_package(OpenSSL 3.0 REQUIRED)

add_executable(ecsign ecsign.c)
target_link_libraries(ecsign PRIVATE OpenSSL::SSL OpenSSL::Crypto)
