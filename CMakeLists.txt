cmake_minimum_required(VERSION 3.29)
project(lab_tls C)

set(CMAKE_C_STANDARD 11)

find_package(OpenSSL COMPONENTS SSL)

add_executable(server server.c sockets.c)
add_executable(client client.c sockets.c)

target_include_directories(server PUBLIC OPENSSL_INCLUDE_DIR)
target_include_directories(client PUBLIC OPENSSL_INCLUDE_DIR)

target_link_libraries(server PRIVATE OpenSSL::SSL)
target_link_libraries(client PRIVATE OpenSSL::SSL)