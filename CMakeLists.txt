cmake_minimum_required(VERSION 3.16)
project(SecureChat VERSION 0.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug)
endif()

option(ENABLE_ASAN "Build with AddressSanitizer + UBSan" OFF)
option(ENABLE_TSAN "Build with ThreadSanitizer" OFF)

find_package(Threads REQUIRED)

# Hardening flags required by Step 4f; turned on from day 1 so warnings never pile up.
add_compile_options(-Wall -Wextra -Wpedantic -fstack-protector-strong)
if(NOT CMAKE_BUILD_TYPE STREQUAL "Debug")
  add_compile_definitions(_FORTIFY_SOURCE=2)
endif()

if(ENABLE_ASAN)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()
if(ENABLE_TSAN)
  add_compile_options(-fsanitize=thread -fno-omit-frame-pointer)
  add_link_options(-fsanitize=thread)
endif()

# ---- core library: protocol, marshalling, RPC, server core ----
add_library(chatcore
  src/protocol.cpp
  src/net.cpp
  src/rpc_client.cpp
  src/rpc_server.cpp
  src/chat_client.cpp
  src/server.cpp
  src/logger.cpp
)
target_include_directories(chatcore PUBLIC include)
target_link_libraries(chatcore PUBLIC Threads::Threads)

# ---- executables ----
add_executable(echo_server src/echo_server.cpp)
target_link_libraries(echo_server PRIVATE chatcore)

add_executable(chat_server src/server_main.cpp)
target_link_libraries(chat_server PRIVATE chatcore)

add_executable(chat_client src/client_main.cpp)
target_link_libraries(chat_client PRIVATE chatcore)

add_executable(frame_dump src/frame_dump.cpp)
target_link_libraries(frame_dump PRIVATE chatcore)

# ---- tests ----
enable_testing()
add_executable(protocol_test tests/protocol_test.cpp)
target_link_libraries(protocol_test PRIVATE chatcore)
add_test(NAME protocol_test COMMAND protocol_test)

add_executable(marshal_test tests/marshal_test.cpp)
target_link_libraries(marshal_test PRIVATE chatcore)
add_test(NAME marshal_test COMMAND marshal_test)

add_executable(rpc_integration_test tests/rpc_integration_test.cpp)
target_link_libraries(rpc_integration_test PRIVATE chatcore)
add_test(NAME rpc_integration_test COMMAND rpc_integration_test)
