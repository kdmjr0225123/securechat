cmake_minimum_required(VERSION 3.16)
project(SecureChat VERSION 0.2 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug)
endif()

option(ENABLE_ASAN "Build with AddressSanitizer + UBSan" OFF)
option(ENABLE_TSAN "Build with ThreadSanitizer" OFF)

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
find_package(CURL REQUIRED)
find_package(nlohmann_json 3.2 REQUIRED)

# Hardening flags (on from day 1 so warnings never pile up).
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

# ---- core library ----
add_library(chatcore
  src/protocol.cpp
  src/net.cpp
  src/transport.cpp
  src/security.cpp
  src/rpc_client.cpp
  src/rpc_server.cpp
  src/chat_client.cpp
  src/scheduler.cpp
  src/audit.cpp
  src/user_store.cpp
  src/llm.cpp
  src/vertex.cpp
  src/server.cpp
  src/logger.cpp
)
target_include_directories(chatcore PUBLIC include)
target_link_libraries(chatcore PUBLIC Threads::Threads OpenSSL::SSL OpenSSL::Crypto PkgConfig::SODIUM CURL::libcurl nlohmann_json::nlohmann_json)

# ---- executables ----
add_executable(echo_server src/echo_server.cpp)
target_link_libraries(echo_server PRIVATE chatcore)

add_executable(chat_server src/server_main.cpp)
target_link_libraries(chat_server PRIVATE chatcore)

add_executable(chat_client src/client_main.cpp)
target_link_libraries(chat_client PRIVATE chatcore)

add_executable(log_service src/log_service.cpp)
target_link_libraries(log_service PRIVATE chatcore)

add_executable(chat_admin src/chat_admin.cpp)
target_link_libraries(chat_admin PRIVATE chatcore)

add_executable(frame_dump src/frame_dump.cpp)
target_link_libraries(frame_dump PRIVATE chatcore)

add_executable(attacker tests/attacker.cpp)
target_link_libraries(attacker PRIVATE chatcore)

add_executable(sched_bench tests/sched_bench.cpp)
target_link_libraries(sched_bench PRIVATE chatcore)
target_compile_definitions(sched_bench PRIVATE SOURCE_DIR="${CMAKE_SOURCE_DIR}")

# ---- tests ----
enable_testing()
foreach(t protocol_test marshal_test security_test cache_test scheduler_test rpc_integration_test vertex_test)
  add_executable(${t} tests/${t}.cpp)
  target_link_libraries(${t} PRIVATE chatcore)
  target_compile_definitions(${t} PRIVATE SOURCE_DIR="${CMAKE_SOURCE_DIR}" BINARY_DIR="${CMAKE_BINARY_DIR}")
  add_test(NAME ${t} COMMAND ${t})
endforeach()
set_tests_properties(rpc_integration_test PROPERTIES TIMEOUT 300)

# Step 9: performance benchmarks (not a ctest: run by hand, writes docs/bench/final)
add_executable(perf_bench tests/perf_bench.cpp)
target_link_libraries(perf_bench PRIVATE chatcore)
target_compile_definitions(perf_bench PRIVATE SOURCE_DIR="${CMAKE_SOURCE_DIR}")

# Step 8: random-traffic harness with fault injection (short run in ctest)
add_executable(bot_test tests/bot_test.cpp)
target_link_libraries(bot_test PRIVATE chatcore)
target_compile_definitions(bot_test PRIVATE SOURCE_DIR="${CMAKE_SOURCE_DIR}")
add_test(NAME bot_test COMMAND bot_test --clients 20 --seconds 3)
set_tests_properties(bot_test PROPERTIES TIMEOUT 120)
