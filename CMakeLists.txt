cmake_minimum_required(VERSION 3.20)
project(wxdt VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

function(wxdt_configure_warnings target_name)
  if(MSVC)
    target_compile_options(${target_name} PRIVATE /W4 /utf-8 /permissive-)
    target_compile_definitions(${target_name} PRIVATE
      _CRT_SECURE_NO_WARNINGS
      NOMINMAX
    )
  else()
    target_compile_options(${target_name} PRIVATE -Wall -Wextra -Wpedantic)
  endif()
endfunction()

# Required dependency: OpenSSL libcrypto
find_package(OpenSSL QUIET)
if(NOT OpenSSL_FOUND)
  message(STATUS "OpenSSL was not found.")
  message(STATUS "  Linux (Debian/Ubuntu): sudo apt-get install libssl-dev")
  message(STATUS "  Windows (vcpkg):       vcpkg install openssl:x64-windows")
  message(STATUS "                         and pass -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake")
endif()
find_package(OpenSSL REQUIRED)

# Required dependency: SQLite3 (for store.db and plaintext mirror probing/reading)
find_package(SQLite3 QUIET)
if(NOT SQLite3_FOUND)
  message(STATUS "SQLite3 was not found.")
  message(STATUS "  Linux (Debian/Ubuntu): sudo apt-get install libsqlite3-dev")
  message(STATUS "  Windows (vcpkg):       vcpkg install sqlite3:x64-windows")
  message(STATUS "                         and pass -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake")
endif()
find_package(SQLite3 REQUIRED)
find_package(Threads REQUIRED)
if(SQLite3_FOUND)
  message(STATUS "SQLite3 found (${SQLite3_VERSION})")
endif()

add_library(wxdt_core STATIC
  src/core/platform.cpp
  src/core/json_min.cpp
  src/core/kdf.cpp
  src/core/page_codec.cpp
  src/core/wal_replayer.cpp
  src/core/snapshot_reader.cpp
  src/core/mirror_writer.cpp
  src/core/key_provider.cpp
  src/core/keystore.cpp
  src/core/discovery.cpp
  src/core/sqlite_db.cpp
  src/core/adapter.cpp
  src/core/domain.cpp
  src/core/media.cpp
  src/core/store.cpp
  src/core/events.cpp
  src/core/watcher.cpp
  src/core/rest.cpp
  src/core/http_server.cpp
  src/core/search_index.cpp
  src/core/exporter.cpp
  src/core/sync_service.cpp
)

target_include_directories(wxdt_core PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_compile_definitions(wxdt_core PUBLIC WXDT_HAVE_SQLITE3=1 WXDT_VERSION="${PROJECT_VERSION}")
target_link_libraries(wxdt_core PUBLIC OpenSSL::Crypto SQLite::SQLite3 Threads::Threads)

if(WIN32)
  target_link_libraries(wxdt_core PUBLIC crypt32 advapi32 shell32 ws2_32)
endif()

wxdt_configure_warnings(wxdt_core)

# CLI executable
add_executable(wxdt
  src/cli/main.cpp
)
target_link_libraries(wxdt PRIVATE wxdt_core)
wxdt_configure_warnings(wxdt)

# Tests
enable_testing()

add_executable(wxdt_tests
  tests/test_main.cpp
  tests/test_page_codec.cpp
  tests/test_kdf.cpp
  tests/test_full_db.cpp
  tests/test_wal.cpp
  tests/test_keystore.cpp
  tests/test_discovery.cpp
  tests/test_cli_and_sqlite.cpp
  tests/test_p2.cpp
  tests/test_p3.cpp
  tests/test_p4.cpp
  tests/test_p5.cpp
)
target_include_directories(wxdt_tests PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/tests
)
target_compile_definitions(wxdt_tests PRIVATE
  WXDT_CLI_BINARY_PATH="$<TARGET_FILE:wxdt>"
)
target_link_libraries(wxdt_tests PRIVATE wxdt_core)
add_dependencies(wxdt_tests wxdt)
wxdt_configure_warnings(wxdt_tests)

set(WXDT_TEST_SUITES
  page_codec
  kdf
  full_db
  wal
  keystore
  discovery
  cli
  sqlite_integrity
  p2_domain
  p2_sync
  p2_cli
  p3_search
  p3_export
  p3_cli
  p4_events
  p4_watch
  p4_http
  p4_sse
  p5_dat
  p5_formats
  p5_state
  p5_media
)

foreach(suite IN LISTS WXDT_TEST_SUITES)
  add_test(NAME wxdt_${suite} COMMAND wxdt_tests ${suite})
  set_tests_properties(wxdt_${suite} PROPERTIES SKIP_RETURN_CODE 77)
endforeach()
set_tests_properties(wxdt_p4_events wxdt_p4_watch wxdt_p4_http wxdt_p4_sse
                     wxdt_p5_state wxdt_p5_media PROPERTIES TIMEOUT 45)
