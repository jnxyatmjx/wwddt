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

option(WXDT_STATIC_DEPS "Require static OpenSSL, SQLite3 and zstd (MSVC static CRT)" OFF)
find_package(Threads REQUIRED)
if(WXDT_STATIC_DEPS)
  include(cmake/StaticDeps.cmake)
else()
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
  if(SQLite3_FOUND)
    message(STATUS "SQLite3 found (${SQLite3_VERSION})")
  endif()

  find_package(zstd CONFIG QUIET)
  if(TARGET zstd::libzstd_shared)
    set(WXDT_ZSTD_TARGET zstd::libzstd_shared)
  elseif(TARGET zstd::libzstd_static)
    set(WXDT_ZSTD_TARGET zstd::libzstd_static)
  else()
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
      pkg_check_modules(ZSTD QUIET IMPORTED_TARGET libzstd>=1.3.0)
    endif()
    if(TARGET PkgConfig::ZSTD)
      set(WXDT_ZSTD_TARGET PkgConfig::ZSTD)
    else()
      find_path(WXDT_ZSTD_INCLUDE_DIR NAMES zstd.h)
      find_library(WXDT_ZSTD_LIBRARY NAMES zstd zstd_static libzstd libzstd.so.1)
      if(NOT WXDT_ZSTD_LIBRARY)
        message(FATAL_ERROR "zstd is required. Install it with:\n"
          "  Linux (Debian/Ubuntu): sudo apt-get install libzstd-dev\n"
          "  Windows (vcpkg): vcpkg install zstd:x64-windows\n"
          "  and pass -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake")
      endif()
      add_library(wxdt_zstd UNKNOWN IMPORTED)
      set_target_properties(wxdt_zstd PROPERTIES IMPORTED_LOCATION "${WXDT_ZSTD_LIBRARY}")
      if(WXDT_ZSTD_INCLUDE_DIR)
        target_include_directories(wxdt_zstd INTERFACE "${WXDT_ZSTD_INCLUDE_DIR}")
      else()
        message(STATUS "zstd.h not found, using minimal C API declarations")
      endif()
      message(STATUS "zstd library: ${WXDT_ZSTD_LIBRARY}")
      set(WXDT_ZSTD_TARGET wxdt_zstd)
    endif()
  endif()
endif()
message(STATUS "zstd target: ${WXDT_ZSTD_TARGET}")

add_library(wxdt_core STATIC
  src/core/platform.cpp
  src/core/purge.cpp
  src/core/json_min.cpp
  src/core/kdf.cpp
  src/core/page_codec.cpp
  src/core/wal_replayer.cpp
  src/core/snapshot_reader.cpp
  src/core/mirror_writer.cpp
  src/core/key_provider.cpp
  src/core/keystore.cpp
  src/core/image_key.cpp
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
target_link_libraries(wxdt_core PUBLIC OpenSSL::Crypto SQLite::SQLite3 Threads::Threads ${WXDT_ZSTD_TARGET})

if(WXDT_STATIC_DEPS)
  if(MSVC)
    target_link_libraries(wxdt_core PUBLIC bcrypt user32)
  else()
    target_link_libraries(wxdt_core PUBLIC ${CMAKE_DL_LIBS} m)
  endif()
endif()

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
  tests/test_zstd.cpp
  tests/test_p3.cpp
  tests/test_p4.cpp
  tests/test_p5.cpp
  tests/test_p6.cpp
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

add_executable(wxdt_sync_smoke EXCLUDE_FROM_ALL tests/sync_smoke.cpp)
target_compile_definitions(wxdt_sync_smoke PRIVATE WXDT_CLI_BINARY_PATH="$<TARGET_FILE:wxdt>")
target_link_libraries(wxdt_sync_smoke PRIVATE wxdt_core)
add_dependencies(wxdt_sync_smoke wxdt)
wxdt_configure_warnings(wxdt_sync_smoke)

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
  zstd
  p3_search
  p3_export
  p3_cli
  p4_events
  p4_watch
  p4_http
  p4_sse
  image_keys
  p5_dat
  p5_formats
  p5_state
  p5_media
  p6_version
  p6_purge
)

foreach(suite IN LISTS WXDT_TEST_SUITES)
  add_test(NAME wxdt_${suite} COMMAND wxdt_tests ${suite})
  set_tests_properties(wxdt_${suite} PROPERTIES SKIP_RETURN_CODE 77)
endforeach()
set_tests_properties(wxdt_p4_events wxdt_p4_watch wxdt_p4_http wxdt_p4_sse
                     wxdt_p5_state wxdt_p5_media PROPERTIES TIMEOUT 45)

include(GNUInstallDirs)
install(TARGETS wxdt RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES README.md P2-PROFILE.md LICENSE THIRD_PARTY.md DESTINATION ${CMAKE_INSTALL_DOCDIR})
install(DIRECTORY licenses DESTINATION ${CMAKE_INSTALL_DOCDIR})

if(WIN32)
  set(CPACK_GENERATOR ZIP)
else()
  set(CPACK_GENERATOR TGZ)
endif()
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGE_FILE_NAME "wxdt-${PROJECT_VERSION}-${CMAKE_SYSTEM_NAME}-${CMAKE_SYSTEM_PROCESSOR}")
include(CPack)
