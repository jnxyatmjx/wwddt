#pragma once

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>

#ifndef _WIN32
#include <sys/wait.h>
#endif

#include "core/kdf.h"
#include "core/mirror_writer.h"
#include "core/platform.h"
#include "test_framework.h"
#include "test_helpers.h"

namespace wxdt::test {

struct DisableFts {
  std::string old = get_env_utf8("WXDT_DISABLE_FTS");
  static void set(const char* value) {
#ifdef _WIN32
    _putenv_s("WXDT_DISABLE_FTS", value);
#else
    if (*value) setenv("WXDT_DISABLE_FTS", value, 1);
    else unsetenv("WXDT_DISABLE_FTS");
#endif
  }
  DisableFts() { set("1"); }
  ~DisableFts() { set(old.c_str()); }
};

struct CmdResult {
  int exit_code = -1;
  std::string output;
};

inline std::string shell_quote(const std::string& arg) {
#ifdef _WIN32
  std::string out = "\"";
  for (char c : arg) {
    if (c == '"') out.append("\\\"");
    else out.push_back(c);
  }
  out.push_back('"');
  return out;
#else
  std::string out = "'";
  for (char c : arg) {
    if (c == '\'') out.append("'\\''");
    else out.push_back(c);
  }
  out.push_back('\'');
  return out;
#endif
}

inline CmdResult run_wxdt_cli(
    const std::vector<std::string>& args,
    const std::filesystem::path& capture_file,
    const std::filesystem::path& stdin_file = {}) {
  std::string cmd;
#ifdef _WIN32
  cmd.push_back('"');
#endif
  cmd.append(shell_quote(WXDT_CLI_BINARY_PATH));
  for (const auto& a : args) {
    cmd.push_back(' ');
    cmd.append(shell_quote(a));
  }
  if (!stdin_file.empty()) {
    cmd.append(" < ");
    cmd.append(shell_quote(path_to_utf8(stdin_file)));
  }
  cmd.append(" > ");
  cmd.append(shell_quote(path_to_utf8(capture_file)));
  cmd.append(" 2>&1");
#ifdef _WIN32
  cmd.push_back('"');
#endif

  CmdResult res;
#ifdef _WIN32
  res.exit_code = _wsystem(utf8_to_path(cmd).c_str());
#else
  const int raw_rc = std::system(cmd.c_str());
  if (raw_rc != -1 && WIFEXITED(raw_rc)) {
    res.exit_code = WEXITSTATUS(raw_rc);
  } else {
    res.exit_code = raw_rc;
  }
#endif
  auto out_bytes = read_shared_file_all(capture_file);
  if (out_bytes.ok() && !out_bytes.value().empty()) {
    res.output.assign(
        reinterpret_cast<const char*>(out_bytes.value().data()), out_bytes.value().size());
  }
  return res;
}

}  // namespace wxdt::test
