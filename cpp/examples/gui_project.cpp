// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
#include "libghidra/ghidra.hpp"
#include <iostream>
#include <vector>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

int run(const std::vector<std::string>& argv) {
  if (argv.size() != 5) {
    std::cerr << "Usage: api_gui_project <ghidra-dist> <project-dir> <project-name> <program-path>\n";
    return 2;
  }
  try {
    ghidra::GuiProjectOptions options;
    options.ghidra_dir = argv[1]; options.project_dir = argv[2];
    options.project_name = argv[3]; options.program_path = argv[4];
    auto gui = ghidra::launch_gui_project(options);
    std::cerr << "GUI RPC: " << gui.base_url() << "\nLog: " << gui.log_path() << '\n';
    auto functions = gui->ListFunctions(0, UINT64_MAX, 10, 0);
    if (!functions.ok()) { std::cerr << functions.status.message << '\n'; return 1; }
    for (const auto& function : functions.value->functions) std::cout << function.name << '\n';
    // The GUI, program, and server remain open when this connection disconnects.
    return 0;
  } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}

#ifdef _WIN32
int wmain(int argc, wchar_t** argv) {
  std::vector<std::string> utf8;
  for (int i = 0; i < argc; ++i) {
    int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, argv[i], -1, nullptr, 0, nullptr, nullptr);
    if (size <= 0) { std::cerr << "Invalid Unicode argument\n"; return 2; }
    std::string value(static_cast<size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, argv[i], -1, value.data(), size, nullptr, nullptr);
    value.pop_back(); utf8.push_back(std::move(value));
  }
  return run(utf8);
}
#else
int main(int argc, char** argv) { return run({argv, argv + argc}); }
#endif
