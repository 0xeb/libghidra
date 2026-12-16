// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
#pragma once

#include <chrono>
#include <memory>
#include <string>
#include "libghidra/api.hpp"

namespace libghidra::client {

// Paths and other string values use UTF-8 on every platform.
struct GuiProjectOptions {
  std::string ghidra_dir;  // Distribution containing the installed LibGhidraHost extension.
  std::string project_dir;
  std::string project_name;
  std::string program_path;  // Exactly one existing project domain path.
  std::string bind = "127.0.0.1";
  int port = 0;
  std::string auth_token;
  std::chrono::seconds startup_timeout{300};
  std::chrono::milliseconds read_timeout{120000};
};

/// A connection to a GUI which owns its own lifetime. Destruction only disconnects:
/// it never saves, discards, shuts down the RPC host, or closes Ghidra.
class GuiClient {
 public:
  GuiClient(GuiClient&&) noexcept;
  GuiClient& operator=(GuiClient&&) noexcept;
  ~GuiClient();
  GuiClient(const GuiClient&) = delete;
  GuiClient& operator=(const GuiClient&) = delete;
  IClient* operator->();
  const IClient* operator->() const;
  IClient& operator*();
  const IClient& operator*() const;
  IClient& client();
  const IClient& client() const;
  const std::string& base_url() const;
  const std::string& log_path() const;

 private:
  struct Impl;
  explicit GuiClient(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
  friend GuiClient LaunchGuiProject(GuiProjectOptions);
};

/// Open an existing project and program in Ghidra and verify its GUI RPC endpoint.
/// Throws std::runtime_error with the failed phase and launch log path on failure.
/// Startup failure cancels unfinished automatic server startup, leaving the GUI open.
GuiClient LaunchGuiProject(GuiProjectOptions options);

}  // namespace libghidra::client
