// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "libghidra/status.hpp"

namespace libghidra::client {

struct UiViewInfo {
  std::string name;
  std::string title;
  std::string sub_title;
  std::string owner;
  std::string category;
  bool is_address = false;
  bool is_decompiler = false;
  bool is_chooser_like = false;
  bool visible = false;
  bool is_focused = false;
};

struct UiFunctionRef {
  std::string name;
  std::uint64_t start = 0;
  std::uint64_t end = 0;
  std::uint64_t size = 0;
};

struct UiBlockRef {
  std::string name;
  std::uint64_t start = 0;
  std::uint64_t end = 0;
};

struct UiDecompilerContext {
  std::int32_t line_number = 0;
  std::int32_t char_pos = 0;
  std::string token_text;
  std::string selected_text;
  std::string highlighted_text;
  bool has_function_entry = false;
  std::uint64_t function_entry = 0;
};

struct UiCodeContext {
  bool has_address = false;
  std::uint64_t addr = 0;
  std::string address_space;
  std::string location_kind;
  std::string source;
  std::optional<UiFunctionRef> function;
  std::optional<UiBlockRef> block;
  std::optional<UiDecompilerContext> decompiler;
};

struct UiRange {
  bool has_range = false;
  std::uint64_t start = 0;
  std::uint64_t end = 0;
  std::uint64_t range_count = 0;
  std::uint64_t byte_count = 0;
  std::vector<std::string> preview_lines;
  std::string text;
};

struct UiProgramContext {
  std::string project_path;
  std::string project_name;
  std::string program_path;
  std::string program_name;
  std::string sha256;
  bool has_image_base = false;
  std::uint64_t image_base = 0;
};

struct UiContextResponse {
  bool available = false;
  std::string source;
  std::int64_t timestamp_ms = 0;
  std::uint64_t sequence = 0;
  std::string error;
  std::optional<UiViewInfo> focused_view;
  std::vector<UiViewInfo> open_views;
  UiCodeContext code_context;
  UiRange selection;
  UiRange highlight;
  std::optional<UiProgramContext> program;
};

struct NavigateUiRequest {
  std::string target_kind;
  bool has_addr = false;
  std::uint64_t addr = 0;
  std::string address_space;
  std::string name;
  std::string view;
  bool bring_to_front = false;
  bool has_selection = false;
  std::uint64_t selection_start = 0;
  std::uint64_t selection_end = 0;
};

struct NavigateUiResponse {
  bool navigated = false;
  std::string resolved_view;
  bool has_addr = false;
  std::uint64_t resolved_addr = 0;
  std::string diagnostic;
};

class IUiClient {
 public:
  virtual ~IUiClient() = default;
  virtual StatusOr<UiContextResponse> GetUiContext() = 0;
  virtual StatusOr<NavigateUiResponse> NavigateUi(const NavigateUiRequest& request) = 0;
};

}  // namespace libghidra::client
