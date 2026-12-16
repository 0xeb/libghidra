// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "libghidra/status.hpp"

namespace libghidra::client {

struct JavaValue {
  using Bytes = std::vector<std::uint8_t>;
  using List = std::vector<JavaValue>;
  using Object = std::map<std::string, JavaValue>;
  using Value = std::variant<std::monostate, bool, std::int64_t, std::uint64_t,
                             double, std::string, Bytes, List, Object>;
  Value value;
  JavaValue() = default;
  explicit JavaValue(Value v) : value(std::move(v)) {}
  bool operator==(const JavaValue&) const = default;
};

// Natural JSON, exact decimal integers, bytes as base64 strings. The typed
// representation retains distinctions (e.g. uint64 vs int64) JSON cannot.
StatusOr<std::string> JavaValueToJson(const JavaValue& value);

struct JavaSnippet {
  std::string source;
};
struct JavaSourceFile {
  std::string name;
  std::string source;
};
struct JavaScriptSource {
  std::string entry_class;
  std::vector<JavaSourceFile> files;
};
enum class JavaTransactionMode { kCommit = 1, kPreview = 2 };
struct JavaExecutionRequest {
  std::variant<JavaSnippet, JavaScriptSource> input;
  std::string session_id;  // empty = independent call
  JavaValue::Object arguments;
  std::vector<std::string> script_args;
  JavaTransactionMode transaction_mode = JavaTransactionMode::kCommit;
  std::uint64_t timeout_ms = 0;  // cooperative; 0 = no deadline
};
struct JavaDiagnostic {
  std::string source_name;
  std::string severity;
  std::string message;
  std::int64_t line = 0;
  std::int64_t column = 0;
};
struct JavaException {
  std::string type;
  std::string message;
  std::string stack_trace;
};
struct JavaExecutionReport {
  std::optional<JavaValue> result;
  std::string stdout_text;
  std::string stderr_text;
  std::vector<JavaDiagnostic> diagnostics;
  std::optional<JavaException> exception;
  std::string phase;
  std::string transaction;
  std::uint64_t elapsed_ms = 0;
  bool stdout_truncated = false;
  bool stderr_truncated = false;
};
struct JavaSessionInfo {
  std::string session_id;
  std::uint64_t program_id = 0;
  std::int64_t created_unix_ms = 0;
};
struct CloseJavaSessionResponse {
  bool closed = false;
};

// Runs trusted Java in the live host JVM. Variables persist only in explicit
// sessions. Program changes invalidate sessions; rollback retains Java state.
class IJavaClient {
 public:
  virtual ~IJavaClient() = default;
  virtual StatusOr<JavaSessionInfo> CreateJavaSession() = 0;
  virtual StatusOr<std::vector<JavaSessionInfo>> ListJavaSessions() = 0;
  virtual StatusOr<JavaSessionInfo> ResetJavaSession(
      const std::string& session_id) = 0;
  virtual StatusOr<CloseJavaSessionResponse> CloseJavaSession(
      const std::string& session_id) = 0;
  // Failure: !ok(), value unset, and status.details_as<JavaExecutionReport>()
  // contains captured output/diagnostics when the host produced a report.
  virtual StatusOr<JavaExecutionReport> ExecuteJava(
      const JavaExecutionRequest& request) = 0;
};
}  // namespace libghidra::client
