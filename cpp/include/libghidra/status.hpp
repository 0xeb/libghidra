// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#pragma once

#include <any>
#include <optional>
#include <string>

#include "libghidra/error_codes.hpp"

namespace libghidra::client {

// Lossless wire details for known and future RPC error types.
struct RpcErrorDetails {
  std::string type_url;
  std::string value;
};

struct Status {
  std::string code;
  std::string message;
  std::any details;
  std::optional<RpcErrorDetails> raw_details = std::nullopt;
  std::string details_error = {};

  template <typename T> const T* details_as() const {
    return std::any_cast<T>(&details);
  }

  [[nodiscard]] bool ok() const { return code.empty(); }

  static Status Ok() { return {}; }
  static Status Error(std::string code_value, std::string message_value) {
    return Status{std::move(code_value), std::move(message_value), {}};
  }
};

template <typename T>
struct StatusOr {
  Status status;
  std::optional<T> value;

  [[nodiscard]] bool ok() const { return status.ok() && value.has_value(); }

  static StatusOr<T> FromValue(T v) { return StatusOr<T>{Status::Ok(), std::move(v)}; }

  static StatusOr<T> FromError(Status error) {
    return StatusOr<T>{std::move(error), std::nullopt};
  }

  static StatusOr<T> FromError(std::string code, std::string message) {
    return StatusOr<T>{Status::Error(std::move(code), std::move(message)), std::nullopt};
  }
};

}  // namespace libghidra::client
