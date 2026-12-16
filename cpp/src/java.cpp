// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#include <charconv>
#include <cmath>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <type_traits>

#include "java_wire.hpp"

namespace libghidra::client {
namespace {
void check_depth(int depth) {
  if (depth > 64) throw std::invalid_argument("Java value exceeds depth 64");
}
void validate_utf8(std::string_view text) {
  for (std::size_t i = 0; i < text.size();) {
    auto first = static_cast<unsigned char>(text[i++]);
    if (first < 0x80) continue;
    int count = first >= 0xc2 && first <= 0xdf   ? 1
                : first >= 0xe0 && first <= 0xef ? 2
                : first >= 0xf0 && first <= 0xf4 ? 3
                                                 : -1;
    if (count < 0 || i + count > text.size())
      throw std::invalid_argument("invalid UTF-8 Java string");
    auto second = static_cast<unsigned char>(text[i]);
    if ((first == 0xe0 && second < 0xa0) || (first == 0xed && second >= 0xa0) ||
        (first == 0xf0 && second < 0x90) || (first == 0xf4 && second >= 0x90))
      throw std::invalid_argument("invalid UTF-8 Java string");
    while (count-- > 0)
      if ((static_cast<unsigned char>(text[i++]) & 0xc0) != 0x80)
        throw std::invalid_argument("invalid UTF-8 Java string");
  }
}
void quote(std::string_view text, std::string& out) {
  validate_utf8(text);
  static constexpr char hex[] = "0123456789abcdef";
  out += '"';
  for (unsigned char ch : text) {
    if (ch == '"' || ch == '\\') {
      out += '\\';
      out += static_cast<char>(ch);
    } else if (ch < 0x20) {
      out += "\\u00";
      out += hex[ch >> 4];
      out += hex[ch & 15];
    } else
      out += static_cast<char>(ch);
  }
  out += '"';
}
std::string base64(const JavaValue::Bytes& bytes) {
  static constexpr char table[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  for (std::size_t i = 0; i < bytes.size(); i += 3) {
    unsigned n = static_cast<unsigned>(bytes[i]) << 16;
    if (i + 1 < bytes.size()) n |= static_cast<unsigned>(bytes[i + 1]) << 8;
    if (i + 2 < bytes.size()) n |= bytes[i + 2];
    out += table[(n >> 18) & 63];
    out += table[(n >> 12) & 63];
    out += i + 1 < bytes.size() ? table[(n >> 6) & 63] : '=';
    out += i + 2 < bytes.size() ? table[n & 63] : '=';
  }
  return out;
}
void account(std::size_t& size, std::size_t amount) {
  size += amount;
  if (size > 8 * 1024 * 1024)
    throw std::invalid_argument("Java value exceeds 8 MiB");
}
void json(const JavaValue& value, std::string& out, int depth,
          std::size_t& size) {
  check_depth(depth);
  account(size, 16);
  std::visit(
      [&](const auto& v) {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::monostate>)
          out += "null";
        else if constexpr (std::is_same_v<T, bool>)
          out += v ? "true" : "false";
        else if constexpr (std::is_same_v<T, std::string>) {
          account(size, v.size());
          quote(v, out);
        } else if constexpr (std::is_same_v<T, JavaValue::Bytes>) {
          account(size, v.size());
          quote(base64(v), out);
        } else if constexpr (std::is_same_v<T, JavaValue::List>) {
          out += '[';
          bool first = true;
          for (const auto& item : v) {
            if (!first) out += ',';
            first = false;
            json(item, out, depth + 1, size);
          }
          out += ']';
        } else if constexpr (std::is_same_v<T, JavaValue::Object>) {
          out += '{';
          bool first = true;
          for (const auto& [key, item] : v) {
            if (!first) out += ',';
            first = false;
            account(size, key.size());
            quote(key, out);
            out += ':';
            json(item, out, depth + 1, size);
          }
          out += '}';
        } else {
          if constexpr (std::is_same_v<T, double>) {
            if (!std::isfinite(v))
              throw std::invalid_argument("Java value must be finite");
          }
          char buffer[64];
          auto [end, error] = std::to_chars(buffer, buffer + sizeof(buffer), v);
          if (error != std::errc{})
            throw std::invalid_argument("cannot format Java number");
          out.append(buffer, end);
        }
      },
      value.value);
}
}  // namespace
StatusOr<std::string> JavaValueToJson(const JavaValue& value) {
  try {
    std::string out;
    std::size_t size = 0;
    json(value, out, 0, size);
    return StatusOr<std::string>::FromValue(std::move(out));
  } catch (const std::invalid_argument& error) {
    return StatusOr<std::string>::FromError(error_codes::kInvalidArgument,
                                            error.what());
  }
}
namespace java_wire {
void encode(const JavaValue& value, libghidra::JavaValue* out, int depth) {
  check_depth(depth);
  std::visit(
      [&](const auto& v) {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::monostate>)
          out->set_null_value(true);
        else if constexpr (std::is_same_v<T, bool>)
          out->set_bool_value(v);
        else if constexpr (std::is_same_v<T, std::int64_t>)
          out->set_int_value(v);
        else if constexpr (std::is_same_v<T, std::uint64_t>)
          out->set_uint_value(v);
        else if constexpr (std::is_same_v<T, double>) {
          if (!std::isfinite(v))
            throw std::invalid_argument("Java value must be finite");
          out->set_double_value(v);
        } else if constexpr (std::is_same_v<T, std::string>) {
          validate_utf8(v);
          out->set_string_value(v);
        } else if constexpr (std::is_same_v<T, JavaValue::Bytes>) {
          out->set_bytes_value(std::string(v.begin(), v.end()));
        } else if constexpr (std::is_same_v<T, JavaValue::List>) {
          auto* list = out->mutable_list_value();
          for (const auto& item : v)
            encode(item, list->add_values(), depth + 1);
        } else if constexpr (std::is_same_v<T, JavaValue::Object>) {
          auto* object = out->mutable_object_value()->mutable_values();
          for (const auto& [key, item] : v) {
            validate_utf8(key);
            encode(item, &(*object)[key], depth + 1);
          }
        }
      },
      value.value);
}
JavaValue decode(const libghidra::JavaValue& value, int depth) {
  check_depth(depth);
  using P = libghidra::JavaValue;
  switch (value.kind_case()) {
    case P::kNullValue:
      return {};
    case P::kBoolValue:
      return JavaValue{value.bool_value()};
    case P::kIntValue:
      return JavaValue{value.int_value()};
    case P::kUintValue:
      return JavaValue{value.uint_value()};
    case P::kDoubleValue:
      if (!std::isfinite(value.double_value()))
        throw std::invalid_argument("non-finite Java value");
      return JavaValue{value.double_value()};
    case P::kStringValue:
      return JavaValue{value.string_value()};
    case P::kBytesValue:
      return JavaValue{JavaValue::Bytes(value.bytes_value().begin(),
                                        value.bytes_value().end())};
    case P::kListValue: {
      JavaValue::List items;
      for (const auto& item : value.list_value().values())
        items.push_back(decode(item, depth + 1));
      return JavaValue{std::move(items)};
    }
    case P::kObjectValue: {
      JavaValue::Object items;
      for (const auto& [key, item] : value.object_value().values())
        items.emplace(key, decode(item, depth + 1));
      return JavaValue{std::move(items)};
    }
    default:
      throw std::invalid_argument("Java value has no kind");
  }
}
JavaSessionInfo session(const libghidra::JavaSessionInfo& v) {
  return {v.session_id(), v.program_id(), v.created_unix_ms()};
}
JavaExecutionReport report(const libghidra::JavaExecutionReport& v) {
  JavaExecutionReport out;
  if (v.has_result()) out.result = decode(v.result());
  out.stdout_text = v.stdout_text();
  out.stderr_text = v.stderr_text();
  for (const auto& d : v.diagnostics())
    out.diagnostics.push_back(
        {d.source_name(), d.severity(), d.message(), d.line(), d.column()});
  if (v.has_exception())
    out.exception = JavaException{v.exception().type(), v.exception().message(),
                                  v.exception().stack_trace()};
  out.phase = v.phase();
  out.transaction = v.transaction();
  out.elapsed_ms = v.elapsed_ms();
  out.stdout_truncated = v.stdout_truncated();
  out.stderr_truncated = v.stderr_truncated();
  return out;
}
}  // namespace java_wire
}  // namespace libghidra::client
