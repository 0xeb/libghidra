// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#include "libghidra/http.hpp"
#include "java_wire.hpp"
#include "function_deletion_wire.hpp"
#include "function_annotation_wire.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <google/protobuf/any.pb.h>
#include <google/protobuf/io/coded_stream.h>

#include <httplib.h>

#include "libghidra/analysis.pb.h"
#include "libghidra/common.pb.h"
#include "libghidra/decompiler.pb.h"
#include "libghidra/functions.pb.h"
#include "libghidra/health.pb.h"
#include "libghidra/listing.pb.h"
#include "libghidra/memory.pb.h"
#include "libghidra/rpc.pb.h"
#include "libghidra/session.pb.h"
#include "libghidra/ui.pb.h"
#include "libghidra/symbols.pb.h"
#include "libghidra/types.pb.h"
#include "libghidra/xrefs.pb.h"

namespace libghidra::client {

namespace {

bool unpack_java_report(const google::protobuf::Any& payload,
                        libghidra::JavaExecutionReport* report) {
  if (!payload.Is<libghidra::JavaExecutionReport>()) return false;
  google::protobuf::io::CodedInputStream input(
      reinterpret_cast<const std::uint8_t*>(payload.value().data()),
      static_cast<int>(payload.value().size()));
  input.SetRecursionLimit(256);
  return report->ParseFromCodedStream(&input) && input.ConsumedEntireMessage();
}

struct ParsedBaseUrl {
  std::string host;
  int port = 80;
};

std::string trim(std::string s) {
  auto not_space = [](unsigned char ch) { return !std::isspace(ch); };
  s.erase(s.begin(), std::find_if(s.begin(), s.end(), not_space));
  s.erase(std::find_if(s.rbegin(), s.rend(), not_space).base(), s.end());
  return s;
}

StatusOr<ParsedBaseUrl> parse_base_url(const std::string& base_url) {
  std::string raw = trim(base_url);
  if (raw.empty()) {
    return StatusOr<ParsedBaseUrl>::FromError("config_error", "base_url is empty");
  }

  if (raw.rfind("http://", 0) == 0) {
    raw.erase(0, std::strlen("http://"));
  } else if (raw.rfind("https://", 0) == 0) {
    return StatusOr<ParsedBaseUrl>::FromError(
        "config_error",
        "https base_url is not supported in bootstrap HTTP transport");
  }

  const std::size_t slash = raw.find('/');
  if (slash != std::string::npos && slash + 1 < raw.size()) {
    return StatusOr<ParsedBaseUrl>::FromError(
        "config_error",
        "base_url must not include a path segment");
  }
  if (slash != std::string::npos) {
    raw = raw.substr(0, slash);
  }

  ParsedBaseUrl parsed;
  const std::size_t colon = raw.rfind(':');
  if (colon == std::string::npos) {
    parsed.host = raw;
    parsed.port = 80;
  } else {
    parsed.host = raw.substr(0, colon);
    const std::string port_text = raw.substr(colon + 1);
    int port = 0;
    const auto begin = port_text.data();
    const auto end = port_text.data() + port_text.size();
    const auto [ptr, ec] = std::from_chars(begin, end, port);
    if (ec != std::errc() || ptr != end || port <= 0 || port > 65535) {
      return StatusOr<ParsedBaseUrl>::FromError(
          "config_error",
          "invalid port in base_url: " + port_text);
    }
    parsed.port = port;
  }

  if (parsed.host.empty()) {
    return StatusOr<ParsedBaseUrl>::FromError("config_error", "base_url host is empty");
  }
  return StatusOr<ParsedBaseUrl>::FromValue(std::move(parsed));
}

std::pair<time_t, time_t> to_sec_usec(std::chrono::milliseconds ms) {
  if (ms.count() < 0) {
    ms = std::chrono::milliseconds(0);
  }
  const auto sec = std::chrono::duration_cast<std::chrono::seconds>(ms);
  const auto usec = std::chrono::duration_cast<std::chrono::microseconds>(ms - sec);
  return {static_cast<time_t>(sec.count()), static_cast<time_t>(usec.count())};
}

libghidra::ShutdownPolicy to_proto_shutdown_policy(ShutdownPolicy policy) {
  switch (policy) {
    case ShutdownPolicy::kSave:
      return libghidra::SHUTDOWN_POLICY_SAVE;
    case ShutdownPolicy::kDiscard:
      return libghidra::SHUTDOWN_POLICY_DISCARD;
    case ShutdownPolicy::kNone:
      return libghidra::SHUTDOWN_POLICY_NONE;
    case ShutdownPolicy::kUnspecified:
    default:
      return libghidra::SHUTDOWN_POLICY_UNSPECIFIED;
  }
}

libghidra::CommentKind to_proto_comment_kind(CommentKind kind) {
  switch (kind) {
    case CommentKind::kEol:
      return libghidra::COMMENT_KIND_EOL;
    case CommentKind::kPre:
      return libghidra::COMMENT_KIND_PRE;
    case CommentKind::kPost:
      return libghidra::COMMENT_KIND_POST;
    case CommentKind::kPlate:
      return libghidra::COMMENT_KIND_PLATE;
    case CommentKind::kRepeatable:
      return libghidra::COMMENT_KIND_REPEATABLE;
    case CommentKind::kUnspecified:
    default:
      return libghidra::COMMENT_KIND_UNSPECIFIED;
  }
}

CommentKind from_proto_comment_kind(libghidra::CommentKind kind) {
  switch (kind) {
    case libghidra::COMMENT_KIND_EOL:
      return CommentKind::kEol;
    case libghidra::COMMENT_KIND_PRE:
      return CommentKind::kPre;
    case libghidra::COMMENT_KIND_POST:
      return CommentKind::kPost;
    case libghidra::COMMENT_KIND_PLATE:
      return CommentKind::kPlate;
    case libghidra::COMMENT_KIND_REPEATABLE:
      return CommentKind::kRepeatable;
    case libghidra::COMMENT_KIND_UNSPECIFIED:
    default:
      return CommentKind::kUnspecified;
  }
}

TypeRecord from_proto_type_record(const libghidra::TypeRecord& row) {
  TypeRecord out;
  out.type_id = row.type_id();
  out.name = row.name();
  out.path_name = row.path_name();
  out.category_path = row.category_path();
  out.display_name = row.display_name();
  out.kind = row.kind();
  out.length = row.length();
  out.is_not_yet_defined = row.is_not_yet_defined();
  out.source_archive = row.source_archive();
  out.universal_id = row.universal_id();
  return out;
}

TypeAliasRecord from_proto_type_alias_record(const libghidra::TypeAliasRecord& row) {
  TypeAliasRecord out;
  out.type_id = row.type_id();
  out.path_name = row.path_name();
  out.name = row.name();
  out.target_type = row.target_type();
  out.declaration = row.declaration();
  return out;
}

TypeUnionRecord from_proto_type_union_record(const libghidra::TypeUnionRecord& row) {
  TypeUnionRecord out;
  out.type_id = row.type_id();
  out.path_name = row.path_name();
  out.name = row.name();
  out.size = row.size();
  out.declaration = row.declaration();
  return out;
}

TypeEnumRecord from_proto_type_enum_record(const libghidra::TypeEnumRecord& row) {
  TypeEnumRecord out;
  out.type_id = row.type_id();
  out.path_name = row.path_name();
  out.name = row.name();
  out.width = row.width();
  out.is_signed = row.signed_();
  out.declaration = row.declaration();
  return out;
}

TypeEnumMemberRecord from_proto_type_enum_member_record(
    const libghidra::TypeEnumMemberRecord& row) {
  TypeEnumMemberRecord out;
  out.type_id = row.type_id();
  out.type_path_name = row.type_path_name();
  out.type_name = row.type_name();
  out.ordinal = row.ordinal();
  out.name = row.name();
  out.value = row.value();
  out.comment = row.comment();
  return out;
}

TypeMemberRecord from_proto_type_member_record(const libghidra::TypeMemberRecord& row) {
  TypeMemberRecord out;
  out.parent_type_id = row.parent_type_id();
  out.parent_type_path_name = row.parent_type_path_name();
  out.parent_type_name = row.parent_type_name();
  out.ordinal = row.ordinal();
  out.name = row.name();
  out.member_type = row.member_type();
  out.offset = row.offset();
  out.size = row.size();
  out.comment = row.comment();
  return out;
}

ParameterRecord from_proto_parameter_record(const libghidra::ParameterRecord& row) {
  ParameterRecord out;
  out.ordinal = row.ordinal();
  out.name = row.name();
  out.data_type = row.data_type();
  out.formal_data_type = row.formal_data_type();
  out.is_auto_parameter = row.is_auto_parameter();
  out.is_forced_indirect = row.is_forced_indirect();
  return out;
}

FunctionSignatureRecord from_proto_signature_record(const libghidra::FunctionSignatureRecord& row) {
  FunctionSignatureRecord out;
  out.function_entry_address = row.function_entry_address();
  out.function_name = row.function_name();
  out.prototype = row.prototype();
  out.return_type = row.return_type();
  out.has_var_args = row.has_var_args();
  out.calling_convention = row.calling_convention();
  out.parameters.reserve(static_cast<std::size_t>(row.parameters_size()));
  for (const auto& param : row.parameters()) {
    out.parameters.push_back(from_proto_parameter_record(param));
  }
  return out;
}

AddressSpaceDescriptor from_proto_address_space(const libghidra::AddressSpaceDescriptor& row) {
  AddressSpaceDescriptor out;
  out.name = row.name();
  out.kind = row.kind();
  out.address_size_bits = row.address_size_bits();
  out.addressable_unit_size_bytes = row.addressable_unit_size_bytes();
  out.min_offset = row.min_offset();
  out.max_offset = row.max_offset();
  out.is_overlay = row.is_overlay();
  if (row.has_physical_space_name()) out.physical_space_name = row.physical_space_name();
  return out;
}

FunctionRecord from_proto_function_record(const libghidra::FunctionRecord& row) {
  FunctionRecord out;
  out.entry_address = row.entry_address();
  out.name = row.name();
  out.start_address = row.start_address();
  out.end_address = row.end_address();
  out.size = row.size();
  out.namespace_name = row.namespace_name();
  out.prototype = row.prototype();
  out.is_thunk = row.is_thunk();
  out.parameter_count = row.parameter_count();
  if (row.has_no_return()) out.no_return = row.no_return();
  if (row.has_signature_source()) out.signature_source = row.signature_source();
  if (row.has_entry_address_space_name()) out.entry_address_space_name = row.entry_address_space_name();
  return out;
}

SymbolRecord from_proto_symbol_record(const libghidra::SymbolRecord& row) {
  SymbolRecord out;
  out.symbol_id = row.symbol_id();
  out.address = row.address();
  out.name = row.name();
  out.full_name = row.full_name();
  out.type = row.type();
  out.namespace_name = row.namespace_name();
  out.source = row.source();
  out.is_primary = row.is_primary();
  out.is_external = row.is_external();
  out.is_dynamic = row.is_dynamic();
  out.is_external_entry_point = row.is_external_entry_point();
  out.import_slot_address = row.import_slot_address();
  return out;
}

XrefRecord from_proto_xref_record(const libghidra::XrefRecord& row) {
  XrefRecord out;
  out.from_address = row.from_address();
  out.to_address = row.to_address();
  out.operand_index = row.operand_index();
  out.ref_type = row.ref_type();
  out.is_primary = row.is_primary();
  out.source = row.source();
  out.symbol_id = row.symbol_id();
  out.is_external = row.is_external();
  out.is_memory = row.is_memory();
  out.is_flow = row.is_flow();
  out.from_function_address = row.from_function_address();
  out.from_function_name = row.from_function_name();
  out.to_function_address = row.to_function_address();
  out.to_function_name = row.to_function_name();
  return out;
}

VarnodeRecord from_proto_varnode(const libghidra::VarnodeRecord& vn) {
  VarnodeRecord out;
  out.space = vn.space();
  out.offset = vn.offset();
  out.size = vn.size();
  out.kind = vn.kind();
  return out;
}

PcodeRecord from_proto_pcode_record(const libghidra::PcodeRecord& rec) {
  PcodeRecord out;
  out.function_entry_address = rec.function_entry_address();
  out.completed = rec.completed();
  out.error_message = rec.error_message();
  out.maturity = rec.maturity() == libghidra::PCODE_MATURITY_RAW
                     ? PcodeMaturity::Raw
                     : PcodeMaturity::High;
  out.ops.reserve(static_cast<std::size_t>(rec.ops_size()));
  for (const auto& op : rec.ops()) {
    PcodeOpRecord mapped;
    mapped.seq = op.seq();
    mapped.op = op.op();
    mapped.addr = op.addr();
    mapped.has_address = op.has_address();
    mapped.has_output = op.has_output();
    if (op.has_output()) {
      mapped.output = from_proto_varnode(op.output());
    }
    mapped.inputs.reserve(static_cast<std::size_t>(op.inputs_size()));
    for (const auto& in : op.inputs()) {
      mapped.inputs.push_back(from_proto_varnode(in));
    }
    out.ops.push_back(std::move(mapped));
  }
  return out;
}

DecompilationRecord from_proto_decompilation_record(const libghidra::DecompileRecord& row) {
  DecompilationRecord out;
  out.function_entry_address = row.function_entry_address();
  out.function_name = row.function_name();
  out.prototype = row.prototype();
  out.pseudocode = row.pseudocode();
  out.completed = row.completed();
  out.is_fallback = row.is_fallback();
  out.error_message = row.error_message();
  out.locals.reserve(static_cast<std::size_t>(row.locals_size()));
  for (const auto& local : row.locals()) {
    DecompileLocalRecord mapped;
    mapped.local_id = local.local_id();
    switch (local.kind()) {
      case libghidra::DECOMPILE_LOCAL_KIND_PARAM:
        mapped.kind = DecompileLocalKind::kParam;
        break;
      case libghidra::DECOMPILE_LOCAL_KIND_LOCAL:
        mapped.kind = DecompileLocalKind::kLocal;
        break;
      case libghidra::DECOMPILE_LOCAL_KIND_TEMP:
        mapped.kind = DecompileLocalKind::kTemp;
        break;
      case libghidra::DECOMPILE_LOCAL_KIND_UNSPECIFIED:
      default:
        mapped.kind = DecompileLocalKind::kUnspecified;
        break;
    }
    mapped.name = local.name();
    mapped.data_type = local.data_type();
    mapped.storage = local.storage();
    mapped.ordinal = local.ordinal();
    out.locals.push_back(std::move(mapped));
  }
  out.tokens.reserve(static_cast<std::size_t>(row.tokens_size()));
  for (const auto& token : row.tokens()) {
    DecompileTokenRecord mapped;
    mapped.text = token.text();
    switch (token.kind()) {
      case libghidra::DECOMPILE_TOKEN_KIND_KEYWORD:
        mapped.kind = DecompileTokenKind::kKeyword; break;
      case libghidra::DECOMPILE_TOKEN_KIND_COMMENT:
        mapped.kind = DecompileTokenKind::kComment; break;
      case libghidra::DECOMPILE_TOKEN_KIND_TYPE:
        mapped.kind = DecompileTokenKind::kType; break;
      case libghidra::DECOMPILE_TOKEN_KIND_FUNCTION:
        mapped.kind = DecompileTokenKind::kFunction; break;
      case libghidra::DECOMPILE_TOKEN_KIND_VARIABLE:
        mapped.kind = DecompileTokenKind::kVariable; break;
      case libghidra::DECOMPILE_TOKEN_KIND_CONST:
        mapped.kind = DecompileTokenKind::kConst; break;
      case libghidra::DECOMPILE_TOKEN_KIND_PARAMETER:
        mapped.kind = DecompileTokenKind::kParameter; break;
      case libghidra::DECOMPILE_TOKEN_KIND_GLOBAL:
        mapped.kind = DecompileTokenKind::kGlobal; break;
      case libghidra::DECOMPILE_TOKEN_KIND_DEFAULT:
        mapped.kind = DecompileTokenKind::kDefault; break;
      case libghidra::DECOMPILE_TOKEN_KIND_ERROR:
        mapped.kind = DecompileTokenKind::kError; break;
      case libghidra::DECOMPILE_TOKEN_KIND_SPECIAL:
        mapped.kind = DecompileTokenKind::kSpecial; break;
      case libghidra::DECOMPILE_TOKEN_KIND_UNSPECIFIED:
      default:
        mapped.kind = DecompileTokenKind::kUnspecified; break;
    }
    mapped.line_number = token.line_number();
    mapped.column_offset = token.column_offset();
    mapped.var_name = token.var_name();
    mapped.var_type = token.var_type();
    mapped.var_storage = token.var_storage();
    out.tokens.push_back(std::move(mapped));
  }
  return out;
}

InstructionRecord from_proto_instruction_record(const libghidra::InstructionRecord& row) {
  InstructionRecord out;
  out.address = row.address();
  out.mnemonic = row.mnemonic();
  out.operand_text = row.operand_text();
  out.disassembly = row.disassembly();
  out.length = row.length();
  return out;
}

CommentRecord from_proto_comment_record(const libghidra::CommentRecord& row) {
  CommentRecord out;
  out.address = row.address();
  out.kind = from_proto_comment_kind(row.kind());
  out.text = row.text();
  return out;
}

DataItemRecord from_proto_data_item_record(const libghidra::DataItemRecord& row) {
  DataItemRecord out;
  out.address = row.address();
  out.end_address = row.end_address();
  out.name = row.name();
  out.data_type = row.data_type();
  out.size = row.size();
  out.value_repr = row.value_repr();
  return out;
}

BookmarkRecord from_proto_bookmark_record(const libghidra::BookmarkRecord& row) {
  BookmarkRecord out;
  out.address = row.address();
  out.type = row.type();
  out.category = row.category();
  out.comment = row.comment();
  return out;
}

BreakpointRecord from_proto_breakpoint_record(const libghidra::BreakpointRecord& row) {
  BreakpointRecord out;
  out.address = row.address();
  out.enabled = row.enabled();
  out.kind = row.kind();
  out.size = row.size();
  out.condition = row.condition();
  out.group = row.group();
  return out;
}

std::string map_http_status(int status) {
  switch (status) {
    case 400: return "bad_request";
    case 401: return "unauthorized";
    case 403: return "forbidden";
    case 404: return "not_found";
    case 409: return "conflict";
    case 429: return "too_many_requests";
    case 500: return "internal_error";
    case 502: return "bad_gateway";
    case 503: return "service_unavailable";
    case 504: return "gateway_timeout";
    default:  return "http_error";
  }
}

// --- transport diagnostics ---------------------------------------------------
//
// httplib collapses every connect/read/write failure into one Error enum, and we
// used to report only that: "HTTP request failed for /rpc (2)". Connection
// refused, timed out and reset are three different faults needing three
// different fixes, and that message cannot tell them apart. Diagnosing an
// intermittent /rpc failure without the OS error burned several wrong
// hypotheses, so capture it -- for us and for anyone reading a user's log.

int last_socket_error() {
#ifdef _WIN32
  return ::WSAGetLastError();
#else
  return errno;
#endif
}

// Symbolic name for the codes that actually distinguish the failure modes.
// Shipping the bare number is useless in a bug report.
std::string socket_error_name(int err) {
#ifdef _WIN32
  switch (err) {
    case 10013: return "WSAEACCES";
    case 10024: return "WSAEMFILE";
    case 10035: return "WSAEWOULDBLOCK";
    case 10048: return "WSAEADDRINUSE";
    case 10049: return "WSAEADDRNOTAVAIL";
    case 10051: return "WSAENETUNREACH";
    case 10053: return "WSAECONNABORTED";
    case 10054: return "WSAECONNRESET";
    case 10055: return "WSAENOBUFS";      // ephemeral port / buffer exhaustion
    case 10060: return "WSAETIMEDOUT";    // accept starvation, e.g. a JVM stall
    case 10061: return "WSAECONNREFUSED"; // nothing listening / backlog full
    case 10065: return "WSAEHOSTUNREACH";
    default:    return "";
  }
#else
  return err ? std::string(std::strerror(err)) : std::string();
#endif
}

// Re-probe the endpoint with a raw connect().
//
// errno/WSAGetLastError can be clobbered between httplib's failed connect and
// our reading it, so on a Connection error we ask the OS directly, once. This
// answers the only question that matters at that moment: is anything actually
// listening? Non-blocking with a short cap so a filtered/black-holed endpoint
// cannot stall the error path for the OS connect timeout.
//
// Returns the OS error, 0 if the probe connected, or -1 if not probed.
int probe_connect_error(const std::string& host, int port) {
  in_addr parsed{};
  if (::inet_pton(AF_INET, host.c_str(), &parsed) != 1) {
    return -1;  // non-numeric host; resolving here would add its own failures
  }
  // Deliberately BLOCKING. A non-blocking connect + select was tried first and
  // proved unreliable here -- it reported a fabricated timeout for a port that
  // refuses instantly, which is worse than no probe at all because it would
  // point the investigation at accept starvation instead of "nothing is
  // listening". A refused endpoint returns immediately; the bounded risk is a
  // filtered endpoint stalling for the OS connect timeout, and this only ever
  // runs on a path that has already failed.
#ifdef _WIN32
  SOCKET sock = ::socket(AF_INET, SOCK_STREAM, 0);
  if (sock == INVALID_SOCKET) return last_socket_error();
#else
  int sock = ::socket(AF_INET, SOCK_STREAM, 0);
  if (sock < 0) return last_socket_error();
#endif

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<uint16_t>(port));
  addr.sin_addr = parsed;

  int result = 0;
  if (::connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    result = last_socket_error();
  }
#ifdef _WIN32
  ::closesocket(sock);
#else
  ::close(sock);
#endif
  return result;
}

// "(httplib=Connection os_error=10061 WSAECONNREFUSED probe=10061 WSAECONNREFUSED)"
std::string transport_detail(httplib::Error err, int os_error, int probe) {
  std::string out = "httplib=" + httplib::to_string(err);
  if (os_error != 0) {
    out += " os_error=" + std::to_string(os_error);
    const std::string name = socket_error_name(os_error);
    if (!name.empty()) out += " " + name;
  }
  if (probe >= 0) {
    out += " probe=" + (probe == 0 ? std::string("connected")
                                   : std::to_string(probe));
    if (probe != 0) {
      const std::string name = socket_error_name(probe);
      if (!name.empty()) out += " " + name;
    }
  }
  return out;
}

std::string map_transport_error(httplib::Error err) {
  switch (err) {
    case httplib::Error::Connection:
      return "connection_failed";
    case httplib::Error::ConnectionTimeout:
    case httplib::Error::Read:
    case httplib::Error::Write:
      return "timeout";
    default:
      return "transport_error";
  }
}

bool is_retryable(const std::string& code) {
  return code == "connection_failed" ||
         code == "timeout" ||
         code == "too_many_requests" ||
         code == "internal_error" ||
         code == "bad_gateway" ||
         code == "service_unavailable" ||
         code == "gateway_timeout" ||
         // Host-side back-pressure: LibGhidraHost fast-rejects with this RPC
         // error code once its in-flight semaphore is full. Newer hosts answer
         // 503 (-> service_unavailable, already above), but a host older than
         // that returns HTTP 200 carrying "server_busy" -- so without this a
         // merely busy host became an instant hard failure on a message that
         // literally says "retry later". CLI and host ship as a version-locked
         // pair but users do mix them, so both spellings must be retryable.
         code == "server_busy";
}

// Read-vs-write retry asymmetry.
//
// Idempotent READs (Get*/List*/DecompileFunction/ReadBytes) carry no
// server-side side effects, so re-sending one after a transient connection
// drop or read timeout is always safe. Mutating WRITEs (Rename*/Set*/Create*/
// Delete*/Add*/Write*/Patch*/Move*/Remove*/Tag*/Untag*/Apply*/Parse*/Save*/
// Discard*/Open*/Close*/Import*/Shutdown) MUST NOT be silently re-sent after a
// client-side timeout: the first attempt may already have been applied
// server-side, so a blind retry risks a double-apply / data corruption. The
// locked-in contract: a timed-out non-idempotent write with max_retries=0 is
// sent AT MOST once and returns without a backoff loop.
//
// This classifier is intentionally *fail-safe*: only method names whose leaf
// verb is a known read return true; every other name (including any future verb
// not enumerated here) falls through to `false` = write semantics = no default
// retry. An oversight can therefore never turn a write into a silently-retried
// call.
bool is_idempotent_method(const std::string& method) {
  // Leaf verb is the token after the trailing '/', e.g.
  // "libghidra.SymbolsService/ListSymbols" -> "ListSymbols".
  const std::size_t slash = method.rfind('/');
  const std::string_view leaf =
      slash == std::string::npos
          ? std::string_view(method)
          : std::string_view(method).substr(slash + 1);
  auto starts_with = [&](std::string_view prefix) {
    return leaf.size() >= prefix.size() &&
           leaf.substr(0, prefix.size()) == prefix;
  };
  // Pure readers: Get*, List*, plus the two non-Get/List reads.
  return starts_with("Get") || starts_with("List") ||
         leaf == "DecompileFunction" || leaf == "ReadBytes";
}

std::chrono::milliseconds compute_backoff(int attempt,
                                          std::chrono::milliseconds initial,
                                          std::chrono::milliseconds max_backoff,
                                          bool jitter) {
  auto base = initial * (1 << attempt);
  if (base > max_backoff) base = max_backoff;
  if (jitter) {
    thread_local std::mt19937 rng{std::random_device{}()};
    auto lo = base * 3 / 4;
    auto hi = base * 5 / 4;
    std::uniform_int_distribution<long long> dist(lo.count(), hi.count());
    base = std::chrono::milliseconds(dist(rng));
    if (base > max_backoff) base = max_backoff;
  }
  return base;
}

}  // namespace

class HttpClient::Impl {
 public:
  explicit Impl(HttpClientOptions options) : options_(std::move(options)) {}

  Status init() {
    auto parsed = parse_base_url(options_.base_url);
    if (!parsed.ok()) {
      return parsed.status;
    }

    host_ = parsed.value->host;
    port_ = parsed.value->port;
    client_ = std::make_unique<httplib::Client>(host_, port_);
    auto [csec, cusec] = to_sec_usec(options_.connect_timeout);
    auto [rsec, rusec] = to_sec_usec(options_.read_timeout);
    auto [wsec, wusec] = to_sec_usec(options_.write_timeout);
    // cpp-httplib's CLIENT default is keep_alive_ = false, so without this it
    // sends "Connection: close" and opens a BRAND NEW TCP connection for every
    // RPC. Measured: 12 sequential calls -> 12 distinct source ports.
    //
    // Over a long live-tier run that churn burns through the ephemeral range and
    // leaves a TIME_WAIT entry per call (450 observed mid-run against 0 at rest),
    // until a source-port/destination tuple collides -- which Windows reports as
    // WSAEADDRINUSE (10048) on connect. That was the intermittent
    // `connection_failed`, and it explains why it never reproduced in a short run
    // and never appeared on Linux, which recycles TIME_WAIT far more aggressively.
    //
    // A regression test's control case also asserts that a server closing each
    // connection stays survivable -- reuse must not be bought at the cost of
    // resilience.
    client_->set_keep_alive(true);
    client_->set_connection_timeout(csec, cusec);
    client_->set_read_timeout(rsec, rusec);
    client_->set_write_timeout(wsec, wusec);
    return Status::Ok();
  }

  template <typename TRequest, typename TResponse>
  StatusOr<TResponse> call_rpc(const std::string& method, const TRequest& request) {
    libghidra::RpcRequest rpc_request;
    rpc_request.set_method(method);
    rpc_request.mutable_payload()->PackFrom(request);
    std::string encoded;
    if (!rpc_request.SerializeToString(&encoded)) {
      return StatusOr<TResponse>::FromError("encode_error", "failed to encode RpcRequest");
    }

    // Retry budget: honor an explicit operator override (max_retries > 0) for
    // both reads and writes. When no override is set (the default 0), idempotent
    // reads still get a small budget so a transient connection drop / timeout on
    // a side-effect-free RPC doesn't surface as a hard failure; writes stay at 0
    // (single attempt) — see is_idempotent_method() and the no-write-retry
    // guarantee. kReadRetryDefault=2 (=> 3 attempts) with the existing backoff
    // keeps added latency bounded (<= ~1.5s worst case under the 100ms/5s knobs).
    constexpr int kReadRetryDefault = 2;
    const bool java_mutation = method.rfind("libghidra.JavaService/", 0) == 0 &&
                               method != "libghidra.JavaService/ListJavaSessions";
    const bool ui_mutation = method == "libghidra.UiService/NavigateUi";
    const int effective_retries = (java_mutation || ui_mutation || method == deletion_wire::kMethod || method == annotation_wire::kWriteMethod) ? 0 :
        (options_.max_retries == 0 && is_idempotent_method(method))
            ? kReadRetryDefault
            : options_.max_retries;
    const int max_attempts = effective_retries + 1;
    StatusOr<std::string> raw;
    libghidra::RpcResponse rpc_response;
    bool parsed = false;
    for (int attempt = 0; attempt < max_attempts; ++attempt) {
      raw = request_bytes("POST", "/rpc", encoded, "application/x-protobuf");

      bool retry = false;
      parsed = false;
      if (!raw.ok()) {
        // Transport failure, or a non-2xx status (503 -> service_unavailable).
        retry = is_retryable(raw.status.code);
      } else {
        // A 2xx can STILL carry an RPC-level error in the body: hosts older than
        // the 503 change signalled back-pressure as HTTP 200 + "server_busy".
        // The transport succeeded, so testing only raw.status.code here would
        // break out before is_retryable() is ever consulted -- making every
        // RPC-level code unretryable by construction. Parse once and reuse below.
        rpc_response.Clear();
        parsed = rpc_response.ParseFromString(raw.value.value());
        retry = parsed && !rpc_response.success() &&
                is_retryable(rpc_response.error_code());
      }

      if (!retry || attempt + 1 >= max_attempts) {
        break;
      }
      std::this_thread::sleep_for(compute_backoff(
          attempt, options_.initial_backoff, options_.max_backoff, options_.jitter));
    }
    if (!raw.ok()) {
      return StatusOr<TResponse>::FromError(std::move(raw.status));
    }

    if (!parsed) {
      return StatusOr<TResponse>::FromError("parse_error", "failed to parse RpcResponse");
    }
    if (!rpc_response.success()) {
      const std::string message =
          rpc_response.error_message().empty() ? "RPC returned success=false"
                                               : rpc_response.error_message();
      auto status = Status::Error(
          rpc_response.error_code().empty() ? "api_error" : rpc_response.error_code(), message);
      if (rpc_response.has_error_details()) {
        status.raw_details = RpcErrorDetails{rpc_response.error_details().type_url(),
                                            rpc_response.error_details().value()};
      }
      if (rpc_response.has_error_details() &&
          rpc_response.error_details().Is<libghidra::JavaExecutionReport>()) {
        libghidra::JavaExecutionReport details;
        if (!unpack_java_report(rpc_response.error_details(), &details)) {
          return StatusOr<TResponse>::FromError(error_codes::kInvalidPayload, "invalid Java error details");
        }
        try { status.details = java_wire::report(details); }
        catch (const std::exception& error) {
          return StatusOr<TResponse>::FromError(error_codes::kInvalidPayload, error.what());
        }
      }
      if (rpc_response.has_error_details() &&
          rpc_response.error_details().Is<libghidra::FunctionDeletionReport>()) {
        libghidra::FunctionDeletionReport details;
        if (!rpc_response.error_details().UnpackTo(&details)) {
          status.details_error = "invalid deletion error details";
        } else {
          auto decoded = deletion_wire::report(details);
          if (decoded.ok()) status.details = std::move(*decoded.value);
          else status.details_error = decoded.status.message;
        }
      }
      if(rpc_response.has_error_details() && rpc_response.error_details().Is<libghidra::NoReturnMutationReport>()) {
        libghidra::NoReturnMutationReport details;
        if(!rpc_response.error_details().UnpackTo(&details))status.details_error="invalid annotation error details";
        else {auto decoded=annotation_wire::report(details); if(decoded.ok())status.details=std::move(*decoded.value); else status.details_error=decoded.status.message;}
      }
      if(rpc_response.has_error_details() && rpc_response.error_details().Is<libghidra::FunctionFactsReport>()) {
        libghidra::FunctionFactsReport details;
        if(!rpc_response.error_details().UnpackTo(&details))status.details_error="invalid annotation error details";
        else {auto decoded=annotation_wire::report(details); if(decoded.ok())status.details=std::move(*decoded.value); else status.details_error=decoded.status.message;}
      }
      return StatusOr<TResponse>::FromError(std::move(status));
    }
    TResponse response;
    if constexpr (std::is_same_v<TResponse, libghidra::FunctionDeletionReport> ||
                  std::is_same_v<TResponse, libghidra::NoReturnMutationReport> ||
                  std::is_same_v<TResponse, libghidra::FunctionFactsReport>) {
      if (!rpc_response.error_code().empty() || !rpc_response.error_message().empty() || rpc_response.has_error_details())
        return StatusOr<TResponse>::FromError(error_codes::kParseError,
            "function success contradicts error envelope; originating outcome unknown");
      if (!rpc_response.has_payload())
        return StatusOr<TResponse>::FromError(error_codes::kParseError,
            "missing guarded function payload; originating outcome unknown");
    }
    bool unpacked = true;
    if (rpc_response.has_payload()) {
      if constexpr (std::is_same_v<TResponse, libghidra::JavaExecutionReport>)
        unpacked = unpack_java_report(rpc_response.payload(), &response);
      else
        unpacked = rpc_response.payload().UnpackTo(&response);
    }
    if (!unpacked) {
      return StatusOr<TResponse>::FromError(
          "parse_error",
          "failed to unpack RPC payload for method " + method);
    }
    return StatusOr<TResponse>::FromValue(std::move(response));
  }

  Status cancel() const {
    // The primary client may currently be blocked in /rpc and cpp-httplib's
    // Client is not safe for concurrent requests. Use a short-lived, dedicated
    // connection so cancellation is genuinely out-of-band.
    httplib::Client control(host_, port_);
    auto [csec, cusec] = to_sec_usec(options_.connect_timeout);
    auto [wsec, wusec] = to_sec_usec(options_.write_timeout);
    control.set_connection_timeout(csec, cusec);
    control.set_read_timeout(5, 0);
    control.set_write_timeout(wsec, wusec);

    httplib::Headers headers;
    if (!options_.auth_token.empty()) {
      headers.emplace("Authorization", "Bearer " + options_.auth_token);
    }
    if (!options_.client_id.empty()) {
      headers.emplace("X-LibGhidra-Client", options_.client_id);
    }
    auto result = control.Post("/cancel", headers, "", "text/plain");
    if (!result) {
      const int os_error = last_socket_error();
      const int probe = (result.error() == httplib::Error::Connection)
                            ? probe_connect_error(host_, port_)
                            : -1;
      return Status::Error(
          map_transport_error(result.error()),
          "HTTP request failed for /cancel (" +
              transport_detail(result.error(), os_error, probe) + ")");
    }
    if (result->status < 200 || result->status >= 300) {
      return Status::Error(
          map_http_status(result->status),
          "HTTP status " + std::to_string(result->status) + " for /cancel");
    }
    return Status::Ok();
  }

 private:
  StatusOr<std::string> request_bytes(const std::string& method,
                                      const std::string& path,
                                      const std::string& body,
                                      const std::string& content_type) {
    if (!client_) {
      return StatusOr<std::string>::FromError("config_error", "HTTP client is not initialized");
    }

    httplib::Headers headers;
    if (!options_.auth_token.empty()) {
      headers.emplace("Authorization", "Bearer " + options_.auth_token);
    }
    // Must accompany the REQUEST too, not just /cancel: the host records which
    // client each in-flight RPC belongs to so a scoped cancel can match it.
    if (!options_.client_id.empty()) {
      headers.emplace("X-LibGhidra-Client", options_.client_id);
    }

    httplib::Result result;
    if (method == "GET") {
      result = client_->Get(path.c_str(), headers);
    } else {
      result = client_->Post(path.c_str(), headers, body, content_type.c_str());
    }
    if (!result) {
      // Grab the OS error FIRST -- almost anything else we call can clobber it.
      const int os_error = last_socket_error();
      // Only re-probe when httplib says the CONNECT failed; for read/write
      // errors the endpoint was reachable and a probe would prove nothing.
      const int probe = (result.error() == httplib::Error::Connection)
                            ? probe_connect_error(host_, port_)
                            : -1;
      const auto err_code = map_transport_error(result.error());
      return StatusOr<std::string>::FromError(
          err_code,
          "HTTP request failed for " + path + " (" +
              transport_detail(result.error(), os_error, probe) + ")");
    }
    const auto& response = *result;
    if (response.status < 200 || response.status >= 300) {
      return StatusOr<std::string>::FromError(
          map_http_status(response.status),
          "HTTP status " + std::to_string(response.status) + " for " + path);
    }
    return StatusOr<std::string>::FromValue(response.body);
  }

  HttpClientOptions options_;
  std::unique_ptr<httplib::Client> client_;
  std::string host_;
  int port_ = 80;
};

HttpClient::HttpClient(HttpClientOptions options)
    : impl_(std::make_unique<Impl>(std::move(options))) {
  const Status status = impl_->init();
  if (!status.ok()) {
    throw std::runtime_error("HttpClient init failed: " + status.message);
  }
}

HttpClient::~HttpClient() = default;
HttpClient::HttpClient(HttpClient&&) noexcept = default;
HttpClient& HttpClient::operator=(HttpClient&&) noexcept = default;

Status HttpClient::Cancel() const { return impl_->cancel(); }

StatusOr<HealthStatus> HttpClient::GetStatus() {
  auto rpc = impl_->call_rpc<libghidra::HealthStatusRequest, libghidra::HealthStatusResponse>(
      "libghidra.HealthService/GetStatus",
      libghidra::HealthStatusRequest{});
  if (!rpc.ok()) {
    return StatusOr<HealthStatus>::FromError(std::move(rpc.status));
  }
  HealthStatus out;
  out.ok = rpc.value->ok();
  out.service_name = rpc.value->service_name();
  out.service_version = rpc.value->service_version();
  out.host_mode = rpc.value->host_mode();
  out.modification_number = rpc.value->modification_number();
  out.warnings.reserve(static_cast<std::size_t>(rpc.value->warnings_size()));
  for (const auto& warning : rpc.value->warnings()) {
    out.warnings.push_back(warning);
  }
  return StatusOr<HealthStatus>::FromValue(std::move(out));
}

StatusOr<std::vector<Capability>> HttpClient::GetCapabilities() {
  auto rpc = impl_->call_rpc<libghidra::CapabilityRequest, libghidra::CapabilityResponse>(
      "libghidra.HealthService/GetCapabilities",
      libghidra::CapabilityRequest{});
  if (!rpc.ok()) {
    return StatusOr<std::vector<Capability>>::FromError(std::move(rpc.status));
  }
  std::vector<Capability> out;
  out.reserve(static_cast<std::size_t>(rpc.value->capabilities_size()));
  for (const auto& cap : rpc.value->capabilities()) {
    Capability row;
    row.id = cap.id();
    row.status = cap.status();
    row.note = cap.note();
    out.push_back(std::move(row));
  }
  return StatusOr<std::vector<Capability>>::FromValue(std::move(out));
}

StatusOr<OpenProjectResponse> HttpClient::OpenProject(const OpenProjectRequest& request) {
  libghidra::OpenProjectRequest rpc_request;
  rpc_request.set_project_path(request.project_path);
  rpc_request.set_project_name(request.project_name);
  rpc_request.set_create(request.create);
  rpc_request.set_read_only(request.read_only);

  auto rpc = impl_->call_rpc<libghidra::OpenProjectRequest, libghidra::OpenProjectResponse>(
      "libghidra.SessionService/OpenProject",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<OpenProjectResponse>::FromError(std::move(rpc.status));
  }
  OpenProjectResponse out;
  out.project_path = rpc.value->project_path();
  out.project_name = rpc.value->project_name();
  out.created = rpc.value->created();
  return StatusOr<OpenProjectResponse>::FromValue(std::move(out));
}

StatusOr<CloseProjectResponse> HttpClient::CloseProject(ShutdownPolicy policy) {
  libghidra::CloseProjectRequest rpc_request;
  rpc_request.set_shutdown_policy(to_proto_shutdown_policy(policy));
  auto rpc = impl_->call_rpc<libghidra::CloseProjectRequest, libghidra::CloseProjectResponse>(
      "libghidra.SessionService/CloseProject",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<CloseProjectResponse>::FromError(std::move(rpc.status));
  }
  CloseProjectResponse out;
  out.closed = rpc.value->closed();
  return StatusOr<CloseProjectResponse>::FromValue(out);
}

StatusOr<ListProjectFilesResponse> HttpClient::ListProjectFiles(
    const ListProjectFilesRequest& request) {
  libghidra::ListProjectFilesRequest rpc_request;
  rpc_request.set_include_folders(request.include_folders);
  rpc_request.set_programs_only(request.programs_only);
  auto rpc =
      impl_->call_rpc<libghidra::ListProjectFilesRequest, libghidra::ListProjectFilesResponse>(
          "libghidra.SessionService/ListProjectFiles",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListProjectFilesResponse>::FromError(std::move(rpc.status));
  }
  ListProjectFilesResponse out;
  out.files.reserve(static_cast<std::size_t>(rpc.value->files_size()));
  for (const auto& row : rpc.value->files()) {
    ProjectFile file;
    file.path = row.path();
    file.name = row.name();
    file.folder_path = row.folder_path();
    file.content_type = row.content_type();
    file.domain_object_class = row.domain_object_class();
    file.is_folder = row.is_folder();
    file.is_program = row.is_program();
    out.files.push_back(std::move(file));
  }
  return StatusOr<ListProjectFilesResponse>::FromValue(std::move(out));
}

StatusOr<ImportProgramResponse> HttpClient::ImportProgram(
    const ImportProgramRequest& request) {
  libghidra::ImportProgramRequest rpc_request;
  rpc_request.set_source_path(request.source_path);
  rpc_request.set_project_folder_path(request.project_folder_path);
  rpc_request.set_program_name(request.program_name);
  rpc_request.set_overwrite(request.overwrite);
  rpc_request.set_analyze(request.analyze);
  rpc_request.set_language_id(request.language_id);
  rpc_request.set_compiler_spec_id(request.compiler_spec_id);
  rpc_request.set_loader_class(request.loader_class);
  for (const auto& arg : request.loader_args) {
    auto* proto_arg = rpc_request.add_loader_args();
    proto_arg->set_name(arg.name);
    proto_arg->set_value(arg.value);
  }
  for (const auto& pattern : request.analyzers_off) {
    rpc_request.add_analyzers_off(pattern);
  }
  for (const auto& pattern : request.analyzers_on) {
    rpc_request.add_analyzers_on(pattern);
  }
  auto rpc = impl_->call_rpc<libghidra::ImportProgramRequest, libghidra::ImportProgramResponse>(
      "libghidra.SessionService/ImportProgram",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ImportProgramResponse>::FromError(std::move(rpc.status));
  }
  ImportProgramResponse out;
  out.primary_program_path = rpc.value->primary_program_path();
  out.program_paths.reserve(static_cast<std::size_t>(rpc.value->program_paths_size()));
  for (const auto& path : rpc.value->program_paths()) {
    out.program_paths.push_back(path);
  }
  for (const auto& match : rpc.value->analyzer_matches()) {
    AnalyzerPatternMatch row;
    row.pattern = match.pattern();
    row.enabled = match.enabled();
    row.options.assign(match.options().begin(), match.options().end());
    out.analyzer_matches.push_back(std::move(row));
  }
  return StatusOr<ImportProgramResponse>::FromValue(std::move(out));
}

StatusOr<OpenProgramResponse> HttpClient::OpenProgram(const OpenProgramRequest& request) {
  libghidra::OpenProgramRequest rpc_request;
  rpc_request.set_project_path(request.project_path);
  rpc_request.set_project_name(request.project_name);
  rpc_request.set_program_path(request.program_path);
  rpc_request.set_read_only(request.read_only);
  rpc_request.set_language_id(request.language_id);
  rpc_request.set_compiler_spec_id(request.compiler_spec_id);
  rpc_request.set_format(request.format);
  rpc_request.set_base_address(request.base_address);

  auto rpc = impl_->call_rpc<libghidra::OpenProgramRequest, libghidra::OpenProgramResponse>(
      "libghidra.SessionService/OpenProgram",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<OpenProgramResponse>::FromError(std::move(rpc.status));
  }

  OpenProgramResponse out;
  out.program_name = rpc.value->program_name();
  out.language_id = rpc.value->language_id();
  out.compiler_spec = rpc.value->compiler_spec();
  out.image_base = rpc.value->image_base();
  out.md5 = rpc.value->md5();
  out.sha256 = rpc.value->sha256();
  out.executable_format = rpc.value->executable_format();
  out.entry_point = rpc.value->entry_point();
  out.has_entry_point = rpc.value->has_entry_point();
  if (rpc.value->has_default_address_space()) out.default_address_space = from_proto_address_space(rpc.value->default_address_space());
  if (rpc.value->has_pointer_size_bytes()) out.pointer_size_bytes = rpc.value->pointer_size_bytes();
  if (rpc.value->has_language_size_bits()) out.language_size_bits = rpc.value->language_size_bits();
  if (rpc.value->has_processor()) out.processor = rpc.value->processor();
  if (rpc.value->has_endianness()) out.endianness = rpc.value->endianness();
  return StatusOr<OpenProgramResponse>::FromValue(std::move(out));
}

StatusOr<CloseProgramResponse> HttpClient::CloseProgram(ShutdownPolicy policy) {
  libghidra::CloseProgramRequest rpc_request;
  rpc_request.set_shutdown_policy(to_proto_shutdown_policy(policy));

  auto rpc = impl_->call_rpc<libghidra::CloseProgramRequest, libghidra::CloseProgramResponse>(
      "libghidra.SessionService/CloseProgram",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<CloseProgramResponse>::FromError(std::move(rpc.status));
  }
  CloseProgramResponse out;
  out.closed = rpc.value->closed();
  return StatusOr<CloseProgramResponse>::FromValue(out);
}

StatusOr<SaveProgramResponse> HttpClient::SaveProgram() {
  libghidra::SaveProgramRequest rpc_request;
  auto rpc = impl_->call_rpc<libghidra::SaveProgramRequest, libghidra::SaveProgramResponse>(
      "libghidra.SessionService/SaveProgram",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<SaveProgramResponse>::FromError(std::move(rpc.status));
  }
  SaveProgramResponse out;
  out.saved = rpc.value->saved();
  return StatusOr<SaveProgramResponse>::FromValue(out);
}

StatusOr<DiscardProgramResponse> HttpClient::DiscardProgram() {
  libghidra::DiscardProgramRequest rpc_request;
  auto rpc =
      impl_->call_rpc<libghidra::DiscardProgramRequest, libghidra::DiscardProgramResponse>(
          "libghidra.SessionService/DiscardProgram",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<DiscardProgramResponse>::FromError(std::move(rpc.status));
  }
  DiscardProgramResponse out;
  out.discarded = rpc.value->discarded();
  return StatusOr<DiscardProgramResponse>::FromValue(out);
}

StatusOr<RevisionResponse> HttpClient::GetRevision() {
  libghidra::GetRevisionRequest rpc_request;
  auto rpc = impl_->call_rpc<libghidra::GetRevisionRequest, libghidra::GetRevisionResponse>(
      "libghidra.SessionService/GetRevision",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<RevisionResponse>::FromError(std::move(rpc.status));
  }
  RevisionResponse out;
  out.program_id = rpc.value->program_id();
  out.modification_number = rpc.value->modification_number();
  out.program_path = rpc.value->program_path();
  out.file_id = rpc.value->file_id();
  out.file_version = rpc.value->file_version();
  out.file_last_modified_time = rpc.value->file_last_modified_time();
  out.binding_id = rpc.value->binding_id();
  return StatusOr<RevisionResponse>::FromValue(out);
}

StatusOr<ShutdownResponse> HttpClient::Shutdown(ShutdownPolicy policy) {
  libghidra::ShutdownRequest rpc_request;
  rpc_request.set_shutdown_policy(to_proto_shutdown_policy(policy));
  auto rpc = impl_->call_rpc<libghidra::ShutdownRequest, libghidra::ShutdownResponse>(
      "libghidra.SessionService/Shutdown",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ShutdownResponse>::FromError(std::move(rpc.status));
  }
  ShutdownResponse out;
  out.accepted = rpc.value->accepted();
  return StatusOr<ShutdownResponse>::FromValue(out);
}

StatusOr<AddPerfBenchmarkResponse> HttpClient::AddPerfBenchmark(
    const PerfBenchmarkRecord& record) {
  libghidra::AddPerfBenchmarkRequest rpc_request;
  libghidra::PerfBenchmarkRecord* proto = rpc_request.mutable_record();
  proto->set_bench_id(record.bench_id);
  proto->set_query_family(record.query_family);
  proto->set_dataset_profile(record.dataset_profile);
  proto->set_cold_ms_p50(record.cold_ms_p50);
  proto->set_cold_ms_p95(record.cold_ms_p95);
  proto->set_warm_ms_p50(record.warm_ms_p50);
  proto->set_warm_ms_p95(record.warm_ms_p95);
  proto->set_throughput_qps(record.throughput_qps);
  proto->set_regression_pct(record.regression_pct);
  proto->set_status(record.status);
  auto rpc = impl_->call_rpc<libghidra::AddPerfBenchmarkRequest,
                             libghidra::AddPerfBenchmarkResponse>(
      "libghidra.SessionService/AddPerfBenchmark",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<AddPerfBenchmarkResponse>::FromError(std::move(rpc.status));
  }
  AddPerfBenchmarkResponse out;
  out.added = rpc.value->added();
  return StatusOr<AddPerfBenchmarkResponse>::FromValue(out);
}

StatusOr<ListPerfBenchmarksResponse> HttpClient::ListPerfBenchmarks() {
  libghidra::ListPerfBenchmarksRequest rpc_request;
  auto rpc = impl_->call_rpc<libghidra::ListPerfBenchmarksRequest,
                             libghidra::ListPerfBenchmarksResponse>(
      "libghidra.SessionService/ListPerfBenchmarks",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListPerfBenchmarksResponse>::FromError(std::move(rpc.status));
  }
  ListPerfBenchmarksResponse out;
  out.records.reserve(static_cast<std::size_t>(rpc.value->records_size()));
  for (const auto& proto : rpc.value->records()) {
    PerfBenchmarkRecord record;
    record.bench_id = proto.bench_id();
    record.query_family = proto.query_family();
    record.dataset_profile = proto.dataset_profile();
    record.cold_ms_p50 = proto.cold_ms_p50();
    record.cold_ms_p95 = proto.cold_ms_p95();
    record.warm_ms_p50 = proto.warm_ms_p50();
    record.warm_ms_p95 = proto.warm_ms_p95();
    record.throughput_qps = proto.throughput_qps();
    record.regression_pct = proto.regression_pct();
    record.status = proto.status();
    out.records.push_back(std::move(record));
  }
  return StatusOr<ListPerfBenchmarksResponse>::FromValue(std::move(out));
}

// NOTE: DeletePerfBenchmark is a write. is_idempotent_method() classifies only
// Get*/List* (+ DecompileFunction/ReadBytes) as retry-eligible reads, so a
// "Delete..." leaf verb falls through to write semantics = single attempt, no
// silent retry after a client-side timeout.
StatusOr<DeletePerfBenchmarkResponse> HttpClient::DeletePerfBenchmark(
    const std::string& bench_id) {
  libghidra::DeletePerfBenchmarkRequest rpc_request;
  rpc_request.set_bench_id(bench_id);
  auto rpc = impl_->call_rpc<libghidra::DeletePerfBenchmarkRequest,
                             libghidra::DeletePerfBenchmarkResponse>(
      "libghidra.SessionService/DeletePerfBenchmark",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<DeletePerfBenchmarkResponse>::FromError(std::move(rpc.status));
  }
  DeletePerfBenchmarkResponse out;
  out.deleted = rpc.value->deleted();
  return StatusOr<DeletePerfBenchmarkResponse>::FromValue(out);
}

// ---- program options, transaction history, analysis jobs --------------------
// Retry classification comes from is_idempotent_method(): List* are retryable
// reads; SetProgramOption / StartAnalysis / CancelAnalysis are single-attempt
// writes. "analysis_running" is deliberately not retryable: a job can own the
// program for minutes, so callers poll ListAnalysisJobs instead.

StatusOr<ListProgramOptionsResponse> HttpClient::ListProgramOptions(
    const std::string& category, const std::string& name_filter) {
  libghidra::ListProgramOptionsRequest rpc_request;
  rpc_request.set_category(category);
  rpc_request.set_name_filter(name_filter);
  auto rpc = impl_->call_rpc<libghidra::ListProgramOptionsRequest,
                             libghidra::ListProgramOptionsResponse>(
      "libghidra.SessionService/ListProgramOptions",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListProgramOptionsResponse>::FromError(std::move(rpc.status));
  }
  ListProgramOptionsResponse out;
  out.options.reserve(static_cast<std::size_t>(rpc.value->options_size()));
  for (const auto& proto : rpc.value->options()) {
    ProgramOptionRecord record;
    record.category = proto.category();
    record.name = proto.name();
    record.value = proto.value();
    record.type = proto.type();
    record.description = proto.description();
    record.default_value = proto.default_value();
    record.settable = proto.settable();
    record.allowed_values.assign(proto.allowed_values().begin(), proto.allowed_values().end());
    out.options.push_back(std::move(record));
  }
  return StatusOr<ListProgramOptionsResponse>::FromValue(std::move(out));
}

StatusOr<SetProgramOptionResponse> HttpClient::SetProgramOption(const std::string& category,
                                                                const std::string& name,
                                                                const std::string& value) {
  libghidra::SetProgramOptionRequest rpc_request;
  rpc_request.set_category(category);
  rpc_request.set_name(name);
  rpc_request.set_value(value);
  auto rpc = impl_->call_rpc<libghidra::SetProgramOptionRequest,
                             libghidra::SetProgramOptionResponse>(
      "libghidra.SessionService/SetProgramOption",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<SetProgramOptionResponse>::FromError(std::move(rpc.status));
  }
  SetProgramOptionResponse out;
  out.applied = rpc.value->applied();
  out.previous_value = rpc.value->previous_value();
  return StatusOr<SetProgramOptionResponse>::FromValue(std::move(out));
}

StatusOr<ListTransactionsResponse> HttpClient::ListTransactions() {
  libghidra::ListTransactionsRequest rpc_request;
  auto rpc = impl_->call_rpc<libghidra::ListTransactionsRequest,
                             libghidra::ListTransactionsResponse>(
      "libghidra.SessionService/ListTransactions",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListTransactionsResponse>::FromError(std::move(rpc.status));
  }
  ListTransactionsResponse out;
  out.transactions.reserve(static_cast<std::size_t>(rpc.value->transactions_size()));
  for (const auto& proto : rpc.value->transactions()) {
    TransactionRecord record;
    record.position = proto.position();
    record.name = proto.name();
    record.kind = proto.kind();
    record.open_subtransactions.assign(proto.open_subtransactions().begin(),
                                       proto.open_subtransactions().end());
    out.transactions.push_back(std::move(record));
  }
  return StatusOr<ListTransactionsResponse>::FromValue(std::move(out));
}

namespace {

AnalysisJobRecord analysis_job_from_proto(const libghidra::AnalysisJobRecord& proto) {
  AnalysisJobRecord job;
  job.job_id = proto.job_id();
  job.mode = proto.mode();
  job.state = proto.state();
  job.started_unix_ms = proto.started_unix_ms();
  job.ended_unix_ms = proto.ended_unix_ms();
  job.elapsed_ms = proto.elapsed_ms();
  job.message = proto.message();
  return job;
}

}  // namespace

StatusOr<JavaSessionInfo> HttpClient::CreateJavaSession() {
  libghidra::CreateJavaSessionRequest request;
  auto rpc = impl_->call_rpc<libghidra::CreateJavaSessionRequest, libghidra::CreateJavaSessionResponse>(
      "libghidra.JavaService/CreateJavaSession", request);
  if (!rpc.ok()) return StatusOr<JavaSessionInfo>::FromError(rpc.status);
  return StatusOr<JavaSessionInfo>::FromValue(java_wire::session(rpc.value->session()));
}

StatusOr<JavaSessionInfo> HttpClient::ResetJavaSession(const std::string& session_id) {
  libghidra::ResetJavaSessionRequest request;
  request.set_session_id(session_id);
  auto rpc = impl_->call_rpc<libghidra::ResetJavaSessionRequest, libghidra::ResetJavaSessionResponse>(
      "libghidra.JavaService/ResetJavaSession", request);
  if (!rpc.ok()) return StatusOr<JavaSessionInfo>::FromError(rpc.status);
  return StatusOr<JavaSessionInfo>::FromValue(java_wire::session(rpc.value->session()));
}

StatusOr<CloseJavaSessionResponse> HttpClient::CloseJavaSession(const std::string& session_id) {
  libghidra::CloseJavaSessionRequest request;
  request.set_session_id(session_id);
  auto rpc = impl_->call_rpc<libghidra::CloseJavaSessionRequest, libghidra::CloseJavaSessionResponse>(
      "libghidra.JavaService/CloseJavaSession", request);
  if (!rpc.ok()) return StatusOr<CloseJavaSessionResponse>::FromError(rpc.status);
  return StatusOr<CloseJavaSessionResponse>::FromValue(CloseJavaSessionResponse{rpc.value->closed()});
}

StatusOr<std::vector<JavaSessionInfo>> HttpClient::ListJavaSessions() {
  auto rpc = impl_->call_rpc<libghidra::ListJavaSessionsRequest, libghidra::ListJavaSessionsResponse>(
      "libghidra.JavaService/ListJavaSessions", {});
  if (!rpc.ok()) return StatusOr<std::vector<JavaSessionInfo>>::FromError(rpc.status);
  std::vector<JavaSessionInfo> out;
  for (const auto& item : rpc.value->sessions()) out.push_back(java_wire::session(item));
  return StatusOr<std::vector<JavaSessionInfo>>::FromValue(std::move(out));
}

StatusOr<JavaExecutionReport> HttpClient::ExecuteJava(const JavaExecutionRequest& spec) {
  try {
    libghidra::JavaExecutionRequest request;
    if (const auto* snippet = std::get_if<JavaSnippet>(&spec.input)) {
      request.mutable_snippet()->set_source(snippet->source);
    } else {
      const auto& source = std::get<JavaScriptSource>(spec.input);
      auto* script = request.mutable_script();
      script->set_entry_class(source.entry_class);
      for (const auto& file : source.files) {
        auto* item = script->add_files(); item->set_name(file.name); item->set_source(file.source);
      }
    }
    request.set_session_id(spec.session_id);
    request.set_transaction_mode(static_cast<libghidra::JavaTransactionMode>(spec.transaction_mode));
    request.set_timeout_ms(spec.timeout_ms);
    for (const auto& arg : spec.script_args) request.add_script_args(arg);
    for (const auto& [key, value] : spec.arguments)
      java_wire::encode(value, &(*request.mutable_arguments())[key]);
    if (request.ByteSizeLong() > 8 * 1024 * 1024)
      return StatusOr<JavaExecutionReport>::FromError(error_codes::kInvalidArgument, "Java request exceeds 8 MiB");
    auto rpc = impl_->call_rpc<libghidra::JavaExecutionRequest, libghidra::JavaExecutionReport>(
        "libghidra.JavaService/ExecuteJava", request);
    if (!rpc.ok()) return StatusOr<JavaExecutionReport>::FromError(rpc.status);
    return StatusOr<JavaExecutionReport>::FromValue(java_wire::report(*rpc.value));
  } catch (const std::exception& error) {
    return StatusOr<JavaExecutionReport>::FromError(error_codes::kInvalidArgument, error.what());
  }
}

namespace {

UiViewInfo ui_view_from_proto(const libghidra::UiViewInfo& v) {
  UiViewInfo out;
  out.name = v.name();
  out.title = v.title();
  out.sub_title = v.sub_title();
  out.owner = v.owner();
  out.category = v.category();
  out.is_address = v.is_address();
  out.is_decompiler = v.is_decompiler();
  out.is_chooser_like = v.is_chooser_like();
  out.visible = v.visible();
  out.is_focused = v.is_focused();
  return out;
}

UiRange ui_range_from_proto(const libghidra::UiRange& r) {
  UiRange out;
  out.has_range = r.has_range();
  out.start = r.start();
  out.end = r.end();
  out.range_count = r.range_count();
  out.byte_count = r.byte_count();
  out.text = r.text();
  out.preview_lines.reserve(r.preview_lines_size());
  for (const auto& line : r.preview_lines()) {
    out.preview_lines.push_back(line);
  }
  return out;
}

}  // namespace

StatusOr<UiContextResponse> HttpClient::GetUiContext() {
  libghidra::GetUiContextRequest request;
  auto rpc = impl_->call_rpc<libghidra::GetUiContextRequest, libghidra::GetUiContextResponse>(
      "libghidra.UiService/GetUiContext", request);
  if (!rpc.ok()) return StatusOr<UiContextResponse>::FromError(std::move(rpc.status));
  const auto& pb = *rpc.value;
  UiContextResponse out;
  out.available = pb.available();
  out.source = pb.source();
  out.timestamp_ms = pb.timestamp_ms();
  out.sequence = pb.sequence();
  out.error = pb.error();
  if (pb.has_focused_view()) {
    out.focused_view = ui_view_from_proto(pb.focused_view());
  }
  out.open_views.reserve(pb.open_views_size());
  for (const auto& v : pb.open_views()) {
    out.open_views.push_back(ui_view_from_proto(v));
  }
  if (pb.has_code_context()) {
    const auto& c = pb.code_context();
    out.code_context.has_address = c.has_address();
    out.code_context.addr = c.addr();
    out.code_context.address_space = c.address_space();
    out.code_context.location_kind = c.location_kind();
    out.code_context.source = c.source();
    if (c.has_function()) {
      UiFunctionRef fn;
      fn.name = c.function().name();
      fn.start = c.function().start();
      fn.end = c.function().end();
      fn.size = c.function().size();
      out.code_context.function = std::move(fn);
    }
    if (c.has_block()) {
      UiBlockRef blk;
      blk.name = c.block().name();
      blk.start = c.block().start();
      blk.end = c.block().end();
      out.code_context.block = std::move(blk);
    }
    if (c.has_decompiler()) {
      UiDecompilerContext dc;
      dc.line_number = c.decompiler().line_number();
      dc.char_pos = c.decompiler().char_pos();
      dc.token_text = c.decompiler().token_text();
      dc.selected_text = c.decompiler().selected_text();
      dc.highlighted_text = c.decompiler().highlighted_text();
      dc.has_function_entry = c.decompiler().has_function_entry();
      dc.function_entry = c.decompiler().function_entry();
      out.code_context.decompiler = std::move(dc);
    }
  }
  if (pb.has_selection()) {
    out.selection = ui_range_from_proto(pb.selection());
  }
  if (pb.has_highlight()) {
    out.highlight = ui_range_from_proto(pb.highlight());
  }
  if (pb.has_program()) {
    UiProgramContext pc;
    pc.project_path = pb.program().project_path();
    pc.project_name = pb.program().project_name();
    pc.program_path = pb.program().program_path();
    pc.program_name = pb.program().program_name();
    pc.sha256 = pb.program().sha256();
    pc.has_image_base = pb.program().has_image_base();
    pc.image_base = pb.program().image_base();
    out.program = std::move(pc);
  }
  return StatusOr<UiContextResponse>::FromValue(std::move(out));
}

StatusOr<NavigateUiResponse> HttpClient::NavigateUi(const NavigateUiRequest& spec) {
  libghidra::NavigateUiRequest request;
  request.set_target_kind(spec.target_kind);
  request.set_has_addr(spec.has_addr);
  request.set_addr(spec.addr);
  request.set_address_space(spec.address_space);
  request.set_name(spec.name);
  request.set_view(spec.view);
  request.set_bring_to_front(spec.bring_to_front);
  request.set_has_selection(spec.has_selection);
  request.set_selection_start(spec.selection_start);
  request.set_selection_end(spec.selection_end);
  auto rpc = impl_->call_rpc<libghidra::NavigateUiRequest, libghidra::NavigateUiResponse>(
      "libghidra.UiService/NavigateUi", request);
  if (!rpc.ok()) return StatusOr<NavigateUiResponse>::FromError(std::move(rpc.status));
  NavigateUiResponse out;
  out.navigated = rpc.value->navigated();
  out.resolved_view = rpc.value->resolved_view();
  out.has_addr = rpc.value->has_addr();
  out.resolved_addr = rpc.value->resolved_addr();
  out.diagnostic = rpc.value->diagnostic();
  return StatusOr<NavigateUiResponse>::FromValue(std::move(out));
}

StatusOr<StartAnalysisResponse> HttpClient::StartAnalysis(const std::string& mode) {
  libghidra::StartAnalysisRequest rpc_request;
  rpc_request.set_mode(mode);
  auto rpc = impl_->call_rpc<libghidra::StartAnalysisRequest,
                             libghidra::StartAnalysisResponse>(
      "libghidra.AnalysisService/StartAnalysis",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<StartAnalysisResponse>::FromError(std::move(rpc.status));
  }
  StartAnalysisResponse out;
  out.job = analysis_job_from_proto(rpc.value->job());
  return StatusOr<StartAnalysisResponse>::FromValue(std::move(out));
}

StatusOr<ListAnalysisJobsResponse> HttpClient::ListAnalysisJobs() {
  libghidra::ListAnalysisJobsRequest rpc_request;
  auto rpc = impl_->call_rpc<libghidra::ListAnalysisJobsRequest,
                             libghidra::ListAnalysisJobsResponse>(
      "libghidra.AnalysisService/ListAnalysisJobs",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListAnalysisJobsResponse>::FromError(std::move(rpc.status));
  }
  ListAnalysisJobsResponse out;
  out.jobs.reserve(static_cast<std::size_t>(rpc.value->jobs_size()));
  for (const auto& proto : rpc.value->jobs()) {
    out.jobs.push_back(analysis_job_from_proto(proto));
  }
  return StatusOr<ListAnalysisJobsResponse>::FromValue(std::move(out));
}

StatusOr<CancelAnalysisResponse> HttpClient::CancelAnalysis(std::uint64_t job_id) {
  libghidra::CancelAnalysisRequest rpc_request;
  rpc_request.set_job_id(job_id);
  auto rpc = impl_->call_rpc<libghidra::CancelAnalysisRequest,
                             libghidra::CancelAnalysisResponse>(
      "libghidra.AnalysisService/CancelAnalysis",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<CancelAnalysisResponse>::FromError(std::move(rpc.status));
  }
  CancelAnalysisResponse out;
  out.cancelled = rpc.value->cancelled();
  return StatusOr<CancelAnalysisResponse>::FromValue(out);
}

StatusOr<ClearPerfBenchmarksResponse> HttpClient::ClearPerfBenchmarks() {
  libghidra::ClearPerfBenchmarksRequest rpc_request;
  auto rpc = impl_->call_rpc<libghidra::ClearPerfBenchmarksRequest,
                             libghidra::ClearPerfBenchmarksResponse>(
      "libghidra.SessionService/ClearPerfBenchmarks",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ClearPerfBenchmarksResponse>::FromError(std::move(rpc.status));
  }
  ClearPerfBenchmarksResponse out;
  out.cleared = rpc.value->cleared();
  out.removed_count = rpc.value->removed_count();
  return StatusOr<ClearPerfBenchmarksResponse>::FromValue(out);
}

StatusOr<ReadBytesResponse> HttpClient::ReadBytes(std::uint64_t address, std::uint32_t length) {
  libghidra::ReadBytesRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_length(length);
  auto rpc = impl_->call_rpc<libghidra::ReadBytesRequest, libghidra::ReadBytesResponse>(
      "libghidra.MemoryService/ReadBytes",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ReadBytesResponse>::FromError(std::move(rpc.status));
  }
  ReadBytesResponse out;
  out.data.assign(rpc.value->data().begin(), rpc.value->data().end());
  return StatusOr<ReadBytesResponse>::FromValue(std::move(out));
}

StatusOr<WriteBytesResponse> HttpClient::WriteBytes(std::uint64_t address,
                                                    const std::vector<std::uint8_t>& data) {
  libghidra::WriteBytesRequest rpc_request;
  rpc_request.set_address(address);
  if (!data.empty()) {
    rpc_request.set_data(std::string(reinterpret_cast<const char*>(data.data()), data.size()));
  }
  auto rpc = impl_->call_rpc<libghidra::WriteBytesRequest, libghidra::WriteBytesResponse>(
      "libghidra.MemoryService/WriteBytes",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<WriteBytesResponse>::FromError(std::move(rpc.status));
  }
  WriteBytesResponse out;
  out.bytes_written = rpc.value->bytes_written();
  return StatusOr<WriteBytesResponse>::FromValue(out);
}

StatusOr<PatchBytesBatchResponse> HttpClient::PatchBytesBatch(
    const std::vector<BytePatch>& patches) {
  libghidra::PatchBytesBatchRequest rpc_request;
  for (const auto& patch : patches) {
    auto* proto_patch = rpc_request.add_patches();
    proto_patch->set_address(patch.address);
    if (!patch.data.empty()) {
      proto_patch->set_data(
          std::string(reinterpret_cast<const char*>(patch.data.data()), patch.data.size()));
    }
  }
  auto rpc = impl_->call_rpc<libghidra::PatchBytesBatchRequest,
                             libghidra::PatchBytesBatchResponse>(
      "libghidra.MemoryService/PatchBytesBatch",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<PatchBytesBatchResponse>::FromError(std::move(rpc.status));
  }
  PatchBytesBatchResponse out;
  out.patch_count = rpc.value->patch_count();
  out.bytes_written = rpc.value->bytes_written();
  return StatusOr<PatchBytesBatchResponse>::FromValue(out);
}

StatusOr<ListMemoryBlocksResponse> HttpClient::ListMemoryBlocks(int limit, int offset,
    std::optional<MemoryBlockLookup> lookup) {
  if (lookup) {
    if (lookup->address_space && lookup->address_space->empty())
      return StatusOr<ListMemoryBlocksResponse>::FromError("invalid_argument", "empty address_space");
    auto caps = GetCapabilities();
    if (!caps.ok()) return StatusOr<ListMemoryBlocksResponse>::FromError(std::move(caps.status));
    auto feature = std::find_if(caps.value->begin(), caps.value->end(), [](const Capability& c) {
      return c.id == "memory.block_lookup.v1";
    });
    if (feature == caps.value->end() || feature->status != "ready")
      return StatusOr<ListMemoryBlocksResponse>::FromError(
          feature != caps.value->end() && feature->status == "degraded" ? "not_loaded" : "not_supported",
          "memory.block_lookup.v1 is not ready; filtered reads never fall back to catalog scans");
  }
  libghidra::ListMemoryBlocksRequest rpc_request;
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  if (lookup) {
    rpc_request.set_contains_address(lookup->contains_address);
    if (lookup->address_space) rpc_request.set_address_space(*lookup->address_space);
  }
  auto rpc = impl_->call_rpc<libghidra::ListMemoryBlocksRequest,
                             libghidra::ListMemoryBlocksResponse>(
      "libghidra.MemoryService/ListMemoryBlocks",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListMemoryBlocksResponse>::FromError(std::move(rpc.status));
  }
  ListMemoryBlocksResponse out;
  out.blocks.reserve(static_cast<std::size_t>(rpc.value->blocks_size()));
  for (const auto& row : rpc.value->blocks()) {
    MemoryBlockRecord rec;
    rec.name = row.name();
    rec.start_address = row.start_address();
    rec.end_address = row.end_address();
    rec.size = row.size();
    rec.is_read = row.is_read();
    rec.is_write = row.is_write();
    rec.is_execute = row.is_execute();
    rec.is_volatile = row.is_volatile();
    rec.is_initialized = row.is_initialized();
    rec.source_name = row.source_name();
    rec.comment = row.comment();
    if (row.has_address_space()) rec.address_space = from_proto_address_space(row.address_space());
    out.blocks.push_back(std::move(rec));
  }
  return StatusOr<ListMemoryBlocksResponse>::FromValue(std::move(out));
}

namespace {
void copy_block_record(const libghidra::MemoryBlockRecord& row, MemoryBlockRecord& rec) {
  rec.name = row.name();
  rec.start_address = row.start_address();
  rec.end_address = row.end_address();
  rec.size = row.size();
  rec.is_read = row.is_read();
  rec.is_write = row.is_write();
  rec.is_execute = row.is_execute();
  rec.is_volatile = row.is_volatile();
  rec.is_initialized = row.is_initialized();
  rec.source_name = row.source_name();
  rec.comment = row.comment();
  if (row.has_address_space()) rec.address_space = from_proto_address_space(row.address_space());
}
}  // namespace

StatusOr<CreateMemoryBlockResponse> HttpClient::CreateMemoryBlock(
    const CreateMemoryBlockSpec& spec) {
  libghidra::CreateMemoryBlockRequest rpc_request;
  rpc_request.set_name(spec.name);
  rpc_request.set_start_address(spec.start_address);
  rpc_request.set_size(spec.size);
  rpc_request.set_is_read(spec.is_read);
  rpc_request.set_is_write(spec.is_write);
  rpc_request.set_is_execute(spec.is_execute);
  rpc_request.set_initialized(spec.initialized);
  rpc_request.set_overlay(spec.overlay);
  auto rpc = impl_->call_rpc<libghidra::CreateMemoryBlockRequest,
                             libghidra::CreateMemoryBlockResponse>(
      "libghidra.MemoryService/CreateMemoryBlock", rpc_request);
  if (!rpc.ok()) {
    return StatusOr<CreateMemoryBlockResponse>::FromError(std::move(rpc.status));
  }
  CreateMemoryBlockResponse out;
  out.created = rpc.value->created();
  if (rpc.value->has_block()) {
    copy_block_record(rpc.value->block(), out.block);
  }
  return StatusOr<CreateMemoryBlockResponse>::FromValue(std::move(out));
}

StatusOr<RemoveMemoryBlockResponse> HttpClient::RemoveMemoryBlock(std::uint64_t address) {
  libghidra::RemoveMemoryBlockRequest rpc_request;
  rpc_request.set_address(address);
  auto rpc = impl_->call_rpc<libghidra::RemoveMemoryBlockRequest,
                             libghidra::RemoveMemoryBlockResponse>(
      "libghidra.MemoryService/RemoveMemoryBlock", rpc_request);
  if (!rpc.ok()) {
    return StatusOr<RemoveMemoryBlockResponse>::FromError(std::move(rpc.status));
  }
  RemoveMemoryBlockResponse out;
  out.removed = rpc.value->removed();
  return StatusOr<RemoveMemoryBlockResponse>::FromValue(std::move(out));
}

StatusOr<MoveMemoryBlockResponse> HttpClient::MoveMemoryBlock(
    std::uint64_t address, std::uint64_t new_start_address) {
  libghidra::MoveMemoryBlockRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_new_start_address(new_start_address);
  auto rpc = impl_->call_rpc<libghidra::MoveMemoryBlockRequest,
                             libghidra::MoveMemoryBlockResponse>(
      "libghidra.MemoryService/MoveMemoryBlock", rpc_request);
  if (!rpc.ok()) {
    return StatusOr<MoveMemoryBlockResponse>::FromError(std::move(rpc.status));
  }
  MoveMemoryBlockResponse out;
  out.moved = rpc.value->moved();
  if (rpc.value->has_block()) {
    copy_block_record(rpc.value->block(), out.block);
  }
  return StatusOr<MoveMemoryBlockResponse>::FromValue(std::move(out));
}

StatusOr<SetMemoryBlockAttributesResponse> HttpClient::SetMemoryBlockAttributes(
    const SetMemoryBlockAttributesSpec& spec) {
  libghidra::SetMemoryBlockAttributesRequest rpc_request;
  rpc_request.set_address(spec.address);
  // Only set what the caller asked for: the proto fields carry explicit presence, and
  // setting one unconditionally would clobber that attribute on the host.
  if (spec.name.has_value()) {
    rpc_request.set_name(*spec.name);
  }
  if (spec.is_read.has_value()) {
    rpc_request.set_is_read(*spec.is_read);
  }
  if (spec.is_write.has_value()) {
    rpc_request.set_is_write(*spec.is_write);
  }
  if (spec.is_execute.has_value()) {
    rpc_request.set_is_execute(*spec.is_execute);
  }
  if (spec.end_address.has_value()) {
    rpc_request.set_end_address(*spec.end_address);
  }
  auto rpc = impl_->call_rpc<libghidra::SetMemoryBlockAttributesRequest,
                             libghidra::SetMemoryBlockAttributesResponse>(
      "libghidra.MemoryService/SetMemoryBlockAttributes", rpc_request);
  if (!rpc.ok()) {
    return StatusOr<SetMemoryBlockAttributesResponse>::FromError(std::move(rpc.status));
  }
  SetMemoryBlockAttributesResponse out;
  out.updated = rpc.value->updated();
  if (rpc.value->has_block()) {
    copy_block_record(rpc.value->block(), out.block);
  }
  return StatusOr<SetMemoryBlockAttributesResponse>::FromValue(std::move(out));
}

StatusOr<GetFunctionResponse> HttpClient::GetFunction(std::uint64_t address) {
  libghidra::GetFunctionRequest rpc_request;
  rpc_request.set_address(address);
  auto rpc = impl_->call_rpc<libghidra::GetFunctionRequest, libghidra::GetFunctionResponse>(
      "libghidra.FunctionsService/GetFunction",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<GetFunctionResponse>::FromError(std::move(rpc.status));
  }
  GetFunctionResponse out;
  if (rpc.value->has_function()) {
    auto mapped = from_proto_function_record(rpc.value->function());
    const bool looks_default =
        mapped.entry_address == 0 &&
        mapped.name.empty() &&
        mapped.start_address == 0 &&
        mapped.end_address == 0 &&
        mapped.size == 0 &&
        mapped.namespace_name.empty() &&
        mapped.prototype.empty() &&
        !mapped.is_thunk &&
        mapped.parameter_count == 0;
    if (!looks_default) {
      out.function = std::move(mapped);
    }
  }
  return StatusOr<GetFunctionResponse>::FromValue(std::move(out));
}

StatusOr<ListFunctionsResponse> HttpClient::ListFunctions(std::uint64_t range_start,
                                                          std::uint64_t range_end,
                                                          int limit,
                                                          int offset) {
  libghidra::ListFunctionsRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListFunctionsRequest, libghidra::ListFunctionsResponse>(
      "libghidra.FunctionsService/ListFunctions",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListFunctionsResponse>::FromError(std::move(rpc.status));
  }
  ListFunctionsResponse out;
  out.functions.reserve(static_cast<std::size_t>(rpc.value->functions_size()));
  for (const auto& row : rpc.value->functions()) {
    out.functions.push_back(from_proto_function_record(row));
  }
  return StatusOr<ListFunctionsResponse>::FromValue(std::move(out));
}

StatusOr<ListFunctionsResponse> HttpClient::ListLeafFunctions(std::uint64_t range_start,
                                                              std::uint64_t range_end,
                                                              int limit,
                                                              int offset) {
  libghidra::ListFunctionsRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListFunctionsRequest, libghidra::ListFunctionsResponse>(
      "libghidra.FunctionsService/ListLeafFunctions",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListFunctionsResponse>::FromError(std::move(rpc.status));
  }
  ListFunctionsResponse out;
  out.functions.reserve(static_cast<std::size_t>(rpc.value->functions_size()));
  for (const auto& row : rpc.value->functions()) {
    out.functions.push_back(from_proto_function_record(row));
  }
  return StatusOr<ListFunctionsResponse>::FromValue(std::move(out));
}

StatusOr<CreateFunctionResponse> HttpClient::CreateFunction(
    std::uint64_t address, const std::optional<std::string>& name) {
  libghidra::CreateFunctionRequest rpc_request;
  rpc_request.set_address(address);
  if (name) {
    rpc_request.set_name(*name);
  }
  auto rpc = impl_->call_rpc<libghidra::CreateFunctionRequest,
                             libghidra::CreateFunctionResponse>(
      "libghidra.FunctionsService/CreateFunction",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<CreateFunctionResponse>::FromError(std::move(rpc.status));
  }
  CreateFunctionResponse out;
  out.created = rpc.value->created();
  if (rpc.value->has_function()) {
    out.function = from_proto_function_record(rpc.value->function());
  }
  return StatusOr<CreateFunctionResponse>::FromValue(std::move(out));
}

StatusOr<RenameFunctionResponse> HttpClient::RenameFunction(std::uint64_t address,
                                                            const std::string& new_name,
    const std::optional<ExpectedProgramContext>& expected_context) {
  libghidra::RenameFunctionRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_new_name(new_name);
  if (expected_context) {
    auto* context = rpc_request.mutable_expected_context();
    context->set_binding_id(expected_context->binding_id);
    if (expected_context->modification_number)
      context->set_modification_number(*expected_context->modification_number);
  }
  auto rpc = impl_->call_rpc<libghidra::RenameFunctionRequest,
                             libghidra::RenameFunctionResponse>(
      "libghidra.FunctionsService/RenameFunction",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<RenameFunctionResponse>::FromError(std::move(rpc.status));
  }
  RenameFunctionResponse out;
  out.renamed = rpc.value->renamed();
  out.name = rpc.value->name();
  if (rpc.value->has_receipt()) {
    const auto& row = rpc.value->receipt();
    FunctionMutationReceipt receipt;
    receipt.effect_context.binding_id = row.effect_context().binding_id();
    if (row.effect_context().has_modification_number())
      receipt.effect_context.modification_number = row.effect_context().modification_number();
    receipt.subject_symbol_id = row.subject_symbol_id();
    receipt.entry_address = row.entry_address();
    receipt.address_space_name = row.address_space_name();
    out.receipt = std::move(receipt);
  }
  return StatusOr<RenameFunctionResponse>::FromValue(std::move(out));
}

StatusOr<FunctionFactsReport> HttpClient::GetFunctionFacts(const GetFunctionFactsRequest& request) {
  auto encoded=annotation_wire::request(request);
  if(!encoded.ok())return StatusOr<FunctionFactsReport>::FromError(std::move(encoded.status));
  auto caps=GetCapabilities();
  if(!caps.ok())return StatusOr<FunctionFactsReport>::FromError(std::move(caps.status));
  const Capability* found=nullptr;
  for(const auto& cap:*caps.value)if(cap.id==kFunctionFactsCapability) {
    if(found)return StatusOr<FunctionFactsReport>::FromError(error_codes::kNotSupported,"ambiguous annotation capability");
    found=&cap;
  }
  if(found && found->status=="degraded")return StatusOr<FunctionFactsReport>::FromError(error_codes::kAccessConflict,"annotation profile temporarily unqualified");
  if(!found || found->status!="ready")return StatusOr<FunctionFactsReport>::FromError(error_codes::kNotSupported,"positive annotation capability required");
  auto rpc=impl_->call_rpc<libghidra::GetFunctionFactsRequest,libghidra::FunctionFactsReport>("libghidra.FunctionsService/GetFunctionFacts",*encoded.value);
  if(!rpc.ok())return StatusOr<FunctionFactsReport>::FromError(std::move(rpc.status));
  auto decoded=annotation_wire::report(*rpc.value);
  if(!decoded.ok())return decoded;
  auto status=annotation_wire::valid(*decoded.value,request);
  if(!status.ok())return StatusOr<FunctionFactsReport>::FromError(std::move(status));
  return decoded;
}

StatusOr<NoReturnMutationReport> HttpClient::SetFunctionNoReturn(const SetFunctionNoReturnRequest& request) {
  auto encoded=annotation_wire::request(request);
  if(!encoded.ok())return StatusOr<NoReturnMutationReport>::FromError(std::move(encoded.status));
  auto caps=GetCapabilities();
  if(!caps.ok())return StatusOr<NoReturnMutationReport>::FromError(std::move(caps.status));
  const Capability* found=nullptr;
  for(const auto& cap:*caps.value)if(cap.id==kFunctionNoReturnCapability) {
    if(found)return StatusOr<NoReturnMutationReport>::FromError(error_codes::kNotSupported,"ambiguous annotation capability");
    found=&cap;
  }
  if(found && found->status=="degraded")return StatusOr<NoReturnMutationReport>::FromError(error_codes::kAccessConflict,"annotation profile temporarily unqualified");
  if(!found || found->status!="ready")return StatusOr<NoReturnMutationReport>::FromError(error_codes::kNotSupported,"positive annotation capability required");
  auto rpc=impl_->call_rpc<libghidra::SetFunctionNoReturnRequest,libghidra::NoReturnMutationReport>("libghidra.FunctionsService/SetFunctionNoReturn",*encoded.value);
  if(!rpc.ok())return StatusOr<NoReturnMutationReport>::FromError(std::move(rpc.status));
  auto decoded=annotation_wire::report(*rpc.value);
  if(!decoded.ok())return decoded;
  auto status=annotation_wire::valid(*decoded.value,&request);
  if(!status.ok())return StatusOr<NoReturnMutationReport>::FromError(std::move(status));
  return decoded;
}

StatusOr<FunctionDeletionReport> HttpClient::DeleteFunctionDefinition(
    const DeleteFunctionDefinitionRequest& request) {
  auto encoded = deletion_wire::request(request);
  if (!encoded.ok()) return StatusOr<FunctionDeletionReport>::FromError(std::move(encoded.status));
  auto capabilities = GetCapabilities();
  if (!capabilities.ok()) return StatusOr<FunctionDeletionReport>::FromError(std::move(capabilities.status));
  const Capability* feature = nullptr;
  for (const auto& cap : *capabilities.value) {
    if (cap.id != kSingleFunctionDeletionCapability) continue;
    if (feature) return StatusOr<FunctionDeletionReport>::FromError(error_codes::kNotSupported,
        "ambiguous single-deletion capability");
    feature = &cap;
  }
  if (feature && feature->status == "degraded") {
    auto current = GetRevision();
    if (!current.ok()) return StatusOr<FunctionDeletionReport>::FromError(std::move(current.status));
    return StatusOr<FunctionDeletionReport>::FromError(error_codes::kAccessConflict,
        "deletion profile is temporarily unqualified");
  }
  if (!feature || feature->status != "ready")
    return StatusOr<FunctionDeletionReport>::FromError(error_codes::kNotSupported,
        "positive single-deletion capability is required");
  auto rpc = impl_->call_rpc<libghidra::DeleteFunctionDefinitionRequest, libghidra::FunctionDeletionReport>(
      "libghidra.FunctionsService/DeleteFunctionDefinition", *encoded.value);
  if (!rpc.ok()) return StatusOr<FunctionDeletionReport>::FromError(std::move(rpc.status));
  auto decoded = deletion_wire::report(*rpc.value);
  if (!decoded.ok()) return decoded;
  auto valid = deletion_wire::validate_success(*decoded.value, &request);
  if (!valid.ok()) return StatusOr<FunctionDeletionReport>::FromError(std::move(valid));
  return decoded;
}

StatusOr<ListBasicBlocksResponse> HttpClient::ListBasicBlocks(std::uint64_t range_start,
                                                              std::uint64_t range_end,
                                                              int limit,
                                                              int offset) {
  libghidra::ListBasicBlocksRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListBasicBlocksRequest,
                             libghidra::ListBasicBlocksResponse>(
      "libghidra.FunctionsService/ListBasicBlocks",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListBasicBlocksResponse>::FromError(std::move(rpc.status));
  }
  ListBasicBlocksResponse out;
  out.blocks.reserve(static_cast<std::size_t>(rpc.value->blocks_size()));
  for (const auto& row : rpc.value->blocks()) {
    BasicBlockRecord rec;
    rec.function_entry = row.function_entry();
    rec.start_address = row.start_address();
    rec.end_address = row.end_address();
    rec.in_degree = row.in_degree();
    rec.out_degree = row.out_degree();
    out.blocks.push_back(std::move(rec));
  }
  return StatusOr<ListBasicBlocksResponse>::FromValue(std::move(out));
}

StatusOr<ListCFGEdgesResponse> HttpClient::ListCFGEdges(std::uint64_t range_start,
                                                        std::uint64_t range_end,
                                                        int limit,
                                                        int offset) {
  libghidra::ListCFGEdgesRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListCFGEdgesRequest,
                             libghidra::ListCFGEdgesResponse>(
      "libghidra.FunctionsService/ListCFGEdges",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListCFGEdgesResponse>::FromError(std::move(rpc.status));
  }
  ListCFGEdgesResponse out;
  out.edges.reserve(static_cast<std::size_t>(rpc.value->edges_size()));
  for (const auto& row : rpc.value->edges()) {
    CFGEdgeRecord rec;
    rec.function_entry = row.function_entry();
    rec.src_block_start = row.src_block_start();
    rec.dst_block_start = row.dst_block_start();
    rec.edge_kind = row.edge_kind();
    out.edges.push_back(std::move(rec));
  }
  return StatusOr<ListCFGEdgesResponse>::FromValue(std::move(out));
}

StatusOr<ListSwitchTablesResponse> HttpClient::ListSwitchTables(std::uint64_t range_start,
                                                                std::uint64_t range_end,
                                                                int limit,
                                                                int offset) {
  libghidra::ListSwitchTablesRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListSwitchTablesRequest,
                             libghidra::ListSwitchTablesResponse>(
      "libghidra.FunctionsService/ListSwitchTables",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListSwitchTablesResponse>::FromError(std::move(rpc.status));
  }
  ListSwitchTablesResponse out;
  out.switch_tables.reserve(static_cast<std::size_t>(rpc.value->switch_tables_size()));
  for (const auto& row : rpc.value->switch_tables()) {
    SwitchTableRecord rec;
    rec.function_entry = row.function_entry();
    rec.switch_address = row.switch_address();
    rec.case_count = row.case_count();
    rec.default_address = row.default_address();
    rec.cases.reserve(static_cast<std::size_t>(row.cases_size()));
    for (const auto& c : row.cases()) {
      SwitchCaseRecord cr;
      cr.value = c.value();
      cr.target_address = c.target_address();
      rec.cases.push_back(std::move(cr));
    }
    out.switch_tables.push_back(std::move(rec));
  }
  return StatusOr<ListSwitchTablesResponse>::FromValue(std::move(out));
}

StatusOr<ListDominatorsResponse> HttpClient::ListDominators(std::uint64_t range_start,
                                                            std::uint64_t range_end,
                                                            int limit,
                                                            int offset) {
  libghidra::ListDominatorsRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListDominatorsRequest,
                             libghidra::ListDominatorsResponse>(
      "libghidra.FunctionsService/ListDominators",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListDominatorsResponse>::FromError(std::move(rpc.status));
  }
  ListDominatorsResponse out;
  out.dominators.reserve(static_cast<std::size_t>(rpc.value->dominators_size()));
  for (const auto& row : rpc.value->dominators()) {
    DominatorRecord rec;
    rec.function_entry = row.function_entry();
    rec.block_address = row.block_address();
    rec.idom_address = row.idom_address();
    rec.depth = row.depth();
    rec.is_entry = row.is_entry();
    out.dominators.push_back(std::move(rec));
  }
  return StatusOr<ListDominatorsResponse>::FromValue(std::move(out));
}

StatusOr<ListPostDominatorsResponse> HttpClient::ListPostDominators(std::uint64_t range_start,
                                                                    std::uint64_t range_end,
                                                                    int limit,
                                                                    int offset) {
  libghidra::ListPostDominatorsRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListPostDominatorsRequest,
                             libghidra::ListPostDominatorsResponse>(
      "libghidra.FunctionsService/ListPostDominators",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListPostDominatorsResponse>::FromError(std::move(rpc.status));
  }
  ListPostDominatorsResponse out;
  out.post_dominators.reserve(static_cast<std::size_t>(rpc.value->post_dominators_size()));
  for (const auto& row : rpc.value->post_dominators()) {
    PostDominatorRecord rec;
    rec.function_entry = row.function_entry();
    rec.block_address = row.block_address();
    rec.ipdom_address = row.ipdom_address();
    rec.depth = row.depth();
    rec.is_exit = row.is_exit();
    out.post_dominators.push_back(std::move(rec));
  }
  return StatusOr<ListPostDominatorsResponse>::FromValue(std::move(out));
}

StatusOr<ListLoopsResponse> HttpClient::ListLoops(std::uint64_t range_start,
                                                  std::uint64_t range_end,
                                                  int limit,
                                                  int offset) {
  libghidra::ListLoopsRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListLoopsRequest,
                             libghidra::ListLoopsResponse>(
      "libghidra.FunctionsService/ListLoops",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListLoopsResponse>::FromError(std::move(rpc.status));
  }
  ListLoopsResponse out;
  out.loops.reserve(static_cast<std::size_t>(rpc.value->loops_size()));
  for (const auto& row : rpc.value->loops()) {
    LoopRecord rec;
    rec.function_entry = row.function_entry();
    rec.header_address = row.header_address();
    rec.back_edge_source = row.back_edge_source();
    rec.loop_kind = row.loop_kind();
    rec.block_count = row.block_count();
    rec.depth = row.depth();
    out.loops.push_back(std::move(rec));
  }
  return StatusOr<ListLoopsResponse>::FromValue(std::move(out));
}

StatusOr<ListFunctionFramesResponse> HttpClient::ListFunctionFrames(std::uint64_t range_start,
                                                                    std::uint64_t range_end,
                                                                    int limit,
                                                                    int offset) {
  libghidra::ListFunctionFramesRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListFunctionFramesRequest,
                             libghidra::ListFunctionFramesResponse>(
      "libghidra.FunctionsService/ListFunctionFrames",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListFunctionFramesResponse>::FromError(std::move(rpc.status));
  }
  ListFunctionFramesResponse out;
  out.frames.reserve(static_cast<std::size_t>(rpc.value->frames_size()));
  for (const auto& row : rpc.value->frames()) {
    FunctionFrameRecord rec;
    rec.function_entry = row.function_entry();
    rec.frame_size = row.frame_size();
    rec.local_size = row.local_size();
    rec.parameter_size = row.parameter_size();
    rec.parameter_offset = row.parameter_offset();
    rec.return_address_offset = row.return_address_offset();
    rec.grows_negative = row.grows_negative();
    rec.stack_pointer_register = row.stack_pointer_register();
    rec.stack_variables.reserve(static_cast<std::size_t>(row.stack_variables_size()));
    for (const auto& v : row.stack_variables()) {
      StackVariableRecord vr;
      vr.var_id = v.var_id();
      vr.name = v.name();
      vr.data_type = v.data_type();
      vr.stack_offset = v.stack_offset();
      vr.size = v.size();
      vr.is_parameter = v.is_parameter();
      vr.first_use_offset = v.first_use_offset();
      vr.source_type = v.source_type();
      rec.stack_variables.push_back(std::move(vr));
    }
    out.frames.push_back(std::move(rec));
  }
  return StatusOr<ListFunctionFramesResponse>::FromValue(std::move(out));
}

// -- Function tags --------------------------------------------------------

StatusOr<ListFunctionTagsResponse> HttpClient::ListFunctionTags() {
  libghidra::ListFunctionTagsRequest rpc_request;
  auto rpc = impl_->call_rpc<libghidra::ListFunctionTagsRequest,
                             libghidra::ListFunctionTagsResponse>(
      "libghidra.FunctionsService/ListFunctionTags", rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListFunctionTagsResponse>::FromError(std::move(rpc.status));
  }
  ListFunctionTagsResponse out;
  out.tags.reserve(static_cast<std::size_t>(rpc.value->tags_size()));
  for (const auto& row : rpc.value->tags()) {
    FunctionTagRecord rec;
    rec.name = row.name();
    rec.comment = row.comment();
    out.tags.push_back(std::move(rec));
  }
  return StatusOr<ListFunctionTagsResponse>::FromValue(std::move(out));
}

StatusOr<CreateFunctionTagResponse> HttpClient::CreateFunctionTag(
    const std::string& name, const std::string& comment) {
  libghidra::CreateFunctionTagRequest rpc_request;
  rpc_request.set_name(name);
  rpc_request.set_comment(comment);
  auto rpc = impl_->call_rpc<libghidra::CreateFunctionTagRequest,
                             libghidra::CreateFunctionTagResponse>(
      "libghidra.FunctionsService/CreateFunctionTag", rpc_request);
  if (!rpc.ok()) {
    return StatusOr<CreateFunctionTagResponse>::FromError(std::move(rpc.status));
  }
  CreateFunctionTagResponse out;
  out.created = rpc.value->created();
  return StatusOr<CreateFunctionTagResponse>::FromValue(out);
}

StatusOr<DeleteFunctionTagResponse> HttpClient::DeleteFunctionTag(const std::string& name) {
  libghidra::DeleteFunctionTagRequest rpc_request;
  rpc_request.set_name(name);
  auto rpc = impl_->call_rpc<libghidra::DeleteFunctionTagRequest,
                             libghidra::DeleteFunctionTagResponse>(
      "libghidra.FunctionsService/DeleteFunctionTag", rpc_request);
  if (!rpc.ok()) {
    return StatusOr<DeleteFunctionTagResponse>::FromError(std::move(rpc.status));
  }
  DeleteFunctionTagResponse out;
  out.deleted = rpc.value->deleted();
  return StatusOr<DeleteFunctionTagResponse>::FromValue(out);
}

StatusOr<ListFunctionTagMappingsResponse> HttpClient::ListFunctionTagMappings(
    std::uint64_t function_entry) {
  libghidra::ListFunctionTagMappingsRequest rpc_request;
  rpc_request.set_function_entry(function_entry);
  auto rpc = impl_->call_rpc<libghidra::ListFunctionTagMappingsRequest,
                             libghidra::ListFunctionTagMappingsResponse>(
      "libghidra.FunctionsService/ListFunctionTagMappings", rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListFunctionTagMappingsResponse>::FromError(std::move(rpc.status));
  }
  ListFunctionTagMappingsResponse out;
  out.mappings.reserve(static_cast<std::size_t>(rpc.value->mappings_size()));
  for (const auto& row : rpc.value->mappings()) {
    FunctionTagMappingRecord rec;
    rec.function_entry = row.function_entry();
    rec.tag_name = row.tag_name();
    out.mappings.push_back(std::move(rec));
  }
  return StatusOr<ListFunctionTagMappingsResponse>::FromValue(std::move(out));
}

StatusOr<TagFunctionResponse> HttpClient::TagFunction(std::uint64_t function_entry,
                                                       const std::string& tag_name) {
  libghidra::TagFunctionRequest rpc_request;
  rpc_request.set_function_entry(function_entry);
  rpc_request.set_tag_name(tag_name);
  auto rpc = impl_->call_rpc<libghidra::TagFunctionRequest,
                             libghidra::TagFunctionResponse>(
      "libghidra.FunctionsService/TagFunction", rpc_request);
  if (!rpc.ok()) {
    return StatusOr<TagFunctionResponse>::FromError(std::move(rpc.status));
  }
  TagFunctionResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<TagFunctionResponse>::FromValue(out);
}

StatusOr<UntagFunctionResponse> HttpClient::UntagFunction(std::uint64_t function_entry,
                                                           const std::string& tag_name) {
  libghidra::UntagFunctionRequest rpc_request;
  rpc_request.set_function_entry(function_entry);
  rpc_request.set_tag_name(tag_name);
  auto rpc = impl_->call_rpc<libghidra::UntagFunctionRequest,
                             libghidra::UntagFunctionResponse>(
      "libghidra.FunctionsService/UntagFunction", rpc_request);
  if (!rpc.ok()) {
    return StatusOr<UntagFunctionResponse>::FromError(std::move(rpc.status));
  }
  UntagFunctionResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<UntagFunctionResponse>::FromValue(out);
}

StatusOr<GetSymbolResponse> HttpClient::GetSymbol(std::uint64_t address) {
  libghidra::GetSymbolRequest rpc_request;
  rpc_request.set_address(address);
  auto rpc = impl_->call_rpc<libghidra::GetSymbolRequest, libghidra::GetSymbolResponse>(
      "libghidra.SymbolsService/GetSymbol",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<GetSymbolResponse>::FromError(std::move(rpc.status));
  }
  GetSymbolResponse out;
  if (rpc.value->has_symbol()) {
    out.symbol = from_proto_symbol_record(rpc.value->symbol());
  }
  return StatusOr<GetSymbolResponse>::FromValue(std::move(out));
}

StatusOr<ListSymbolsResponse> HttpClient::ListSymbols(std::uint64_t range_start,
                                                      std::uint64_t range_end,
                                                      int limit,
                                                      int offset) {
  libghidra::ListSymbolsRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListSymbolsRequest, libghidra::ListSymbolsResponse>(
      "libghidra.SymbolsService/ListSymbols",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListSymbolsResponse>::FromError(std::move(rpc.status));
  }
  ListSymbolsResponse out;
  out.symbols.reserve(static_cast<std::size_t>(rpc.value->symbols_size()));
  for (const auto& row : rpc.value->symbols()) {
    out.symbols.push_back(from_proto_symbol_record(row));
  }
  return StatusOr<ListSymbolsResponse>::FromValue(std::move(out));
}

StatusOr<CreateLabelResponse> HttpClient::CreateLabel(std::uint64_t address,
                                                      const std::string& name) {
  libghidra::CreateLabelRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_name(name);
  auto rpc = impl_->call_rpc<libghidra::CreateLabelRequest, libghidra::CreateLabelResponse>(
      "libghidra.SymbolsService/CreateLabel",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<CreateLabelResponse>::FromError(std::move(rpc.status));
  }
  CreateLabelResponse out;
  out.created = rpc.value->created();
  if (rpc.value->has_symbol()) {
    out.symbol = from_proto_symbol_record(rpc.value->symbol());
  }
  return StatusOr<CreateLabelResponse>::FromValue(std::move(out));
}

StatusOr<RenameSymbolResponse> HttpClient::RenameSymbol(
    std::uint64_t address, const std::string& new_name,
    const std::optional<std::string>& old_name) {
  libghidra::RenameSymbolRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_new_name(new_name);
  if (old_name) {
    rpc_request.set_old_name(*old_name);
  }
  auto rpc = impl_->call_rpc<libghidra::RenameSymbolRequest, libghidra::RenameSymbolResponse>(
      "libghidra.SymbolsService/RenameSymbol",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<RenameSymbolResponse>::FromError(std::move(rpc.status));
  }
  RenameSymbolResponse out;
  out.renamed = rpc.value->renamed();
  out.name = rpc.value->name();
  return StatusOr<RenameSymbolResponse>::FromValue(std::move(out));
}

StatusOr<DeleteSymbolResponse> HttpClient::DeleteSymbol(std::uint64_t address,
                                                        const std::string& name_filter) {
  libghidra::DeleteSymbolRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_name(name_filter);
  auto rpc = impl_->call_rpc<libghidra::DeleteSymbolRequest, libghidra::DeleteSymbolResponse>(
      "libghidra.SymbolsService/DeleteSymbol",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<DeleteSymbolResponse>::FromError(std::move(rpc.status));
  }
  DeleteSymbolResponse out;
  out.deleted = rpc.value->deleted();
  out.deleted_count = rpc.value->deleted_count();
  return StatusOr<DeleteSymbolResponse>::FromValue(std::move(out));
}

StatusOr<ListXrefsResponse> HttpClient::ListXrefs(std::uint64_t range_start,
                                                  std::uint64_t range_end,
                                                  int limit,
                                                  int offset) {
  libghidra::ListXrefsRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListXrefsRequest, libghidra::ListXrefsResponse>(
      "libghidra.XrefsService/ListXrefs",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListXrefsResponse>::FromError(std::move(rpc.status));
  }
  ListXrefsResponse out;
  out.xrefs.reserve(static_cast<std::size_t>(rpc.value->xrefs_size()));
  for (const auto& row : rpc.value->xrefs()) {
    out.xrefs.push_back(from_proto_xref_record(row));
  }
  return StatusOr<ListXrefsResponse>::FromValue(std::move(out));
}

StatusOr<ListXrefsResponse> HttpClient::ListXrefsTo(std::uint64_t to_address,
                                                    int limit,
                                                    int offset) {
  libghidra::ListXrefsRequest rpc_request;
  rpc_request.set_exact_to_address(true);
  rpc_request.set_to_address(to_address);
  rpc_request.mutable_page()->set_limit(
      limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(
      offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListXrefsRequest, libghidra::ListXrefsResponse>(
      "libghidra.XrefsService/ListXrefs",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListXrefsResponse>::FromError(std::move(rpc.status));
  }
  ListXrefsResponse out;
  out.xrefs.reserve(static_cast<std::size_t>(rpc.value->xrefs_size()));
  for (const auto& row : rpc.value->xrefs()) {
    out.xrefs.push_back(from_proto_xref_record(row));
  }
  return StatusOr<ListXrefsResponse>::FromValue(std::move(out));
}

StatusOr<ListXrefsResponse> HttpClient::ListXrefsToExternal(std::uint64_t external_address,
                                                            int limit,
                                                            int offset) {
  libghidra::ListXrefsRequest rpc_request;
  rpc_request.set_exact_to_address(true);
  rpc_request.set_to_address(external_address);
  rpc_request.set_to_external(true);
  rpc_request.mutable_page()->set_limit(
      limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(
      offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListXrefsRequest, libghidra::ListXrefsResponse>(
      "libghidra.XrefsService/ListXrefs",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListXrefsResponse>::FromError(std::move(rpc.status));
  }
  ListXrefsResponse out;
  out.xrefs.reserve(static_cast<std::size_t>(rpc.value->xrefs_size()));
  for (const auto& row : rpc.value->xrefs()) {
    out.xrefs.push_back(from_proto_xref_record(row));
  }
  return StatusOr<ListXrefsResponse>::FromValue(std::move(out));
}

StatusOr<ListXrefsResponse> HttpClient::ListXrefsFromFunction(
    std::uint64_t function_address,
    int limit,
    int offset) {
  libghidra::ListXrefsRequest rpc_request;
  rpc_request.set_exact_from_function(true);
  rpc_request.set_function_address(function_address);
  rpc_request.mutable_page()->set_limit(
      limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(
      offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListXrefsRequest, libghidra::ListXrefsResponse>(
      "libghidra.XrefsService/ListXrefs",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListXrefsResponse>::FromError(std::move(rpc.status));
  }
  ListXrefsResponse out;
  out.xrefs.reserve(static_cast<std::size_t>(rpc.value->xrefs_size()));
  for (const auto& row : rpc.value->xrefs()) {
    out.xrefs.push_back(from_proto_xref_record(row));
  }
  return StatusOr<ListXrefsResponse>::FromValue(std::move(out));
}

StatusOr<ListXrefsResponse> HttpClient::ListXrefsToFunction(
    std::uint64_t function_address,
    int limit,
    int offset) {
  libghidra::ListXrefsRequest rpc_request;
  rpc_request.set_exact_to_function(true);
  rpc_request.set_to_function_address(function_address);
  rpc_request.mutable_page()->set_limit(
      limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(
      offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListXrefsRequest, libghidra::ListXrefsResponse>(
      "libghidra.XrefsService/ListXrefs",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListXrefsResponse>::FromError(std::move(rpc.status));
  }
  ListXrefsResponse out;
  out.xrefs.reserve(static_cast<std::size_t>(rpc.value->xrefs_size()));
  for (const auto& row : rpc.value->xrefs()) {
    out.xrefs.push_back(from_proto_xref_record(row));
  }
  return StatusOr<ListXrefsResponse>::FromValue(std::move(out));
}

StatusOr<GetTypeResponse> HttpClient::GetType(const std::string& path_value) {
  libghidra::GetTypeRequest rpc_request;
  rpc_request.set_path(path_value);
  auto rpc = impl_->call_rpc<libghidra::GetTypeRequest, libghidra::GetTypeResponse>(
      "libghidra.TypesService/GetType",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<GetTypeResponse>::FromError(std::move(rpc.status));
  }
  GetTypeResponse out;
  if (rpc.value->has_type()) {
    out.type = from_proto_type_record(rpc.value->type());
  }
  return StatusOr<GetTypeResponse>::FromValue(std::move(out));
}

StatusOr<ListTypesResponse> HttpClient::ListTypes(const std::string& query,
                                                  int limit,
                                                  int offset) {
  libghidra::ListTypesRequest rpc_request;
  rpc_request.set_query(query);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListTypesRequest, libghidra::ListTypesResponse>(
      "libghidra.TypesService/ListTypes",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListTypesResponse>::FromError(std::move(rpc.status));
  }
  ListTypesResponse out;
  out.types.reserve(static_cast<std::size_t>(rpc.value->types_size()));
  for (const auto& row : rpc.value->types()) {
    out.types.push_back(from_proto_type_record(row));
  }
  return StatusOr<ListTypesResponse>::FromValue(std::move(out));
}

StatusOr<ListTypeAliasesResponse> HttpClient::ListTypeAliases(const std::string& query,
                                                              int limit,
                                                              int offset) {
  libghidra::ListTypeAliasesRequest rpc_request;
  rpc_request.set_query(query);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc =
      impl_->call_rpc<libghidra::ListTypeAliasesRequest, libghidra::ListTypeAliasesResponse>(
          "libghidra.TypesService/ListTypeAliases",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListTypeAliasesResponse>::FromError(std::move(rpc.status));
  }
  ListTypeAliasesResponse out;
  out.aliases.reserve(static_cast<std::size_t>(rpc.value->aliases_size()));
  for (const auto& row : rpc.value->aliases()) {
    out.aliases.push_back(from_proto_type_alias_record(row));
  }
  return StatusOr<ListTypeAliasesResponse>::FromValue(std::move(out));
}

StatusOr<ListTypeUnionsResponse> HttpClient::ListTypeUnions(const std::string& query,
                                                            int limit,
                                                            int offset) {
  libghidra::ListTypeUnionsRequest rpc_request;
  rpc_request.set_query(query);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc =
      impl_->call_rpc<libghidra::ListTypeUnionsRequest, libghidra::ListTypeUnionsResponse>(
          "libghidra.TypesService/ListTypeUnions",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListTypeUnionsResponse>::FromError(std::move(rpc.status));
  }
  ListTypeUnionsResponse out;
  out.unions.reserve(static_cast<std::size_t>(rpc.value->unions_size()));
  for (const auto& row : rpc.value->unions()) {
    out.unions.push_back(from_proto_type_union_record(row));
  }
  return StatusOr<ListTypeUnionsResponse>::FromValue(std::move(out));
}

StatusOr<ListTypeEnumsResponse> HttpClient::ListTypeEnums(const std::string& query,
                                                          int limit,
                                                          int offset) {
  libghidra::ListTypeEnumsRequest rpc_request;
  rpc_request.set_query(query);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc =
      impl_->call_rpc<libghidra::ListTypeEnumsRequest, libghidra::ListTypeEnumsResponse>(
          "libghidra.TypesService/ListTypeEnums",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListTypeEnumsResponse>::FromError(std::move(rpc.status));
  }
  ListTypeEnumsResponse out;
  out.enums.reserve(static_cast<std::size_t>(rpc.value->enums_size()));
  for (const auto& row : rpc.value->enums()) {
    out.enums.push_back(from_proto_type_enum_record(row));
  }
  return StatusOr<ListTypeEnumsResponse>::FromValue(std::move(out));
}

StatusOr<ListTypeEnumMembersResponse> HttpClient::ListTypeEnumMembers(
    const std::string& type_id_or_path,
    int limit,
    int offset) {
  libghidra::ListTypeEnumMembersRequest rpc_request;
  rpc_request.set_type(type_id_or_path);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_
                 ->call_rpc<libghidra::ListTypeEnumMembersRequest,
                            libghidra::ListTypeEnumMembersResponse>(
                     "libghidra.TypesService/ListTypeEnumMembers",
                     rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListTypeEnumMembersResponse>::FromError(std::move(rpc.status));
  }
  ListTypeEnumMembersResponse out;
  out.members.reserve(static_cast<std::size_t>(rpc.value->members_size()));
  for (const auto& row : rpc.value->members()) {
    out.members.push_back(from_proto_type_enum_member_record(row));
  }
  return StatusOr<ListTypeEnumMembersResponse>::FromValue(std::move(out));
}

StatusOr<ListTypeMembersResponse> HttpClient::ListTypeMembers(const std::string& type_id_or_path,
                                                              int limit,
                                                              int offset) {
  libghidra::ListTypeMembersRequest rpc_request;
  rpc_request.set_type(type_id_or_path);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc =
      impl_->call_rpc<libghidra::ListTypeMembersRequest, libghidra::ListTypeMembersResponse>(
          "libghidra.TypesService/ListTypeMembers",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListTypeMembersResponse>::FromError(std::move(rpc.status));
  }
  ListTypeMembersResponse out;
  out.members.reserve(static_cast<std::size_t>(rpc.value->members_size()));
  for (const auto& row : rpc.value->members()) {
    out.members.push_back(from_proto_type_member_record(row));
  }
  return StatusOr<ListTypeMembersResponse>::FromValue(std::move(out));
}

StatusOr<GetFunctionSignatureResponse> HttpClient::GetFunctionSignature(std::uint64_t address) {
  libghidra::GetFunctionSignatureRequest rpc_request;
  rpc_request.set_address(address);
  auto rpc = impl_->call_rpc<libghidra::GetFunctionSignatureRequest,
                             libghidra::GetFunctionSignatureResponse>(
      "libghidra.TypesService/GetFunctionSignature",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<GetFunctionSignatureResponse>::FromError(std::move(rpc.status));
  }
  GetFunctionSignatureResponse out;
  if (rpc.value->has_signature()) {
    out.signature = from_proto_signature_record(rpc.value->signature());
  }
  return StatusOr<GetFunctionSignatureResponse>::FromValue(std::move(out));
}

StatusOr<ListFunctionSignaturesResponse> HttpClient::ListFunctionSignatures(
    std::uint64_t range_start,
    std::uint64_t range_end,
    int limit,
    int offset) {
  libghidra::ListFunctionSignaturesRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc =
      impl_->call_rpc<libghidra::ListFunctionSignaturesRequest,
                      libghidra::ListFunctionSignaturesResponse>(
          "libghidra.TypesService/ListFunctionSignatures",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListFunctionSignaturesResponse>::FromError(std::move(rpc.status));
  }
  ListFunctionSignaturesResponse out;
  out.signatures.reserve(static_cast<std::size_t>(rpc.value->signatures_size()));
  for (const auto& row : rpc.value->signatures()) {
    out.signatures.push_back(from_proto_signature_record(row));
  }
  return StatusOr<ListFunctionSignaturesResponse>::FromValue(std::move(out));
}

StatusOr<SetFunctionSignatureResponse> HttpClient::SetFunctionSignature(
    std::uint64_t address,
    const std::string& prototype) {
  libghidra::SetFunctionSignatureRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_prototype(prototype);
  auto rpc = impl_->call_rpc<libghidra::SetFunctionSignatureRequest,
                             libghidra::SetFunctionSignatureResponse>(
      "libghidra.TypesService/SetFunctionSignature",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<SetFunctionSignatureResponse>::FromError(std::move(rpc.status));
  }
  SetFunctionSignatureResponse out;
  out.updated = rpc.value->updated();
  out.function_name = rpc.value->function_name();
  out.prototype = rpc.value->prototype();
  return StatusOr<SetFunctionSignatureResponse>::FromValue(std::move(out));
}

StatusOr<RenameFunctionParameterResponse> HttpClient::RenameFunctionParameter(
    std::uint64_t address,
    int ordinal,
    const std::string& new_name) {
  libghidra::RenameFunctionParameterRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_ordinal(ordinal);
  rpc_request.set_new_name(new_name);
  auto rpc = impl_->call_rpc<libghidra::RenameFunctionParameterRequest,
                             libghidra::RenameFunctionParameterResponse>(
      "libghidra.TypesService/RenameFunctionParameter",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<RenameFunctionParameterResponse>::FromError(std::move(rpc.status));
  }
  RenameFunctionParameterResponse out;
  out.updated = rpc.value->updated();
  out.name = rpc.value->name();
  return StatusOr<RenameFunctionParameterResponse>::FromValue(std::move(out));
}

StatusOr<SetFunctionParameterTypeResponse> HttpClient::SetFunctionParameterType(
    std::uint64_t address,
    int ordinal,
    const std::string& data_type) {
  libghidra::SetFunctionParameterTypeRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_ordinal(ordinal);
  rpc_request.set_data_type(data_type);
  auto rpc = impl_->call_rpc<libghidra::SetFunctionParameterTypeRequest,
                             libghidra::SetFunctionParameterTypeResponse>(
      "libghidra.TypesService/SetFunctionParameterType",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<SetFunctionParameterTypeResponse>::FromError(std::move(rpc.status));
  }
  SetFunctionParameterTypeResponse out;
  out.updated = rpc.value->updated();
  out.data_type = rpc.value->data_type();
  return StatusOr<SetFunctionParameterTypeResponse>::FromValue(std::move(out));
}

StatusOr<RenameFunctionLocalResponse> HttpClient::RenameFunctionLocal(
    std::uint64_t address,
    const std::string& local_id,
    const std::string& new_name) {
  libghidra::RenameFunctionLocalRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_local_id(local_id);
  rpc_request.set_new_name(new_name);
  auto rpc = impl_->call_rpc<libghidra::RenameFunctionLocalRequest,
                             libghidra::RenameFunctionLocalResponse>(
      "libghidra.TypesService/RenameFunctionLocal",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<RenameFunctionLocalResponse>::FromError(std::move(rpc.status));
  }
  RenameFunctionLocalResponse out;
  out.updated = rpc.value->updated();
  out.local_id = rpc.value->local_id();
  out.name = rpc.value->name();
  return StatusOr<RenameFunctionLocalResponse>::FromValue(std::move(out));
}

StatusOr<SetFunctionLocalTypeResponse> HttpClient::SetFunctionLocalType(
    std::uint64_t address,
    const std::string& local_id,
    const std::string& data_type) {
  libghidra::SetFunctionLocalTypeRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_local_id(local_id);
  rpc_request.set_data_type(data_type);
  auto rpc = impl_->call_rpc<libghidra::SetFunctionLocalTypeRequest,
                             libghidra::SetFunctionLocalTypeResponse>(
      "libghidra.TypesService/SetFunctionLocalType",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<SetFunctionLocalTypeResponse>::FromError(std::move(rpc.status));
  }
  SetFunctionLocalTypeResponse out;
  out.updated = rpc.value->updated();
  out.local_id = rpc.value->local_id();
  out.data_type = rpc.value->data_type();
  return StatusOr<SetFunctionLocalTypeResponse>::FromValue(std::move(out));
}

StatusOr<ApplyDataTypeResponse> HttpClient::ApplyDataType(std::uint64_t address,
                                                          const std::string& data_type) {
  libghidra::ApplyDataTypeRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_data_type(data_type);
  auto rpc =
      impl_->call_rpc<libghidra::ApplyDataTypeRequest, libghidra::ApplyDataTypeResponse>(
          "libghidra.TypesService/ApplyDataType",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ApplyDataTypeResponse>::FromError(std::move(rpc.status));
  }
  ApplyDataTypeResponse out;
  out.updated = rpc.value->updated();
  out.data_type = rpc.value->data_type();
  return StatusOr<ApplyDataTypeResponse>::FromValue(std::move(out));
}

StatusOr<CreateTypeResponse> HttpClient::CreateType(const std::string& name,
                                                    const std::string& kind,
                                                    std::uint64_t size) {
  libghidra::CreateTypeRequest rpc_request;
  rpc_request.set_name(name);
  rpc_request.set_kind(kind);
  rpc_request.set_size(size);
  auto rpc = impl_->call_rpc<libghidra::CreateTypeRequest, libghidra::CreateTypeResponse>(
      "libghidra.TypesService/CreateType",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<CreateTypeResponse>::FromError(std::move(rpc.status));
  }
  CreateTypeResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<CreateTypeResponse>::FromValue(out);
}

StatusOr<DeleteTypeResponse> HttpClient::DeleteType(const std::string& type_id_or_path) {
  libghidra::DeleteTypeRequest rpc_request;
  rpc_request.set_type(type_id_or_path);
  auto rpc = impl_->call_rpc<libghidra::DeleteTypeRequest, libghidra::DeleteTypeResponse>(
      "libghidra.TypesService/DeleteType",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<DeleteTypeResponse>::FromError(std::move(rpc.status));
  }
  DeleteTypeResponse out;
  out.deleted = rpc.value->deleted();
  return StatusOr<DeleteTypeResponse>::FromValue(out);
}

StatusOr<RenameTypeResponse> HttpClient::RenameType(const std::string& type_id_or_path,
                                                    const std::string& new_name) {
  libghidra::RenameTypeRequest rpc_request;
  rpc_request.set_type(type_id_or_path);
  rpc_request.set_new_name(new_name);
  auto rpc = impl_->call_rpc<libghidra::RenameTypeRequest, libghidra::RenameTypeResponse>(
      "libghidra.TypesService/RenameType",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<RenameTypeResponse>::FromError(std::move(rpc.status));
  }
  RenameTypeResponse out;
  out.updated = rpc.value->updated();
  out.name = rpc.value->name();
  return StatusOr<RenameTypeResponse>::FromValue(std::move(out));
}

StatusOr<CreateTypeAliasResponse> HttpClient::CreateTypeAlias(const std::string& name,
                                                              const std::string& target_type) {
  libghidra::CreateTypeAliasRequest rpc_request;
  rpc_request.set_name(name);
  rpc_request.set_target_type(target_type);
  auto rpc =
      impl_->call_rpc<libghidra::CreateTypeAliasRequest, libghidra::CreateTypeAliasResponse>(
          "libghidra.TypesService/CreateTypeAlias",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<CreateTypeAliasResponse>::FromError(std::move(rpc.status));
  }
  CreateTypeAliasResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<CreateTypeAliasResponse>::FromValue(out);
}

StatusOr<DeleteTypeAliasResponse> HttpClient::DeleteTypeAlias(const std::string& type_id_or_path) {
  libghidra::DeleteTypeAliasRequest rpc_request;
  rpc_request.set_type(type_id_or_path);
  auto rpc =
      impl_->call_rpc<libghidra::DeleteTypeAliasRequest, libghidra::DeleteTypeAliasResponse>(
          "libghidra.TypesService/DeleteTypeAlias",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<DeleteTypeAliasResponse>::FromError(std::move(rpc.status));
  }
  DeleteTypeAliasResponse out;
  out.deleted = rpc.value->deleted();
  return StatusOr<DeleteTypeAliasResponse>::FromValue(out);
}

StatusOr<SetTypeAliasTargetResponse> HttpClient::SetTypeAliasTarget(
    const std::string& type_id_or_path,
    const std::string& target_type) {
  libghidra::SetTypeAliasTargetRequest rpc_request;
  rpc_request.set_type(type_id_or_path);
  rpc_request.set_target_type(target_type);
  auto rpc = impl_->call_rpc<libghidra::SetTypeAliasTargetRequest,
                             libghidra::SetTypeAliasTargetResponse>(
      "libghidra.TypesService/SetTypeAliasTarget",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<SetTypeAliasTargetResponse>::FromError(std::move(rpc.status));
  }
  SetTypeAliasTargetResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<SetTypeAliasTargetResponse>::FromValue(out);
}

StatusOr<CreateTypeEnumResponse> HttpClient::CreateTypeEnum(const std::string& name,
                                                            std::uint64_t width,
                                                            bool is_signed) {
  libghidra::CreateTypeEnumRequest rpc_request;
  rpc_request.set_name(name);
  rpc_request.set_width(width);
  rpc_request.set_signed_(is_signed);
  auto rpc = impl_->call_rpc<libghidra::CreateTypeEnumRequest, libghidra::CreateTypeEnumResponse>(
      "libghidra.TypesService/CreateTypeEnum",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<CreateTypeEnumResponse>::FromError(std::move(rpc.status));
  }
  CreateTypeEnumResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<CreateTypeEnumResponse>::FromValue(out);
}

StatusOr<DeleteTypeEnumResponse> HttpClient::DeleteTypeEnum(const std::string& type_id_or_path) {
  libghidra::DeleteTypeEnumRequest rpc_request;
  rpc_request.set_type(type_id_or_path);
  auto rpc =
      impl_->call_rpc<libghidra::DeleteTypeEnumRequest, libghidra::DeleteTypeEnumResponse>(
          "libghidra.TypesService/DeleteTypeEnum",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<DeleteTypeEnumResponse>::FromError(std::move(rpc.status));
  }
  DeleteTypeEnumResponse out;
  out.deleted = rpc.value->deleted();
  return StatusOr<DeleteTypeEnumResponse>::FromValue(out);
}

StatusOr<AddTypeEnumMemberResponse> HttpClient::AddTypeEnumMember(const std::string& type_id_or_path,
                                                                  const std::string& name,
                                                                  std::int64_t value) {
  libghidra::AddTypeEnumMemberRequest rpc_request;
  rpc_request.set_type(type_id_or_path);
  rpc_request.set_name(name);
  rpc_request.set_value(value);
  auto rpc = impl_->call_rpc<libghidra::AddTypeEnumMemberRequest,
                             libghidra::AddTypeEnumMemberResponse>(
      "libghidra.TypesService/AddTypeEnumMember",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<AddTypeEnumMemberResponse>::FromError(std::move(rpc.status));
  }
  AddTypeEnumMemberResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<AddTypeEnumMemberResponse>::FromValue(out);
}

StatusOr<DeleteTypeEnumMemberResponse> HttpClient::DeleteTypeEnumMember(
    const std::string& type_id_or_path,
    std::uint64_t ordinal) {
  libghidra::DeleteTypeEnumMemberRequest rpc_request;
  rpc_request.set_type(type_id_or_path);
  rpc_request.set_ordinal(ordinal);
  auto rpc = impl_->call_rpc<libghidra::DeleteTypeEnumMemberRequest,
                             libghidra::DeleteTypeEnumMemberResponse>(
      "libghidra.TypesService/DeleteTypeEnumMember",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<DeleteTypeEnumMemberResponse>::FromError(std::move(rpc.status));
  }
  DeleteTypeEnumMemberResponse out;
  out.deleted = rpc.value->deleted();
  return StatusOr<DeleteTypeEnumMemberResponse>::FromValue(out);
}

StatusOr<RenameTypeEnumMemberResponse> HttpClient::RenameTypeEnumMember(
    const std::string& type_id_or_path,
    std::uint64_t ordinal,
    const std::string& new_name) {
  libghidra::RenameTypeEnumMemberRequest rpc_request;
  rpc_request.set_type(type_id_or_path);
  rpc_request.set_ordinal(ordinal);
  rpc_request.set_new_name(new_name);
  auto rpc = impl_->call_rpc<libghidra::RenameTypeEnumMemberRequest,
                             libghidra::RenameTypeEnumMemberResponse>(
      "libghidra.TypesService/RenameTypeEnumMember",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<RenameTypeEnumMemberResponse>::FromError(std::move(rpc.status));
  }
  RenameTypeEnumMemberResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<RenameTypeEnumMemberResponse>::FromValue(out);
}

StatusOr<SetTypeEnumMemberValueResponse> HttpClient::SetTypeEnumMemberValue(
    const std::string& type_id_or_path,
    std::uint64_t ordinal,
    std::int64_t value) {
  libghidra::SetTypeEnumMemberValueRequest rpc_request;
  rpc_request.set_type(type_id_or_path);
  rpc_request.set_ordinal(ordinal);
  rpc_request.set_value(value);
  auto rpc = impl_->call_rpc<libghidra::SetTypeEnumMemberValueRequest,
                             libghidra::SetTypeEnumMemberValueResponse>(
      "libghidra.TypesService/SetTypeEnumMemberValue",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<SetTypeEnumMemberValueResponse>::FromError(std::move(rpc.status));
  }
  SetTypeEnumMemberValueResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<SetTypeEnumMemberValueResponse>::FromValue(out);
}

StatusOr<AddTypeMemberResponse> HttpClient::AddTypeMember(
    const std::string& parent_type_id_or_path,
    const std::string& member_name,
    const std::string& member_type,
    std::uint64_t size) {
  libghidra::AddTypeMemberRequest rpc_request;
  rpc_request.set_type(parent_type_id_or_path);
  rpc_request.set_name(member_name);
  rpc_request.set_member_type(member_type);
  rpc_request.set_size(size);
  auto rpc =
      impl_->call_rpc<libghidra::AddTypeMemberRequest, libghidra::AddTypeMemberResponse>(
          "libghidra.TypesService/AddTypeMember",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<AddTypeMemberResponse>::FromError(std::move(rpc.status));
  }
  AddTypeMemberResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<AddTypeMemberResponse>::FromValue(out);
}

StatusOr<DeleteTypeMemberResponse> HttpClient::DeleteTypeMember(
    const std::string& parent_type_id_or_path,
    std::uint64_t ordinal) {
  libghidra::DeleteTypeMemberRequest rpc_request;
  rpc_request.set_type(parent_type_id_or_path);
  rpc_request.set_ordinal(ordinal);
  auto rpc =
      impl_->call_rpc<libghidra::DeleteTypeMemberRequest, libghidra::DeleteTypeMemberResponse>(
          "libghidra.TypesService/DeleteTypeMember",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<DeleteTypeMemberResponse>::FromError(std::move(rpc.status));
  }
  DeleteTypeMemberResponse out;
  out.deleted = rpc.value->deleted();
  return StatusOr<DeleteTypeMemberResponse>::FromValue(out);
}

StatusOr<RenameTypeMemberResponse> HttpClient::RenameTypeMember(
    const std::string& parent_type_id_or_path,
    std::uint64_t ordinal,
    const std::string& new_name) {
  libghidra::RenameTypeMemberRequest rpc_request;
  rpc_request.set_type(parent_type_id_or_path);
  rpc_request.set_ordinal(ordinal);
  rpc_request.set_new_name(new_name);
  auto rpc =
      impl_->call_rpc<libghidra::RenameTypeMemberRequest, libghidra::RenameTypeMemberResponse>(
          "libghidra.TypesService/RenameTypeMember",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<RenameTypeMemberResponse>::FromError(std::move(rpc.status));
  }
  RenameTypeMemberResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<RenameTypeMemberResponse>::FromValue(out);
}

StatusOr<SetTypeMemberTypeResponse> HttpClient::SetTypeMemberType(
    const std::string& parent_type_id_or_path,
    std::uint64_t ordinal,
    const std::string& member_type) {
  libghidra::SetTypeMemberTypeRequest rpc_request;
  rpc_request.set_type(parent_type_id_or_path);
  rpc_request.set_ordinal(ordinal);
  rpc_request.set_member_type(member_type);
  auto rpc =
      impl_->call_rpc<libghidra::SetTypeMemberTypeRequest, libghidra::SetTypeMemberTypeResponse>(
          "libghidra.TypesService/SetTypeMemberType",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<SetTypeMemberTypeResponse>::FromError(std::move(rpc.status));
  }
  SetTypeMemberTypeResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<SetTypeMemberTypeResponse>::FromValue(out);
}

StatusOr<SetTypeMemberCommentResponse> HttpClient::SetTypeMemberComment(
    const std::string& parent_type_id_or_path,
    std::uint64_t ordinal,
    const std::string& comment) {
  libghidra::SetTypeMemberCommentRequest rpc_request;
  rpc_request.set_type(parent_type_id_or_path);
  rpc_request.set_ordinal(ordinal);
  rpc_request.set_comment(comment);
  auto rpc =
      impl_->call_rpc<libghidra::SetTypeMemberCommentRequest, libghidra::SetTypeMemberCommentResponse>(
          "libghidra.TypesService/SetTypeMemberComment",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<SetTypeMemberCommentResponse>::FromError(std::move(rpc.status));
  }
  SetTypeMemberCommentResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<SetTypeMemberCommentResponse>::FromValue(out);
}

StatusOr<SetTypeEnumMemberCommentResponse> HttpClient::SetTypeEnumMemberComment(
    const std::string& type_id_or_path,
    std::uint64_t ordinal,
    const std::string& comment) {
  libghidra::SetTypeEnumMemberCommentRequest rpc_request;
  rpc_request.set_type(type_id_or_path);
  rpc_request.set_ordinal(ordinal);
  rpc_request.set_comment(comment);
  auto rpc =
      impl_->call_rpc<libghidra::SetTypeEnumMemberCommentRequest, libghidra::SetTypeEnumMemberCommentResponse>(
          "libghidra.TypesService/SetTypeEnumMemberComment",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<SetTypeEnumMemberCommentResponse>::FromError(std::move(rpc.status));
  }
  SetTypeEnumMemberCommentResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<SetTypeEnumMemberCommentResponse>::FromValue(out);
}

StatusOr<ParseDeclarationsResponse> HttpClient::ParseDeclarations(
    const std::string& source_text) {
  libghidra::ParseDeclarationsRequest rpc_request;
  rpc_request.set_source_text(source_text);
  auto rpc =
      impl_->call_rpc<libghidra::ParseDeclarationsRequest, libghidra::ParseDeclarationsResponse>(
          "libghidra.TypesService/ParseDeclarations",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ParseDeclarationsResponse>::FromError(std::move(rpc.status));
  }
  ParseDeclarationsResponse out;
  out.types_created = rpc.value->types_created();
  out.type_names.reserve(static_cast<std::size_t>(rpc.value->type_names_size()));
  for (const auto& name : rpc.value->type_names()) {
    out.type_names.push_back(name);
  }
  out.errors.reserve(static_cast<std::size_t>(rpc.value->errors_size()));
  for (const auto& err : rpc.value->errors()) {
    out.errors.push_back(err);
  }
  return StatusOr<ParseDeclarationsResponse>::FromValue(std::move(out));
}

StatusOr<GetDecompilationResponse> HttpClient::GetDecompilation(std::uint64_t address,
                                                                int timeout_ms) {
  libghidra::DecompileFunctionRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_timeout_ms(timeout_ms > 0 ? static_cast<std::uint32_t>(timeout_ms) : 0);
  auto rpc =
      impl_->call_rpc<libghidra::DecompileFunctionRequest, libghidra::DecompileFunctionResponse>(
          "libghidra.DecompilerService/DecompileFunction",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<GetDecompilationResponse>::FromError(std::move(rpc.status));
  }
  GetDecompilationResponse out;
  if (rpc.value->has_decompilation()) {
    out.decompilation = from_proto_decompilation_record(rpc.value->decompilation());
  }
  return StatusOr<GetDecompilationResponse>::FromValue(std::move(out));
}

StatusOr<GetPcodeResponse> HttpClient::GetPcode(std::uint64_t address,
                                                PcodeMaturity maturity, int timeout_ms) {
  libghidra::GetPcodeRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_timeout_ms(timeout_ms > 0 ? static_cast<std::uint32_t>(timeout_ms) : 0);
  rpc_request.set_maturity(maturity == PcodeMaturity::Raw
                               ? libghidra::PCODE_MATURITY_RAW
                               : libghidra::PCODE_MATURITY_HIGH);
  auto rpc = impl_->call_rpc<libghidra::GetPcodeRequest, libghidra::GetPcodeResponse>(
      "libghidra.DecompilerService/GetPcode", rpc_request);
  if (!rpc.ok()) {
    return StatusOr<GetPcodeResponse>::FromError(std::move(rpc.status));
  }
  GetPcodeResponse out;
  if (rpc.value->has_pcode()) {
    out.pcode = from_proto_pcode_record(rpc.value->pcode());
  }
  return StatusOr<GetPcodeResponse>::FromValue(std::move(out));
}

StatusOr<ListDecompilationsResponse> HttpClient::ListDecompilations(std::uint64_t range_start,
                                                                    std::uint64_t range_end,
                                                                    int limit,
                                                                    int offset,
                                                                    int timeout_ms) {
  libghidra::ListDecompilationsRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  rpc_request.set_timeout_ms(timeout_ms > 0 ? static_cast<std::uint32_t>(timeout_ms) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListDecompilationsRequest,
                             libghidra::ListDecompilationsResponse>(
      "libghidra.DecompilerService/ListDecompilations",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListDecompilationsResponse>::FromError(std::move(rpc.status));
  }
  ListDecompilationsResponse out;
  out.decompilations.reserve(static_cast<std::size_t>(rpc.value->decompilations_size()));
  for (const auto& row : rpc.value->decompilations()) {
    out.decompilations.push_back(from_proto_decompilation_record(row));
  }
  return StatusOr<ListDecompilationsResponse>::FromValue(std::move(out));
}

StatusOr<GetInstructionResponse> HttpClient::GetInstruction(std::uint64_t address) {
  libghidra::GetInstructionRequest rpc_request;
  rpc_request.set_address(address);
  auto rpc = impl_->call_rpc<libghidra::GetInstructionRequest, libghidra::GetInstructionResponse>(
      "libghidra.ListingService/GetInstruction",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<GetInstructionResponse>::FromError(std::move(rpc.status));
  }
  GetInstructionResponse out;
  if (rpc.value->has_instruction()) {
    out.instruction = from_proto_instruction_record(rpc.value->instruction());
  }
  return StatusOr<GetInstructionResponse>::FromValue(std::move(out));
}

StatusOr<ListInstructionsResponse> HttpClient::ListInstructions(std::uint64_t range_start,
                                                                std::uint64_t range_end,
                                                                int limit,
                                                                int offset) {
  libghidra::ListInstructionsRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListInstructionsRequest, libghidra::ListInstructionsResponse>(
      "libghidra.ListingService/ListInstructions",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListInstructionsResponse>::FromError(std::move(rpc.status));
  }
  ListInstructionsResponse out;
  out.instructions.reserve(static_cast<std::size_t>(rpc.value->instructions_size()));
  for (const auto& row : rpc.value->instructions()) {
    out.instructions.push_back(from_proto_instruction_record(row));
  }
  return StatusOr<ListInstructionsResponse>::FromValue(std::move(out));
}

StatusOr<ListInstructionOperandsResponse> HttpClient::ListInstructionOperands(
    std::uint64_t range_start, std::uint64_t range_end, int limit, int offset) {
  libghidra::ListInstructionOperandsRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListInstructionOperandsRequest,
                             libghidra::ListInstructionOperandsResponse>(
      "libghidra.ListingService/ListInstructionOperands",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListInstructionOperandsResponse>::FromError(std::move(rpc.status));
  }
  ListInstructionOperandsResponse out;
  out.operands.reserve(static_cast<std::size_t>(rpc.value->operands_size()));
  for (const auto& row : rpc.value->operands()) {
    InstructionOperandRecord rec;
    rec.address = row.address();
    rec.operand_index = row.operand_index();
    rec.text = row.text();
    rec.type_name = row.type_name();
    rec.ref_type = row.ref_type();
    out.operands.push_back(std::move(rec));
  }
  return StatusOr<ListInstructionOperandsResponse>::FromValue(std::move(out));
}

StatusOr<GetCommentsResponse> HttpClient::GetComments(std::uint64_t range_start,
                                                      std::uint64_t range_end,
                                                      int limit,
                                                      int offset) {
  libghidra::GetCommentsRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::GetCommentsRequest, libghidra::GetCommentsResponse>(
      "libghidra.ListingService/GetComments",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<GetCommentsResponse>::FromError(std::move(rpc.status));
  }
  GetCommentsResponse out;
  out.comments.reserve(static_cast<std::size_t>(rpc.value->comments_size()));
  for (const auto& row : rpc.value->comments()) {
    out.comments.push_back(from_proto_comment_record(row));
  }
  return StatusOr<GetCommentsResponse>::FromValue(std::move(out));
}

StatusOr<SetCommentResponse> HttpClient::SetComment(std::uint64_t address,
                                                    CommentKind kind,
                                                    const std::string& text) {
  libghidra::SetCommentRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_kind(to_proto_comment_kind(kind));
  rpc_request.set_text(text);
  auto rpc = impl_->call_rpc<libghidra::SetCommentRequest, libghidra::SetCommentResponse>(
      "libghidra.ListingService/SetComment",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<SetCommentResponse>::FromError(std::move(rpc.status));
  }
  SetCommentResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<SetCommentResponse>::FromValue(out);
}

StatusOr<DeleteCommentResponse> HttpClient::DeleteComment(std::uint64_t address, CommentKind kind) {
  libghidra::DeleteCommentRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_kind(to_proto_comment_kind(kind));
  auto rpc = impl_->call_rpc<libghidra::DeleteCommentRequest, libghidra::DeleteCommentResponse>(
      "libghidra.ListingService/DeleteComment",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<DeleteCommentResponse>::FromError(std::move(rpc.status));
  }
  DeleteCommentResponse out;
  out.deleted = rpc.value->deleted();
  return StatusOr<DeleteCommentResponse>::FromValue(out);
}

StatusOr<RenameDataItemResponse> HttpClient::RenameDataItem(std::uint64_t address,
                                                            const std::string& new_name) {
  libghidra::RenameDataItemRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_new_name(new_name);
  auto rpc = impl_->call_rpc<libghidra::RenameDataItemRequest, libghidra::RenameDataItemResponse>(
      "libghidra.ListingService/RenameDataItem",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<RenameDataItemResponse>::FromError(std::move(rpc.status));
  }
  RenameDataItemResponse out;
  out.updated = rpc.value->updated();
  out.name = rpc.value->name();
  return StatusOr<RenameDataItemResponse>::FromValue(std::move(out));
}

StatusOr<DeleteDataItemResponse> HttpClient::DeleteDataItem(std::uint64_t address) {
  libghidra::DeleteDataItemRequest rpc_request;
  rpc_request.set_address(address);
  auto rpc = impl_->call_rpc<libghidra::DeleteDataItemRequest, libghidra::DeleteDataItemResponse>(
      "libghidra.ListingService/DeleteDataItem",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<DeleteDataItemResponse>::FromError(std::move(rpc.status));
  }
  DeleteDataItemResponse out;
  out.deleted = rpc.value->deleted();
  return StatusOr<DeleteDataItemResponse>::FromValue(out);
}

StatusOr<ListDataItemsResponse> HttpClient::ListDataItems(std::uint64_t range_start,
                                                          std::uint64_t range_end,
                                                          int limit,
                                                          int offset) {
  libghidra::ListDataItemsRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListDataItemsRequest, libghidra::ListDataItemsResponse>(
      "libghidra.ListingService/ListDataItems",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListDataItemsResponse>::FromError(std::move(rpc.status));
  }
  ListDataItemsResponse out;
  out.data_items.reserve(static_cast<std::size_t>(rpc.value->data_items_size()));
  for (const auto& row : rpc.value->data_items()) {
    out.data_items.push_back(from_proto_data_item_record(row));
  }
  return StatusOr<ListDataItemsResponse>::FromValue(std::move(out));
}

StatusOr<ListBookmarksResponse> HttpClient::ListBookmarks(std::uint64_t range_start,
                                                          std::uint64_t range_end,
                                                          int limit,
                                                          int offset,
                                                          const std::string& type_filter,
                                                          const std::string& category_filter) {
  libghidra::ListBookmarksRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  rpc_request.set_type_filter(type_filter);
  rpc_request.set_category_filter(category_filter);
  auto rpc = impl_->call_rpc<libghidra::ListBookmarksRequest, libghidra::ListBookmarksResponse>(
      "libghidra.ListingService/ListBookmarks",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListBookmarksResponse>::FromError(std::move(rpc.status));
  }
  ListBookmarksResponse out;
  out.bookmarks.reserve(static_cast<std::size_t>(rpc.value->bookmarks_size()));
  for (const auto& row : rpc.value->bookmarks()) {
    out.bookmarks.push_back(from_proto_bookmark_record(row));
  }
  return StatusOr<ListBookmarksResponse>::FromValue(std::move(out));
}

StatusOr<AddBookmarkResponse> HttpClient::AddBookmark(std::uint64_t address,
                                                      const std::string& type,
                                                      const std::string& category,
                                                      const std::string& comment) {
  libghidra::AddBookmarkRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_type(type);
  rpc_request.set_category(category);
  rpc_request.set_comment(comment);
  auto rpc = impl_->call_rpc<libghidra::AddBookmarkRequest, libghidra::AddBookmarkResponse>(
      "libghidra.ListingService/AddBookmark",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<AddBookmarkResponse>::FromError(std::move(rpc.status));
  }
  AddBookmarkResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<AddBookmarkResponse>::FromValue(out);
}

StatusOr<DeleteBookmarkResponse> HttpClient::DeleteBookmark(std::uint64_t address,
                                                            const std::string& type,
                                                            const std::string& category) {
  libghidra::DeleteBookmarkRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_type(type);
  rpc_request.set_category(category);
  auto rpc = impl_->call_rpc<libghidra::DeleteBookmarkRequest, libghidra::DeleteBookmarkResponse>(
      "libghidra.ListingService/DeleteBookmark",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<DeleteBookmarkResponse>::FromError(std::move(rpc.status));
  }
  DeleteBookmarkResponse out;
  out.deleted = rpc.value->deleted();
  return StatusOr<DeleteBookmarkResponse>::FromValue(out);
}

StatusOr<ListBreakpointsResponse> HttpClient::ListBreakpoints(std::uint64_t range_start,
                                                              std::uint64_t range_end,
                                                              int limit,
                                                              int offset,
                                                              const std::string& kind_filter,
                                                              const std::string& group_filter) {
  libghidra::ListBreakpointsRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  rpc_request.set_kind_filter(kind_filter);
  rpc_request.set_group_filter(group_filter);
  auto rpc =
      impl_->call_rpc<libghidra::ListBreakpointsRequest, libghidra::ListBreakpointsResponse>(
          "libghidra.ListingService/ListBreakpoints",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListBreakpointsResponse>::FromError(std::move(rpc.status));
  }
  ListBreakpointsResponse out;
  out.breakpoints.reserve(static_cast<std::size_t>(rpc.value->breakpoints_size()));
  for (const auto& row : rpc.value->breakpoints()) {
    out.breakpoints.push_back(from_proto_breakpoint_record(row));
  }
  return StatusOr<ListBreakpointsResponse>::FromValue(std::move(out));
}

StatusOr<AddBreakpointResponse> HttpClient::AddBreakpoint(std::uint64_t address,
                                                          const std::string& kind,
                                                          std::uint64_t size,
                                                          bool enabled,
                                                          const std::string& condition,
                                                          const std::string& group) {
  libghidra::AddBreakpointRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_kind(kind);
  rpc_request.set_size(size);
  rpc_request.set_enabled(enabled);
  rpc_request.set_condition(condition);
  rpc_request.set_group(group);
  auto rpc = impl_->call_rpc<libghidra::AddBreakpointRequest, libghidra::AddBreakpointResponse>(
      "libghidra.ListingService/AddBreakpoint",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<AddBreakpointResponse>::FromError(std::move(rpc.status));
  }
  AddBreakpointResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<AddBreakpointResponse>::FromValue(out);
}

StatusOr<SetBreakpointEnabledResponse> HttpClient::SetBreakpointEnabled(std::uint64_t address,
                                                                        bool enabled) {
  libghidra::SetBreakpointEnabledRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_enabled(enabled);
  auto rpc =
      impl_->call_rpc<libghidra::SetBreakpointEnabledRequest,
                      libghidra::SetBreakpointEnabledResponse>(
          "libghidra.ListingService/SetBreakpointEnabled",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<SetBreakpointEnabledResponse>::FromError(std::move(rpc.status));
  }
  SetBreakpointEnabledResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<SetBreakpointEnabledResponse>::FromValue(out);
}

StatusOr<SetBreakpointKindResponse> HttpClient::SetBreakpointKind(std::uint64_t address,
                                                                  const std::string& kind) {
  libghidra::SetBreakpointKindRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_kind(kind);
  auto rpc =
      impl_->call_rpc<libghidra::SetBreakpointKindRequest, libghidra::SetBreakpointKindResponse>(
          "libghidra.ListingService/SetBreakpointKind",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<SetBreakpointKindResponse>::FromError(std::move(rpc.status));
  }
  SetBreakpointKindResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<SetBreakpointKindResponse>::FromValue(out);
}

StatusOr<SetBreakpointSizeResponse> HttpClient::SetBreakpointSize(std::uint64_t address,
                                                                  std::uint64_t size) {
  libghidra::SetBreakpointSizeRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_size(size);
  auto rpc =
      impl_->call_rpc<libghidra::SetBreakpointSizeRequest, libghidra::SetBreakpointSizeResponse>(
          "libghidra.ListingService/SetBreakpointSize",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<SetBreakpointSizeResponse>::FromError(std::move(rpc.status));
  }
  SetBreakpointSizeResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<SetBreakpointSizeResponse>::FromValue(out);
}

StatusOr<SetBreakpointConditionResponse> HttpClient::SetBreakpointCondition(
    std::uint64_t address,
    const std::string& condition) {
  libghidra::SetBreakpointConditionRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_condition(condition);
  auto rpc = impl_->call_rpc<libghidra::SetBreakpointConditionRequest,
                             libghidra::SetBreakpointConditionResponse>(
      "libghidra.ListingService/SetBreakpointCondition",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<SetBreakpointConditionResponse>::FromError(std::move(rpc.status));
  }
  SetBreakpointConditionResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<SetBreakpointConditionResponse>::FromValue(out);
}

StatusOr<SetBreakpointGroupResponse> HttpClient::SetBreakpointGroup(std::uint64_t address,
                                                                    const std::string& group) {
  libghidra::SetBreakpointGroupRequest rpc_request;
  rpc_request.set_address(address);
  rpc_request.set_group(group);
  auto rpc =
      impl_->call_rpc<libghidra::SetBreakpointGroupRequest, libghidra::SetBreakpointGroupResponse>(
          "libghidra.ListingService/SetBreakpointGroup",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<SetBreakpointGroupResponse>::FromError(std::move(rpc.status));
  }
  SetBreakpointGroupResponse out;
  out.updated = rpc.value->updated();
  return StatusOr<SetBreakpointGroupResponse>::FromValue(out);
}

StatusOr<DeleteBreakpointResponse> HttpClient::DeleteBreakpoint(std::uint64_t address) {
  libghidra::DeleteBreakpointRequest rpc_request;
  rpc_request.set_address(address);
  auto rpc =
      impl_->call_rpc<libghidra::DeleteBreakpointRequest, libghidra::DeleteBreakpointResponse>(
          "libghidra.ListingService/DeleteBreakpoint",
          rpc_request);
  if (!rpc.ok()) {
    return StatusOr<DeleteBreakpointResponse>::FromError(std::move(rpc.status));
  }
  DeleteBreakpointResponse out;
  out.deleted = rpc.value->deleted();
  return StatusOr<DeleteBreakpointResponse>::FromValue(out);
}

StatusOr<ListDefinedStringsResponse> HttpClient::ListDefinedStrings(
    std::uint64_t range_start,
    std::uint64_t range_end,
    int limit,
    int offset) {
  libghidra::ListDefinedStringsRequest rpc_request;
  rpc_request.mutable_range()->set_start(range_start);
  rpc_request.mutable_range()->set_end(range_end);
  rpc_request.mutable_page()->set_limit(limit > 0 ? static_cast<std::uint32_t>(limit) : 0);
  rpc_request.mutable_page()->set_offset(offset > 0 ? static_cast<std::uint32_t>(offset) : 0);
  auto rpc = impl_->call_rpc<libghidra::ListDefinedStringsRequest,
                             libghidra::ListDefinedStringsResponse>(
      "libghidra.ListingService/ListDefinedStrings",
      rpc_request);
  if (!rpc.ok()) {
    return StatusOr<ListDefinedStringsResponse>::FromError(std::move(rpc.status));
  }
  ListDefinedStringsResponse out;
  out.strings.reserve(static_cast<std::size_t>(rpc.value->strings_size()));
  for (const auto& row : rpc.value->strings()) {
    DefinedStringRecord rec;
    rec.address = row.address();
    rec.value = row.value();
    rec.length = row.length();
    rec.data_type = row.data_type();
    rec.encoding = row.encoding();
    out.strings.push_back(std::move(rec));
  }
  return StatusOr<ListDefinedStringsResponse>::FromValue(std::move(out));
}

std::unique_ptr<IClient> CreateHttpClient(HttpClientOptions options) {
  return std::make_unique<HttpClient>(std::move(options));
}

}  // namespace libghidra::client
