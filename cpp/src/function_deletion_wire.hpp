// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
#pragma once

#include <stdexcept>
#include <utility>
#include "libghidra/models.hpp"
#include "libghidra/functions.pb.h"
#include "libghidra/status.hpp"

namespace libghidra::client::deletion_wire {
inline constexpr const char* kMethod = "libghidra.FunctionsService/DeleteFunctionDefinition";

inline ExpectedProgramContext context(const ::libghidra::ExpectedProgramContext& row) {
  if (row.binding_id().empty() || !row.has_modification_number())
    throw std::invalid_argument("incomplete observed deletion context");
  return {row.binding_id(), row.modification_number()};
}
inline QualifiedFunctionEntry entry(const ::libghidra::QualifiedFunctionEntry& row) {
  if (row.address_space_name().empty() || !row.has_entry_address())
    throw std::invalid_argument("incomplete observed qualified entry");
  return {row.address_space_name(), row.entry_address()};
}
inline Status validate_success(const FunctionDeletionReport& r,
                               const DeleteFunctionDefinitionRequest* q = nullptr) {
  const bool coherent = r.validated_context && r.observed_context &&
      r.validated_context->modification_number && r.observed_context->modification_number &&
      !r.validated_context->binding_id.empty() &&
      r.validated_context->binding_id == r.observed_context->binding_id;
  bool valid = r.outcome == FunctionDeletionOutcome::kRemoved && r.mutation_started == true &&
      r.profile_id == kSingleFunctionDeletionProfile && r.reason == FunctionDeletionReason::kUnknown &&
      coherent && r.original_subject && r.original_subject->entry.entry_address &&
      !r.original_subject->entry.address_space_name.empty() &&
      r.target_observation == FunctionDeletionObservation::kAbsent && !r.observed_function_id &&
      r.shared_completion == FunctionDeletionCompletion::kFinalized &&
      r.cancellation != FunctionDeletionCancellation::kHonoredBeforeMutation;
  if (q && valid) {
    const auto& s = *r.original_subject;
    valid = r.validated_context->binding_id == q->expected_context.binding_id &&
        r.validated_context->modification_number == q->expected_context.modification_number &&
        r.profile_id == q->preflight_profile_id && s.entry.entry_address == q->target.entry_address &&
        s.entry.address_space_name == q->target.address_space_name &&
        (!q->expected_symbol_id || *q->expected_symbol_id == s.symbol_id);
  }
  return valid ? Status::Ok() : Status::Error(error_codes::kParseError,
      "invalid successful deletion receipt; mutation outcome is uncertain");
}
inline StatusOr<FunctionDeletionReport> report(const ::libghidra::FunctionDeletionReport& row) {
  try {
    if (!::libghidra::FunctionDeletionObservation_IsValid(row.target_observation()) ||
        !::libghidra::FunctionDeletionCompletion_IsValid(row.shared_completion()) ||
        !::libghidra::FunctionDeletionOutcome_IsValid(row.outcome()) ||
        !::libghidra::FunctionDeletionReason_IsValid(row.reason()) ||
        (row.has_cancellation() && !::libghidra::FunctionDeletionCancellation_IsValid(row.cancellation())))
      throw std::invalid_argument("unknown deletion enum");
    FunctionDeletionReport out;
    if (row.has_profile_id()) out.profile_id = row.profile_id();
    if (out.profile_id && *out.profile_id != kSingleFunctionDeletionProfile)
      throw std::invalid_argument("unknown checked deletion profile");
    if (row.has_validated_context()) out.validated_context = context(row.validated_context());
    if (row.has_original_subject()) {
      const auto& subject = row.original_subject();
      if (!subject.has_entry() || !subject.has_symbol_id() || !out.validated_context)
        throw std::invalid_argument("incomplete original subject");
      out.original_subject = FunctionDeletionSubject{entry(subject.entry()), subject.symbol_id()};
    }
    if (row.has_mutation_started()) out.mutation_started = row.mutation_started();
    out.target_observation = static_cast<FunctionDeletionObservation>(row.target_observation());
    if (row.has_observed_context()) out.observed_context = context(row.observed_context());
    if (row.has_observed_function_id()) out.observed_function_id = row.observed_function_id();
    out.shared_completion = static_cast<FunctionDeletionCompletion>(row.shared_completion());
    out.outcome = static_cast<FunctionDeletionOutcome>(row.outcome());
    out.reason = static_cast<FunctionDeletionReason>(row.reason());
    if (row.has_cancellation()) out.cancellation = static_cast<FunctionDeletionCancellation>(row.cancellation());
    if (row.has_preflight()) {
      FunctionDeletionPreflight p;
      const auto& v = row.preflight();
      if (v.has_children_examined()) p.children_examined = v.children_examined();
      if (v.has_references_counted()) p.references_counted = v.references_counted();
      if (v.has_body_records_examined()) p.body_records_examined = v.body_records_examined();
      if (v.has_tag_mappings_examined()) p.tag_mappings_examined = v.tag_mappings_examined();
      if (v.has_address_symbols_examined()) p.address_symbols_examined = v.address_symbols_examined();
      if (v.has_incoming_thunk_present()) p.incoming_thunk_present = v.incoming_thunk_present();
      out.preflight = std::move(p);
    }
    if (out.target_observation == FunctionDeletionObservation::kUnobserved) {
      if (out.observed_function_id) throw std::invalid_argument("unobserved target has an ID");
    } else if (!out.observed_context ||
               (out.target_observation == FunctionDeletionObservation::kPresent) != out.observed_function_id.has_value()) {
      throw std::invalid_argument("target observation contradicts context or ID");
    }
    if (out.validated_context && out.observed_context &&
        out.validated_context->binding_id != out.observed_context->binding_id)
      throw std::invalid_argument("observations cross bindings");
    if (out.mutation_started == true && out.shared_completion == FunctionDeletionCompletion::kNotStarted)
      throw std::invalid_argument("mutation contradicts transaction phase");
    if ((out.cancellation == FunctionDeletionCancellation::kHonoredBeforeMutation && out.mutation_started != false) ||
        (out.cancellation == FunctionDeletionCancellation::kDeferred && out.mutation_started != true))
      throw std::invalid_argument("cancellation contradicts mutation phase");
    if ((out.outcome == FunctionDeletionOutcome::kRejectedBeforeMutation || out.outcome == FunctionDeletionOutcome::kCancelledBeforeMutation) && out.mutation_started != false)
      throw std::invalid_argument("rejection lacks pre-mutation phase");
    if ((out.outcome == FunctionDeletionOutcome::kUnconfirmed || out.outcome == FunctionDeletionOutcome::kRolledBack || out.outcome == FunctionDeletionOutcome::kPartialOrUnknown) && out.mutation_started != true)
      throw std::invalid_argument("outcome lacks mutation phase");
    if (out.outcome == FunctionDeletionOutcome::kRolledBack && out.shared_completion != FunctionDeletionCompletion::kRolledBack)
      throw std::invalid_argument("rollback lacks matching completion");
    if (out.outcome == FunctionDeletionOutcome::kUnconfirmed &&
        out.shared_completion != FunctionDeletionCompletion::kPending && out.shared_completion != FunctionDeletionCompletion::kUnknown)
      throw std::invalid_argument("unconfirmed outcome contradicts completion");
    if (out.outcome == FunctionDeletionOutcome::kRemoved) {
      auto valid = validate_success(out);
      if (!valid.ok()) return StatusOr<FunctionDeletionReport>::FromError(std::move(valid));
    }
    return StatusOr<FunctionDeletionReport>::FromValue(std::move(out));
  } catch (const std::exception& e) {
    return StatusOr<FunctionDeletionReport>::FromError(error_codes::kParseError, e.what());
  }
}
inline StatusOr<::libghidra::DeleteFunctionDefinitionRequest> request(const DeleteFunctionDefinitionRequest& q) {
  if (q.expected_context.binding_id.empty() || q.expected_context.binding_id.size() > 1024 ||
      !q.expected_context.modification_number || q.target.address_space_name.empty() ||
      q.target.address_space_name.size() > 256 || !q.target.entry_address)
    return StatusOr<::libghidra::DeleteFunctionDefinitionRequest>::FromError(error_codes::kInvalidArgument,
        "original context and exact qualified entry are required");
  if (q.preflight_profile_id != kSingleFunctionDeletionProfile)
    return StatusOr<::libghidra::DeleteFunctionDefinitionRequest>::FromError(error_codes::kNotSupported,
        "unsupported deletion preflight profile");
  ::libghidra::DeleteFunctionDefinitionRequest out;
  auto* e = out.mutable_expected_context();
  e->set_binding_id(q.expected_context.binding_id);
  e->set_modification_number(*q.expected_context.modification_number);
  out.mutable_target()->set_address_space_name(q.target.address_space_name);
  out.mutable_target()->set_entry_address(*q.target.entry_address);
  if (q.expected_symbol_id) out.set_expected_symbol_id(*q.expected_symbol_id);
  out.set_preflight_profile_id(q.preflight_profile_id);
  if (out.ByteSizeLong() > 8192)
    return StatusOr<::libghidra::DeleteFunctionDefinitionRequest>::FromError(error_codes::kInvalidArgument,
        "deletion request exceeds admission limit");
  return StatusOr<::libghidra::DeleteFunctionDefinitionRequest>::FromValue(std::move(out));
}
}  // namespace libghidra::client::deletion_wire
