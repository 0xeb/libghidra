// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
use crate::error::{Error, ErrorCode, ErrorDetails, Result, RpcErrorDetails};
use crate::models::*;
use crate::proto::libghidra as pb;
use prost::Message;

pub(crate) const METHOD: &str = "libghidra.FunctionsService/DeleteFunctionDefinition";
pub(crate) const REPORT_TYPE: &str = "libghidra.FunctionDeletionReport";

fn invalid(message: &str) -> Error {
    Error::new(
        ErrorCode::ParseError,
        format!("invalid deletion report: {message}"),
    )
}
fn context(value: pb::ExpectedProgramContext) -> Result<ExpectedProgramContext> {
    if value.binding_id.trim().is_empty() || value.modification_number.is_none() {
        return Err(invalid("incomplete observed context"));
    }
    Ok(ExpectedProgramContext {
        binding_id: value.binding_id,
        modification_number: value.modification_number,
    })
}
fn entry(value: pb::QualifiedFunctionEntry) -> Result<QualifiedFunctionEntry> {
    if value.address_space_name.trim().is_empty() || value.entry_address.is_none() {
        return Err(invalid("incomplete qualified entry"));
    }
    Ok(QualifiedFunctionEntry {
        address_space_name: value.address_space_name,
        entry_address: value.entry_address,
    })
}
pub(crate) fn encode(
    request: &DeleteFunctionDefinitionRequest,
) -> Result<pb::DeleteFunctionDefinitionRequest> {
    if request.expected_context.binding_id.trim().is_empty()
        || request.expected_context.binding_id.len() > 1024
        || request.expected_context.modification_number.is_none()
        || request.target.address_space_name.trim().is_empty()
        || request.target.address_space_name.len() > 256
        || request.target.entry_address.is_none()
    {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "original context and exact qualified entry are required",
        ));
    }
    if request.preflight_profile_id != SINGLE_FUNCTION_DELETION_PROFILE {
        return Err(Error::new(
            ErrorCode::NotSupported,
            "unsupported deletion preflight profile",
        ));
    }
    let out = pb::DeleteFunctionDefinitionRequest {
        expected_context: Some(pb::ExpectedProgramContext {
            binding_id: request.expected_context.binding_id.clone(),
            modification_number: request.expected_context.modification_number,
        }),
        target: Some(pb::QualifiedFunctionEntry {
            address_space_name: request.target.address_space_name.clone(),
            entry_address: request.target.entry_address,
        }),
        expected_symbol_id: request.expected_symbol_id,
        preflight_profile_id: request.preflight_profile_id.clone(),
    };
    if out.encoded_len() > 8192 {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "deletion request exceeds admission limit",
        ));
    }
    Ok(out)
}

pub(crate) fn decode(value: pb::FunctionDeletionReport) -> Result<FunctionDeletionReport> {
    use FunctionDeletionCancellation as X;
    use FunctionDeletionCompletion as C;
    use FunctionDeletionObservation as O;
    use FunctionDeletionOutcome as U;
    use FunctionDeletionReason as R;
    let observation = match value.target_observation {
        0 => O::Unobserved,
        1 => O::Present,
        2 => O::Absent,
        _ => return Err(invalid("unknown target observation")),
    };
    let completion = match value.shared_completion {
        0 => C::Unknown,
        1 => C::NotStarted,
        2 => C::Finalized,
        3 => C::Pending,
        4 => C::RolledBack,
        _ => return Err(invalid("unknown completion")),
    };
    let outcome = match value.outcome {
        0 => U::Unknown,
        1 => U::RejectedBeforeMutation,
        2 => U::CancelledBeforeMutation,
        3 => U::Removed,
        4 => U::Unconfirmed,
        5 => U::RolledBack,
        6 => U::PartialOrUnknown,
        _ => return Err(invalid("unknown outcome")),
    };
    let reason = match value.reason {
        0 => R::Unknown,
        1 => R::ProfileUnsupported,
        2 => R::DependencyPresent,
        3 => R::PreflightLimit,
        4 => R::ContextMismatch,
        5 => R::ExpectedIdMismatch,
        6 => R::NativeFailure,
        7 => R::Busy,
        8 => R::InvalidRequest,
        9 => R::Cancelled,
        10 => R::MissingTarget,
        _ => return Err(invalid("unknown reason")),
    };
    let cancellation = value
        .cancellation
        .map(|v| match v {
            0 => Ok(X::Unobserved),
            1 => Ok(X::HonoredBeforeMutation),
            2 => Ok(X::Deferred),
            _ => Err(invalid("unknown cancellation")),
        })
        .transpose()?;
    let validated_context = value.validated_context.map(context).transpose()?;
    let observed_context = value.observed_context.map(context).transpose()?;
    let original_subject = match value.original_subject {
        Some(s) => Some(FunctionDeletionSubject {
            entry: entry(s.entry.ok_or_else(|| invalid("missing subject entry"))?)?,
            symbol_id: s
                .symbol_id
                .ok_or_else(|| invalid("missing actual symbol ID"))?,
        }),
        None => None,
    };
    let report = FunctionDeletionReport {
        profile_id: value.profile_id,
        validated_context,
        original_subject,
        mutation_started: value.mutation_started,
        target_observation: observation,
        observed_context,
        observed_function_id: value.observed_function_id,
        shared_completion: completion,
        outcome,
        reason,
        cancellation,
        preflight: value.preflight.map(|p| FunctionDeletionPreflight {
            children_examined: p.children_examined,
            references_counted: p.references_counted,
            body_records_examined: p.body_records_examined,
            tag_mappings_examined: p.tag_mappings_examined,
            address_symbols_examined: p.address_symbols_examined,
            incoming_thunk_present: p.incoming_thunk_present,
        }),
    };
    if report
        .profile_id
        .as_ref()
        .is_some_and(|p| p != SINGLE_FUNCTION_DELETION_PROFILE)
    {
        return Err(invalid("unknown checked profile"));
    }
    if report.original_subject.is_some() && report.validated_context.is_none() {
        return Err(invalid("subject has no validated context"));
    }
    if observation == O::Unobserved {
        if report.observed_function_id.is_some() {
            return Err(invalid("unobserved target has an ID"));
        }
    } else if report.observed_context.is_none()
        || (observation == O::Present) != report.observed_function_id.is_some()
    {
        return Err(invalid("target observation contradicts context or ID"));
    }
    if let (Some(e), Some(r)) = (&report.validated_context, &report.observed_context) {
        if e.binding_id != r.binding_id {
            return Err(invalid("observations cross bindings"));
        }
    }
    if report.mutation_started == Some(true) && completion == C::NotStarted {
        return Err(invalid("mutation contradicts transaction phase"));
    }
    if cancellation == Some(X::HonoredBeforeMutation) && report.mutation_started != Some(false) {
        return Err(invalid("clean cancellation lacks pre-mutation phase"));
    }
    if cancellation == Some(X::Deferred) && report.mutation_started != Some(true) {
        return Err(invalid("deferred cancellation lacks mutation phase"));
    }
    if matches!(
        outcome,
        U::RejectedBeforeMutation | U::CancelledBeforeMutation
    ) && report.mutation_started != Some(false)
    {
        return Err(invalid("rejection lacks pre-mutation phase"));
    }
    if matches!(
        outcome,
        U::Unconfirmed | U::RolledBack | U::PartialOrUnknown
    ) && report.mutation_started != Some(true)
    {
        return Err(invalid("outcome lacks mutation phase"));
    }
    if outcome == U::RolledBack && completion != C::RolledBack {
        return Err(invalid("rollback lacks matching completion"));
    }
    if outcome == U::Unconfirmed && !matches!(completion, C::Unknown | C::Pending) {
        return Err(invalid("unconfirmed outcome contradicts completion"));
    }
    if outcome == U::Removed {
        validate_success(&report, None)?;
    }
    Ok(report)
}

pub(crate) fn validate_success(
    report: &FunctionDeletionReport,
    request: Option<&DeleteFunctionDefinitionRequest>,
) -> Result<()> {
    if report.outcome != FunctionDeletionOutcome::Removed
        || report.mutation_started != Some(true)
        || report.profile_id.as_deref() != Some(SINGLE_FUNCTION_DELETION_PROFILE)
        || report.reason != FunctionDeletionReason::Unknown
        || report.validated_context.is_none()
        || report.original_subject.is_none()
        || report.target_observation != FunctionDeletionObservation::Absent
        || report.observed_function_id.is_some()
        || report.observed_context.is_none()
        || report.shared_completion != FunctionDeletionCompletion::Finalized
        || report.cancellation == Some(FunctionDeletionCancellation::HonoredBeforeMutation)
    {
        return Err(invalid(
            "successful receipt incomplete; mutation outcome uncertain",
        ));
    }
    if let Some(q) = request {
        let e = report.validated_context.as_ref().unwrap();
        let subject = report.original_subject.as_ref().unwrap();
        if e.binding_id != q.expected_context.binding_id
            || e.modification_number != q.expected_context.modification_number
            || report.profile_id.as_ref() != Some(&q.preflight_profile_id)
            || subject.entry != q.target
            || q.expected_symbol_id
                .is_some_and(|id| id != subject.symbol_id)
        {
            return Err(invalid(
                "successful receipt does not match original request",
            ));
        }
    }
    Ok(())
}

pub(crate) fn preserve_error(error: &mut Error, details: prost_types::Any) {
    error.raw_details = Some(Box::new(RpcErrorDetails {
        type_url: details.type_url.clone(),
        value: details.value.clone(),
    }));
    if details.type_url.rsplit('/').next() == Some(REPORT_TYPE) {
        match pb::FunctionDeletionReport::decode(details.value.as_slice())
            .map_err(|e| invalid(&e.to_string()))
            .and_then(decode)
        {
            Ok(report) => error.details = Some(ErrorDetails::FunctionDeletion(Box::new(report))),
            Err(e) => error.details_error = Some(e.to_string()),
        }
    }
}
