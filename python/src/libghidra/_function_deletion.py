# Copyright (c) 2024-2026 Elias Bachaalany
# SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
# See LICENSE.
"""Shared strict deletion wire semantics for sync/async clients."""

from . import functions_pb2
from .errors import ErrorCode, GhidraError, RpcErrorDetails
from .models import (
    DeleteFunctionDefinitionRequest, ExpectedProgramContext, QualifiedFunctionEntry,
    FunctionDeletionSubject, FunctionDeletionReport, FunctionDeletionPreflight,
    FunctionDeletionObservation as Observation, FunctionDeletionCompletion as Completion,
    FunctionDeletionOutcome as Outcome, FunctionDeletionReason as Reason,
    FunctionDeletionCancellation as Cancellation,
)

METHOD = "libghidra.FunctionsService/DeleteFunctionDefinition"
CAPABILITY = "functions.delete.single.shared.v1"
PROFILE = "programdb.delete.single.shared.p1"


def _uint64(value, label):
    if type(value) is not int or not 0 <= value <= (1 << 64) - 1:
        raise GhidraError(ErrorCode.INVALID_ARGUMENT, f"{label} requires a uint64 value")
    return value


def encode_request(request: DeleteFunctionDefinitionRequest):
    if not isinstance(request, DeleteFunctionDefinitionRequest):
        raise GhidraError(ErrorCode.INVALID_ARGUMENT, "typed deletion request is required")
    context, target = request.expected_context, request.target
    if (not isinstance(context, ExpectedProgramContext) or not isinstance(context.binding_id, str)
            or not context.binding_id.strip() or len(context.binding_id) > 1024
            or not isinstance(target, QualifiedFunctionEntry)
            or not isinstance(target.address_space_name, str) or not target.address_space_name.strip()
            or len(target.address_space_name) > 256):
        raise GhidraError(ErrorCode.INVALID_ARGUMENT, "original context and exact qualified entry are required")
    if len(context.binding_id.encode("utf-8")) > 1024 or len(target.address_space_name.encode("utf-8")) > 256:
        raise GhidraError(ErrorCode.INVALID_ARGUMENT, "source context or space name exceeds UTF-8 byte limit")
    if request.preflight_profile_id != PROFILE:
        raise GhidraError(ErrorCode.NOT_SUPPORTED, "unsupported deletion preflight profile")
    out = functions_pb2.DeleteFunctionDefinitionRequest(preflight_profile_id=PROFILE)
    out.expected_context.binding_id = context.binding_id
    out.expected_context.modification_number = _uint64(context.modification_number, "modification number")
    out.target.address_space_name = target.address_space_name
    out.target.entry_address = _uint64(target.entry_address, "entry address")
    if request.expected_symbol_id is not None:
        out.expected_symbol_id = _uint64(request.expected_symbol_id, "expected symbol ID")
    if out.ByteSize() > 8192:
        raise GhidraError(ErrorCode.INVALID_ARGUMENT, "deletion request exceeds admission limit")
    return out


def capability_ready(capabilities):
    matches = [cap for cap in capabilities if cap.id == CAPABILITY]
    if len(matches) != 1:
        raise GhidraError(ErrorCode.NOT_SUPPORTED, "positive single-deletion capability is required")
    if matches[0].status == "ready":
        return True
    if matches[0].status == "degraded":
        return False
    raise GhidraError(ErrorCode.NOT_SUPPORTED, "single definition deletion is unsupported")


def _context(value):
    if not value.binding_id.strip() or not value.HasField("modification_number"):
        raise ValueError("incomplete observed source context")
    return ExpectedProgramContext(value.binding_id, value.modification_number)


def _entry(value):
    if not value.address_space_name.strip() or not value.HasField("entry_address"):
        raise ValueError("incomplete observed qualified entry")
    return QualifiedFunctionEntry(value.address_space_name, value.entry_address)


def request_snapshot(value):
    return DeleteFunctionDefinitionRequest(_context(value.expected_context), _entry(value.target),
        value.expected_symbol_id if value.HasField("expected_symbol_id") else None, value.preflight_profile_id)


def decode_report(value):
    """Validate known states before exposing typed observations, including error reports."""
    try:
        report = FunctionDeletionReport(
            profile_id=value.profile_id if value.HasField("profile_id") else None,
            validated_context=_context(value.validated_context) if value.HasField("validated_context") else None,
            mutation_started=value.mutation_started if value.HasField("mutation_started") else None,
            target_observation=Observation(value.target_observation),
            observed_context=_context(value.observed_context) if value.HasField("observed_context") else None,
            observed_function_id=value.observed_function_id if value.HasField("observed_function_id") else None,
            shared_completion=Completion(value.shared_completion), outcome=Outcome(value.outcome),
            reason=Reason(value.reason), cancellation=Cancellation(value.cancellation) if value.HasField("cancellation") else None,
        )
        if value.HasField("original_subject"):
            subject = value.original_subject
            if not subject.HasField("entry") or not subject.HasField("symbol_id") or report.validated_context is None:
                raise ValueError("incomplete original subject")
            report.original_subject = FunctionDeletionSubject(_entry(subject.entry), subject.symbol_id)
        if value.HasField("preflight"):
            facts = value.preflight
            report.preflight = FunctionDeletionPreflight(**{
                name: getattr(facts, name) if facts.HasField(name) else None
                for name in FunctionDeletionPreflight.__dataclass_fields__
            })
        if report.profile_id is not None and report.profile_id != PROFILE:
            raise ValueError("unknown checked deletion profile")
        if report.target_observation == Observation.UNOBSERVED:
            if report.observed_function_id is not None:
                raise ValueError("unobserved target has an observed ID")
        elif report.observed_context is None:
            raise ValueError("target observation has no coherent context")
        elif (report.target_observation == Observation.PRESENT) != (report.observed_function_id is not None):
            raise ValueError("target presence contradicts observed ID")
        if (report.validated_context is not None and report.observed_context is not None
                and report.validated_context.binding_id != report.observed_context.binding_id):
            raise ValueError("observations cross source bindings")
        if report.mutation_started is True and report.shared_completion == Completion.NOT_STARTED:
            raise ValueError("mutation contradicts transaction phase")
        if report.cancellation == Cancellation.HONORED_BEFORE_MUTATION and report.mutation_started is not False:
            raise ValueError("clean cancellation requires known pre-mutation phase")
        if report.cancellation == Cancellation.DEFERRED and report.mutation_started is not True:
            raise ValueError("deferred cancellation requires mutation phase")
        if report.outcome in (Outcome.REJECTED_BEFORE_MUTATION, Outcome.CANCELLED_BEFORE_MUTATION):
            if report.mutation_started is not False:
                raise ValueError("rejection has no known pre-mutation phase")
        if report.outcome in (Outcome.UNCONFIRMED, Outcome.ROLLED_BACK, Outcome.PARTIAL_OR_UNKNOWN):
            if report.mutation_started is not True:
                raise ValueError("mutation outcome has no known mutation phase")
        if report.outcome == Outcome.ROLLED_BACK and report.shared_completion != Completion.ROLLED_BACK:
            raise ValueError("rollback outcome has no matching completion")
        if report.outcome == Outcome.UNCONFIRMED and report.shared_completion not in (Completion.PENDING, Completion.UNKNOWN):
            raise ValueError("unconfirmed outcome contradicts completion")
        if report.outcome == Outcome.REMOVED:
            require_success(report)
        return report
    except (ValueError, TypeError, AttributeError) as error:
        raise GhidraError(ErrorCode.PARSE_ERROR, f"invalid deletion report: {error}") from error


def require_success(report, request=None):
    valid = (report.outcome == Outcome.REMOVED and report.mutation_started is True
             and report.profile_id == PROFILE and report.reason == Reason.UNKNOWN
             and report.validated_context is not None and report.original_subject is not None
             and report.target_observation == Observation.ABSENT and report.observed_function_id is None
             and report.observed_context is not None and report.shared_completion == Completion.FINALIZED
             and report.cancellation != Cancellation.HONORED_BEFORE_MUTATION)
    if request is not None:
        valid = (valid and report.validated_context == request.expected_context
                 and report.profile_id == request.preflight_profile_id
                 and report.original_subject.entry == request.target
                 and (request.expected_symbol_id is None or report.original_subject.symbol_id == request.expected_symbol_id))
    if not valid:
        raise GhidraError(ErrorCode.PARSE_ERROR, "invalid successful deletion receipt; mutation outcome is uncertain")
    return report


def error_from_envelope(envelope, code, message):
    """Keep legacy code/message while retaining typed details and unknown wire bytes."""
    raw = details = details_error = None
    if envelope.HasField("error_details"):
        any_value = envelope.error_details
        raw = RpcErrorDetails(any_value.type_url, bytes(any_value.value))
        if any_value.Is(functions_pb2.FunctionDeletionReport.DESCRIPTOR):
            try:
                value = functions_pb2.FunctionDeletionReport()
                if not any_value.Unpack(value):
                    raise ValueError("wrong deletion error detail type")
                details = decode_report(value)
            except Exception as error:
                details_error = str(error)
    return GhidraError(code, message, details=details, raw_details=raw, details_error=details_error,
                       rpc_code=envelope.error_code)
