# Copyright (c) 2024-2026 Elias Bachaalany
# SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
# See LICENSE.
"""Strict scalar coverage and originating annotation receipts, shared by both clients."""
from . import functions_pb2 as pb, models as m
from . import _function_deletion as deletion
from .errors import ErrorCode, GhidraError

WRITE_METHOD = "libghidra.FunctionsService/SetFunctionNoReturn"
READ_METHOD = "libghidra.FunctionsService/GetFunctionFacts"
WRITE_PROFILE = "programdb.function.no_return.shared.p1"
READ_PROFILE = "programdb.function.scalar.p1"
WRITE_CAPABILITY = "functions.no_return.guarded.shared.v1"
READ_CAPABILITY = "functions.facts.scalar.v1"


def strict(method):
    return method in (WRITE_METHOD, READ_METHOD, deletion.METHOD)


def mutation(method):
    return method in (WRITE_METHOD, deletion.METHOD)


def _text(value, limit):
    if not isinstance(value, str) or not 0 < len(value) <= limit or not value.strip():
        return False
    try:
        return len(value.encode("utf-8")) <= limit
    except UnicodeError:
        return False


def encode(q):
    write = isinstance(q, m.SetFunctionNoReturnRequest)
    if not write and not isinstance(q, m.GetFunctionFactsRequest):
        raise GhidraError(ErrorCode.INVALID_ARGUMENT, "typed function request required")
    e, target = q.expected_context, q.target
    if (not isinstance(e, m.ExpectedProgramContext) or not _text(e.binding_id, 1024)
            or not isinstance(target, m.QualifiedFunctionEntry) or not _text(target.address_space_name, 256)):
        raise GhidraError(ErrorCode.INVALID_ARGUMENT, "original context and exact qualified target required")
    profile = WRITE_PROFILE if write else READ_PROFILE
    if q.profile_id != profile:
        raise GhidraError(ErrorCode.NOT_SUPPORTED, "unsupported function profile")
    out = pb.SetFunctionNoReturnRequest() if write else pb.GetFunctionFactsRequest()
    out.profile_id = profile
    out.expected_context.binding_id = e.binding_id
    out.expected_context.modification_number = deletion._uint64(e.modification_number, "modification number")
    out.target.address_space_name = target.address_space_name
    out.target.entry_address = deletion._uint64(target.entry_address, "entry address")
    if q.expected_symbol_id is not None:
        out.expected_symbol_id = deletion._uint64(q.expected_symbol_id, "symbol ID")
    if write:
        if type(q.desired_no_return) is not bool or (q.expected_no_return is not None and type(q.expected_no_return) is not bool):
            raise GhidraError(ErrorCode.INVALID_ARGUMENT, "presence-aware boolean annotation required")
        out.desired_no_return = q.desired_no_return
        if q.expected_no_return is not None:
            out.expected_no_return = q.expected_no_return
    else:
        if (not isinstance(q.groups, (tuple, list)) or not isinstance(q.required_groups, (tuple, list))
                or not 1 <= len(q.groups) <= 4 or len(q.required_groups) > 4):
            raise GhidraError(ErrorCode.INVALID_ARGUMENT, "at most four explicit facts groups required")
        groups, required = tuple(q.groups), tuple(q.required_groups)
        if (not 1 <= len(groups) <= 4 or len(required) > 4 or any(type(g) is not m.FunctionFactsGroup or g == 0 for g in groups + required)
                or len(set(groups)) != len(groups) or len(set(required)) != len(required) or not set(required) <= set(groups)):
            raise GhidraError(ErrorCode.INVALID_ARGUMENT, "distinct known groups and required subset expected")
        out.groups.extend(groups)
        out.required_groups.extend(required)
    if out.ByteSize() > 8192:
        raise GhidraError(ErrorCode.INVALID_ARGUMENT, "function request exceeds admission limit")
    return out


def capability(caps, write):
    matches = [c for c in caps if c.id == (WRITE_CAPABILITY if write else READ_CAPABILITY)]
    if len(matches) == 1 and matches[0].status == "ready":
        return
    code = ErrorCode.ACCESS_CONFLICT if len(matches) == 1 and matches[0].status == "degraded" else ErrorCode.NOT_SUPPORTED
    raise GhidraError(code, "positive qualified function capability required")


def _decode(p):
    """Convert only this version's declared model fields, retaining scalar presence."""
    name = p.DESCRIPTOR.name
    if name == "ExpectedProgramContext":
        if not _text(p.binding_id, 1024) or not p.HasField("modification_number"):
            raise ValueError("incomplete observed context")
        return m.ExpectedProgramContext(p.binding_id, p.modification_number)
    if name == "QualifiedFunctionEntry":
        if not _text(p.address_space_name, 256) or not p.HasField("entry_address"):
            raise ValueError("incomplete observed entry")
        return m.QualifiedFunctionEntry(p.address_space_name, p.entry_address)
    cls = getattr(m, name)
    values = {}
    for field in p.DESCRIPTOR.fields:
        value = getattr(p, field.name)
        repeated = getattr(field, "is_repeated", None)
        if repeated is None:
            repeated = field.label == field.LABEL_REPEATED
        if repeated:
            values[field.name] = tuple(_decode(v) for v in value)
        elif field.enum_type is not None:
            values[field.name] = getattr(m, field.enum_type.name)(value)
        elif p.HasField(field.name):
            values[field.name] = _decode(value) if field.message_type else value
    return cls(**values)


def decode(p):
    try:
        if p.ByteSize() > 16384:
            raise ValueError("report exceeds qualified bound")
        r = _decode(p)
        expected = WRITE_PROFILE if isinstance(r, m.NoReturnMutationReport) else READ_PROFILE
        if r.profile_id is not None and r.profile_id != expected:
            raise ValueError("unknown checked profile")
        for subject in (r.subject, r.effective_owner):
            if subject is not None and (subject.entry is None or subject.symbol_id is None or r.validated_context is None):
                raise ValueError("incomplete observed subject")
        if r.validated_context and r.observed_context and r.validated_context.binding_id != r.observed_context.binding_id:
            raise ValueError("cross-binding observation")
        if isinstance(r, m.NoReturnMutationReport):
            if r.observation == m.NoReturnObservation.UNOBSERVED:
                if any(v is not None for v in (r.observed_context, r.observed_function_id, r.observed_no_return)):
                    raise ValueError("unobserved target has facts")
            elif (r.observed_context is None or (r.observation == m.NoReturnObservation.PRESENT) != (r.observed_function_id is not None)
                  or (r.observation == m.NoReturnObservation.PRESENT) != (r.observed_no_return is not None)):
                raise ValueError("observation presence contradiction")
            if r.mutation_started is True and r.completion == m.NoReturnCompletion.NOT_ENTERED:
                raise ValueError("mutation without own entry")
            if r.cancellation == m.NoReturnCancellation.HONORED_BEFORE_DECISION and r.mutation_started is not False:
                raise ValueError("clean cancellation lacks known phase")
            if r.outcome in (m.NoReturnOutcome.REJECTED_BEFORE_MUTATION, m.NoReturnOutcome.CANCELLED_BEFORE_DECISION) and r.mutation_started is not False:
                raise ValueError("clean rejection lacks known phase")
            if r.outcome in (m.NoReturnOutcome.PARTIAL_OR_UNKNOWN, m.NoReturnOutcome.UNCONFIRMED) and r.mutation_started is not True:
                raise ValueError("uncertain outcome lacks mutation phase")
            if r.outcome == m.NoReturnOutcome.UNCONFIRMED and r.completion not in (m.NoReturnCompletion.UNKNOWN, m.NoReturnCompletion.PENDING_SHARED):
                raise ValueError("unconfirmed completion contradiction")
            if r.outcome in (m.NoReturnOutcome.UNCHANGED_OBSERVED, m.NoReturnOutcome.CHANGED_FINALIZED):
                require_success(r)
        else:
            if len(r.groups) > 4 or len({g.group for g in r.groups}) != len(r.groups):
                raise ValueError("invalid coverage groups")
            for g in r.groups:
                if g.group == m.FunctionFactsGroup.UNKNOWN:
                    raise ValueError("unknown group")
                if g.coverage == m.FunctionFactsCoverage.COMPLETE:
                    if g.group == m.FunctionFactsGroup.ANNOTATIONS:
                        if g.annotations is None or g.annotations.no_return is None or g.abi_scalars is not None:
                            raise ValueError("incomplete annotation group")
                    elif g.group == m.FunctionFactsGroup.ABI_SCALARS:
                        a = g.abi_scalars
                        if a is None or g.annotations is not None or any(getattr(a, f) is None for f in a.__dataclass_fields__):
                            raise ValueError("incomplete ABI scalars")
                        state = m.FunctionPurgeState.KNOWN if a.native_is_valid else m.FunctionPurgeState.UNKNOWN if a.raw_stack_purge == 0x7fffffff else m.FunctionPurgeState.INVALID
                        if (a.native_is_valid != (a.raw_stack_purge <= 0xffffff) or a.purge_state != state
                                or not _text(a.calling_convention_name, 256) or not _text(a.signature_source, 64)):
                            raise ValueError("inconsistent native ABI scalars")
                    else:
                        raise ValueError("rich group outside profile")
                elif g.annotations is not None or g.abi_scalars is not None:
                    raise ValueError("uncovered group has data")
        return r
    except (ValueError, TypeError, AttributeError) as error:
        raise GhidraError(ErrorCode.PARSE_ERROR, f"invalid function report: {error}; outcome uncertain") from error


def require_success(r, q=None):
    base = (r.profile_id == WRITE_PROFILE and r.reason == m.FunctionAnnotationReason.UNKNOWN
            and r.validated_context is not None and r.observed_context is not None
            and r.validated_context.binding_id == r.observed_context.binding_id
            and r.subject is not None and r.subject == r.effective_owner and r.subject.symbol_id is not None
            and r.before_no_return is not None and r.observed_no_return is not None
            and r.observation == m.NoReturnObservation.PRESENT and r.observed_function_id == r.subject.symbol_id
            and r.postcondition == m.NoReturnPostcondition.SATISFIED and r.analysis == m.FunctionAnnotationAnalysis.NOT_AWAITED
            and r.cancellation in (m.NoReturnCancellation.NOT_OBSERVED_AT_DECISION, m.NoReturnCancellation.DEFERRED_AFTER_DECISION)
            and r.checks is not None and all(getattr(r.checks, f) == m.FunctionFactsCoverage.COMPLETE for f in r.checks.__dataclass_fields__))
    if base and q is not None:
        base = (q.profile_id == r.profile_id and _decode(q.expected_context) == r.validated_context
                and _decode(q.target) == r.subject.entry and q.desired_no_return == r.observed_no_return
                and (not q.HasField("expected_symbol_id") or q.expected_symbol_id == r.subject.symbol_id)
                and (not q.HasField("expected_no_return") or q.expected_no_return == r.before_no_return))
    unchanged = (base and r.outcome == m.NoReturnOutcome.UNCHANGED_OBSERVED and r.mutation_started is False
                 and r.completion == m.NoReturnCompletion.NOT_ENTERED and r.before_no_return == r.observed_no_return
                 and r.validated_context == r.observed_context)
    changed = (base and r.outcome == m.NoReturnOutcome.CHANGED_FINALIZED and r.mutation_started is True
               and r.completion == m.NoReturnCompletion.FINALIZED_SHARED and r.before_no_return != r.observed_no_return)
    if not (unchanged or changed):
        raise GhidraError(ErrorCode.PARSE_ERROR, "invalid originating NoReturn receipt; outcome uncertain")
    return r


def require_facts(r, q):
    valid = (r.profile_id == q.profile_id and r.reason == m.FunctionAnnotationReason.UNKNOWN
             and _decode(q.expected_context) == r.validated_context == r.observed_context
             and r.subject is not None and r.subject == r.effective_owner and r.subject.symbol_id is not None
             and _decode(q.target) == r.subject.entry
             and (not q.HasField("expected_symbol_id") or q.expected_symbol_id == r.subject.symbol_id) and len(r.groups) == 4)
    for g in r.groups:
        expected = (m.FunctionFactsCoverage.NOT_REQUESTED if g.group not in q.groups else m.FunctionFactsCoverage.COMPLETE
                    if g.group in (m.FunctionFactsGroup.ANNOTATIONS, m.FunctionFactsGroup.ABI_SCALARS) else m.FunctionFactsCoverage.UNAVAILABLE_PROFILE)
        valid = valid and g.coverage == expected and (g.group not in q.required_groups or g.coverage == m.FunctionFactsCoverage.COMPLETE)
    if not valid:
        raise GhidraError(ErrorCode.PARSE_ERROR, "invalid originating scalar-facts report")
    return r


def error_from_envelope(envelope, code, message):
    error = deletion.error_from_envelope(envelope, code, message)
    if envelope.HasField("error_details"):
        detail = envelope.error_details
        for cls in (pb.NoReturnMutationReport, pb.FunctionFactsReport):
            if detail.Is(cls.DESCRIPTOR):
                try:
                    value = cls()
                    if not detail.Unpack(value):
                        raise ValueError("wrong function error detail type")
                    error.details = decode(value)
                except Exception as problem:
                    error.details_error = str(problem)
    return error
