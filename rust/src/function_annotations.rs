// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
use crate::error::{Error, ErrorCode, ErrorDetails, Result};
use crate::models::*;
use crate::proto::libghidra as pb;
use prost::Message;
pub(crate) const WRITE_METHOD: &str = "libghidra.FunctionsService/SetFunctionNoReturn";
pub(crate) const READ_METHOD: &str = "libghidra.FunctionsService/GetFunctionFacts";
fn bad(message: &str) -> Error {
    Error::new(
        ErrorCode::ParseError,
        format!("invalid function report: {message}; outcome uncertain"),
    )
}
pub(crate) fn strict(method: &str) -> bool {
    matches!(method, WRITE_METHOD | READ_METHOD) || method == crate::function_deletion::METHOD
}
pub(crate) fn mutation(method: &str) -> bool {
    method == WRITE_METHOD || method == crate::function_deletion::METHOD
}
pub(crate) fn report_type(method: &str) -> Option<&'static str> {
    match method {
        WRITE_METHOD => Some("libghidra.NoReturnMutationReport"),
        READ_METHOD => Some("libghidra.FunctionFactsReport"),
        crate::function_deletion::METHOD => Some(crate::function_deletion::REPORT_TYPE),
        _ => None,
    }
}
fn text(s: &str, n: usize) -> bool {
    s.len() <= n && !s.trim().is_empty()
}
fn context(p: pb::ExpectedProgramContext) -> Result<ExpectedProgramContext> {
    if !text(&p.binding_id, 1024) || p.modification_number.is_none() {
        return Err(bad("incomplete context"));
    }
    Ok(ExpectedProgramContext {
        binding_id: p.binding_id,
        modification_number: p.modification_number,
    })
}
fn entry(p: pb::QualifiedFunctionEntry) -> Result<QualifiedFunctionEntry> {
    if !text(&p.address_space_name, 256) || p.entry_address.is_none() {
        return Err(bad("incomplete entry"));
    }
    Ok(QualifiedFunctionEntry {
        address_space_name: p.address_space_name,
        entry_address: p.entry_address,
    })
}
fn enum_function_facts_group(v: i32) -> Result<FunctionFactsGroup> {
    match v {
        0 => Ok(FunctionFactsGroup::Unknown),
        1 => Ok(FunctionFactsGroup::Annotations),
        2 => Ok(FunctionFactsGroup::AbiScalars),
        3 => Ok(FunctionFactsGroup::FrameExtents),
        4 => Ok(FunctionFactsGroup::SignatureStorage),
        _ => Err(bad("unknown critical enum")),
    }
}
fn enum_function_facts_coverage(v: i32) -> Result<FunctionFactsCoverage> {
    match v {
        0 => Ok(FunctionFactsCoverage::Unknown),
        1 => Ok(FunctionFactsCoverage::NotRequested),
        2 => Ok(FunctionFactsCoverage::Complete),
        3 => Ok(FunctionFactsCoverage::UnavailableProfile),
        _ => Err(bad("unknown critical enum")),
    }
}
fn enum_function_purge_state(v: i32) -> Result<FunctionPurgeState> {
    match v {
        0 => Ok(FunctionPurgeState::Unknown),
        1 => Ok(FunctionPurgeState::Known),
        2 => Ok(FunctionPurgeState::Invalid),
        _ => Err(bad("unknown critical enum")),
    }
}
fn enum_no_return_observation(v: i32) -> Result<NoReturnObservation> {
    match v {
        0 => Ok(NoReturnObservation::Unobserved),
        1 => Ok(NoReturnObservation::Present),
        2 => Ok(NoReturnObservation::Absent),
        _ => Err(bad("unknown critical enum")),
    }
}
fn enum_no_return_postcondition(v: i32) -> Result<NoReturnPostcondition> {
    match v {
        0 => Ok(NoReturnPostcondition::Unobserved),
        1 => Ok(NoReturnPostcondition::Satisfied),
        2 => Ok(NoReturnPostcondition::Mismatched),
        _ => Err(bad("unknown critical enum")),
    }
}
fn enum_no_return_completion(v: i32) -> Result<NoReturnCompletion> {
    match v {
        0 => Ok(NoReturnCompletion::Unknown),
        1 => Ok(NoReturnCompletion::NotEntered),
        2 => Ok(NoReturnCompletion::PendingShared),
        3 => Ok(NoReturnCompletion::FinalizedShared),
        _ => Err(bad("unknown critical enum")),
    }
}
fn enum_no_return_outcome(v: i32) -> Result<NoReturnOutcome> {
    match v {
        0 => Ok(NoReturnOutcome::Unknown),
        1 => Ok(NoReturnOutcome::UnchangedObserved),
        2 => Ok(NoReturnOutcome::ChangedFinalized),
        3 => Ok(NoReturnOutcome::RejectedBeforeMutation),
        4 => Ok(NoReturnOutcome::CancelledBeforeDecision),
        5 => Ok(NoReturnOutcome::Unconfirmed),
        6 => Ok(NoReturnOutcome::PartialOrUnknown),
        _ => Err(bad("unknown critical enum")),
    }
}
fn enum_function_annotation_reason(v: i32) -> Result<FunctionAnnotationReason> {
    match v {
        0 => Ok(FunctionAnnotationReason::Unknown),
        1 => Ok(FunctionAnnotationReason::InvalidRequest),
        2 => Ok(FunctionAnnotationReason::ProfileUnsupported),
        3 => Ok(FunctionAnnotationReason::UnmappedTarget),
        4 => Ok(FunctionAnnotationReason::MissingExactTarget),
        5 => Ok(FunctionAnnotationReason::ContextMismatch),
        6 => Ok(FunctionAnnotationReason::IdMismatch),
        7 => Ok(FunctionAnnotationReason::ExpectedValueMismatch),
        8 => Ok(FunctionAnnotationReason::OutgoingThunk),
        9 => Ok(FunctionAnnotationReason::IncomingDependency),
        10 => Ok(FunctionAnnotationReason::CoverageUnavailable),
        11 => Ok(FunctionAnnotationReason::LimitExceeded),
        12 => Ok(FunctionAnnotationReason::Busy),
        13 => Ok(FunctionAnnotationReason::InconsistentState),
        14 => Ok(FunctionAnnotationReason::Cancelled),
        15 => Ok(FunctionAnnotationReason::NativeFailure),
        16 => Ok(FunctionAnnotationReason::PostconditionFailed),
        17 => Ok(FunctionAnnotationReason::CompletionUnconfirmed),
        _ => Err(bad("unknown critical enum")),
    }
}
fn enum_no_return_cancellation(v: i32) -> Result<NoReturnCancellation> {
    match v {
        0 => Ok(NoReturnCancellation::Unknown),
        1 => Ok(NoReturnCancellation::NotObservedAtDecision),
        2 => Ok(NoReturnCancellation::HonoredBeforeDecision),
        3 => Ok(NoReturnCancellation::DeferredAfterDecision),
        _ => Err(bad("unknown critical enum")),
    }
}
fn enum_function_annotation_analysis(v: i32) -> Result<FunctionAnnotationAnalysis> {
    match v {
        0 => Ok(FunctionAnnotationAnalysis::Unknown),
        1 => Ok(FunctionAnnotationAnalysis::NotAwaited),
        _ => Err(bad("unknown critical enum")),
    }
}
fn decode_function_annotation_subject(
    p: pb::FunctionAnnotationSubject,
) -> Result<FunctionAnnotationSubject> {
    Ok(FunctionAnnotationSubject {
        entry: p.entry.map(entry).transpose()?,
        symbol_id: p.symbol_id,
    })
}
fn decode_function_annotation_facts(
    p: pb::FunctionAnnotationFacts,
) -> Result<FunctionAnnotationFacts> {
    Ok(FunctionAnnotationFacts {
        no_return: p.no_return,
    })
}
fn decode_function_abi_scalars(p: pb::FunctionAbiScalars) -> Result<FunctionAbiScalars> {
    Ok(FunctionAbiScalars {
        raw_stack_purge: p.raw_stack_purge,
        native_is_valid: p.native_is_valid,
        purge_state: enum_function_purge_state(p.purge_state)?,
        custom_variable_storage: p.custom_variable_storage,
        var_args: p.var_args,
        calling_convention_name: p.calling_convention_name,
        signature_source: p.signature_source,
    })
}
fn decode_function_group_facts(p: pb::FunctionGroupFacts) -> Result<FunctionGroupFacts> {
    Ok(FunctionGroupFacts {
        group: enum_function_facts_group(p.group)?,
        coverage: enum_function_facts_coverage(p.coverage)?,
        annotations: p
            .annotations
            .map(decode_function_annotation_facts)
            .transpose()?,
        abi_scalars: p.abi_scalars.map(decode_function_abi_scalars).transpose()?,
    })
}
fn decode_function_facts_report(p: pb::FunctionFactsReport) -> Result<FunctionFactsReport> {
    Ok(FunctionFactsReport {
        profile_id: p.profile_id,
        validated_context: p.validated_context.map(context).transpose()?,
        subject: p
            .subject
            .map(decode_function_annotation_subject)
            .transpose()?,
        effective_owner: p
            .effective_owner
            .map(decode_function_annotation_subject)
            .transpose()?,
        observed_context: p.observed_context.map(context).transpose()?,
        groups: p
            .groups
            .into_iter()
            .map(decode_function_group_facts)
            .collect::<Result<Vec<_>>>()?,
        reason: enum_function_annotation_reason(p.reason)?,
    })
}
fn decode_no_return_checks(p: pb::NoReturnChecks) -> Result<NoReturnChecks> {
    Ok(NoReturnChecks {
        identity_profile: enum_function_facts_coverage(p.identity_profile)?,
        dependency_admission: enum_function_facts_coverage(p.dependency_admission)?,
        prior_annotation: enum_function_facts_coverage(p.prior_annotation)?,
        postcondition: enum_function_facts_coverage(p.postcondition)?,
    })
}
fn decode_no_return_mutation_report(
    p: pb::NoReturnMutationReport,
) -> Result<NoReturnMutationReport> {
    Ok(NoReturnMutationReport {
        profile_id: p.profile_id,
        validated_context: p.validated_context.map(context).transpose()?,
        subject: p
            .subject
            .map(decode_function_annotation_subject)
            .transpose()?,
        effective_owner: p
            .effective_owner
            .map(decode_function_annotation_subject)
            .transpose()?,
        before_no_return: p.before_no_return,
        mutation_started: p.mutation_started,
        observation: enum_no_return_observation(p.observation)?,
        observed_context: p.observed_context.map(context).transpose()?,
        observed_function_id: p.observed_function_id,
        observed_no_return: p.observed_no_return,
        postcondition: enum_no_return_postcondition(p.postcondition)?,
        checks: p.checks.map(decode_no_return_checks).transpose()?,
        completion: enum_no_return_completion(p.completion)?,
        outcome: enum_no_return_outcome(p.outcome)?,
        reason: enum_function_annotation_reason(p.reason)?,
        cancellation: enum_no_return_cancellation(p.cancellation)?,
        analysis: enum_function_annotation_analysis(p.analysis)?,
    })
}
fn identity(
    e: &ExpectedProgramContext,
    t: &QualifiedFunctionEntry,
    profile: &str,
    expected: &str,
) -> Result<()> {
    if !text(&e.binding_id, 1024)
        || e.modification_number.is_none()
        || !text(&t.address_space_name, 256)
        || t.entry_address.is_none()
    {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "original context and exact qualified entry required",
        ));
    }
    if profile != expected {
        return Err(Error::new(
            ErrorCode::NotSupported,
            "unsupported function profile",
        ));
    }
    Ok(())
}
fn wire_context(e: &ExpectedProgramContext) -> pb::ExpectedProgramContext {
    pb::ExpectedProgramContext {
        binding_id: e.binding_id.clone(),
        modification_number: e.modification_number,
    }
}
fn wire_entry(t: &QualifiedFunctionEntry) -> pb::QualifiedFunctionEntry {
    pb::QualifiedFunctionEntry {
        address_space_name: t.address_space_name.clone(),
        entry_address: t.entry_address,
    }
}
pub(crate) fn encode_write(
    q: &SetFunctionNoReturnRequest,
) -> Result<pb::SetFunctionNoReturnRequest> {
    identity(
        &q.expected_context,
        &q.target,
        &q.profile_id,
        FUNCTION_NO_RETURN_PROFILE,
    )?;
    if q.desired_no_return.is_none() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "desired boolean presence required",
        ));
    }
    let p = pb::SetFunctionNoReturnRequest {
        expected_context: Some(wire_context(&q.expected_context)),
        target: Some(wire_entry(&q.target)),
        expected_symbol_id: q.expected_symbol_id,
        profile_id: q.profile_id.clone(),
        desired_no_return: q.desired_no_return,
        expected_no_return: q.expected_no_return,
    };
    if p.encoded_len() > 8192 {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "annotation request limit",
        ));
    }
    Ok(p)
}
pub(crate) fn encode_read(q: &GetFunctionFactsRequest) -> Result<pb::GetFunctionFactsRequest> {
    identity(
        &q.expected_context,
        &q.target,
        &q.profile_id,
        FUNCTION_FACTS_PROFILE,
    )?;
    if q.groups.is_empty() || q.groups.len() > 4 || q.required_groups.len() > 4 {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "at most four explicit facts groups required",
        ));
    }
    let groups: Vec<i32> = q.groups.iter().map(|g| *g as i32).collect();
    let required: Vec<i32> = q.required_groups.iter().map(|g| *g as i32).collect();
    let distinct = |v: &Vec<i32>| {
        v.iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == v.len()
    };
    if groups.is_empty()
        || groups.len() > 4
        || required.len() > 4
        || !distinct(&groups)
        || !distinct(&required)
        || groups.contains(&0)
        || !required.iter().all(|g| groups.contains(g))
    {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "distinct known groups and required subset expected",
        ));
    }
    let p = pb::GetFunctionFactsRequest {
        expected_context: Some(wire_context(&q.expected_context)),
        target: Some(wire_entry(&q.target)),
        expected_symbol_id: q.expected_symbol_id,
        profile_id: q.profile_id.clone(),
        groups,
        required_groups: required,
    };
    if p.encoded_len() > 8192 {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "facts request limit",
        ));
    }
    Ok(p)
}
fn subjects(
    e: &Option<ExpectedProgramContext>,
    s: &Option<FunctionAnnotationSubject>,
    owner: &Option<FunctionAnnotationSubject>,
) -> Result<()> {
    for a in [s, owner].into_iter().flatten() {
        if a.entry.is_none() || a.symbol_id.is_none() || e.is_none() {
            return Err(bad("incomplete actual subject"));
        }
    }
    Ok(())
}
pub(crate) fn decode_write(p: pb::NoReturnMutationReport) -> Result<NoReturnMutationReport> {
    if p.encoded_len() > 16384 {
        return Err(bad("report limit"));
    }
    let r = decode_no_return_mutation_report(p)?;
    if r.profile_id
        .as_ref()
        .is_some_and(|p| p != FUNCTION_NO_RETURN_PROFILE)
    {
        return Err(bad("unknown checked profile"));
    }
    subjects(&r.validated_context, &r.subject, &r.effective_owner)?;
    if let (Some(e), Some(o)) = (&r.validated_context, &r.observed_context) {
        if e.binding_id != o.binding_id {
            return Err(bad("cross-binding observation"));
        }
    }
    if r.observation == NoReturnObservation::Unobserved {
        if r.observed_context.is_some()
            || r.observed_function_id.is_some()
            || r.observed_no_return.is_some()
        {
            return Err(bad("unobserved target has facts"));
        }
    } else if r.observed_context.is_none()
        || (r.observation == NoReturnObservation::Present) != r.observed_function_id.is_some()
        || (r.observation == NoReturnObservation::Present) != r.observed_no_return.is_some()
    {
        return Err(bad("observation presence contradiction"));
    }
    if r.mutation_started == Some(true) && r.completion == NoReturnCompletion::NotEntered {
        return Err(bad("mutation without own entry"));
    }
    if r.cancellation == NoReturnCancellation::HonoredBeforeDecision
        && r.mutation_started != Some(false)
    {
        return Err(bad("cancellation phase contradiction"));
    }
    if matches!(
        r.outcome,
        NoReturnOutcome::RejectedBeforeMutation | NoReturnOutcome::CancelledBeforeDecision
    ) && r.mutation_started != Some(false)
    {
        return Err(bad("clean rejection lacks phase"));
    }
    if matches!(
        r.outcome,
        NoReturnOutcome::PartialOrUnknown | NoReturnOutcome::Unconfirmed
    ) && r.mutation_started != Some(true)
    {
        return Err(bad("uncertain outcome lacks phase"));
    }
    if r.outcome == NoReturnOutcome::Unconfirmed
        && !matches!(
            r.completion,
            NoReturnCompletion::Unknown | NoReturnCompletion::PendingShared
        )
    {
        return Err(bad("unconfirmed completion contradiction"));
    }
    if matches!(
        r.outcome,
        NoReturnOutcome::UnchangedObserved | NoReturnOutcome::ChangedFinalized
    ) {
        valid_write(&r, None)?;
    }
    Ok(r)
}
pub(crate) fn valid_write(
    r: &NoReturnMutationReport,
    q: Option<&SetFunctionNoReturnRequest>,
) -> Result<()> {
    let (Some(e), Some(o), Some(s), Some(owner), Some(checks)) = (
        &r.validated_context,
        &r.observed_context,
        &r.subject,
        &r.effective_owner,
        &r.checks,
    ) else {
        return Err(bad("missing receipt authority"));
    };
    let mut valid = r.profile_id.as_deref() == Some(FUNCTION_NO_RETURN_PROFILE)
        && s == owner
        && s.symbol_id.is_some()
        && s.entry.is_some()
        && e.modification_number.is_some()
        && o.modification_number.is_some()
        && e.binding_id == o.binding_id
        && r.before_no_return.is_some()
        && r.observed_no_return.is_some()
        && r.observation == NoReturnObservation::Present
        && r.observed_function_id == s.symbol_id
        && r.postcondition == NoReturnPostcondition::Satisfied
        && r.reason == FunctionAnnotationReason::Unknown
        && r.analysis == FunctionAnnotationAnalysis::NotAwaited
        && matches!(
            r.cancellation,
            NoReturnCancellation::NotObservedAtDecision
                | NoReturnCancellation::DeferredAfterDecision
        )
        && [
            checks.identity_profile,
            checks.dependency_admission,
            checks.prior_annotation,
            checks.postcondition,
        ]
        .iter()
        .all(|c| *c == FunctionFactsCoverage::Complete);
    if let Some(q) = q {
        valid = valid
            && q.desired_no_return.is_some()
            && q.expected_context == *e
            && s.entry.as_ref() == Some(&q.target)
            && q.profile_id == r.profile_id.as_deref().unwrap_or("")
            && q.desired_no_return == r.observed_no_return
            && (q.expected_symbol_id.is_none() || q.expected_symbol_id == s.symbol_id)
            && (q.expected_no_return.is_none() || q.expected_no_return == r.before_no_return);
    }
    let unchanged = valid
        && r.outcome == NoReturnOutcome::UnchangedObserved
        && r.mutation_started == Some(false)
        && r.completion == NoReturnCompletion::NotEntered
        && r.before_no_return == r.observed_no_return
        && e == o;
    let changed = valid
        && r.outcome == NoReturnOutcome::ChangedFinalized
        && r.mutation_started == Some(true)
        && r.completion == NoReturnCompletion::FinalizedShared
        && r.before_no_return != r.observed_no_return;
    if !unchanged && !changed {
        return Err(bad("invalid originating NoReturn receipt"));
    }
    Ok(())
}
pub(crate) fn decode_read(p: pb::FunctionFactsReport) -> Result<FunctionFactsReport> {
    if p.encoded_len() > 16384 {
        return Err(bad("report limit"));
    }
    let r = decode_function_facts_report(p)?;
    if r.profile_id
        .as_ref()
        .is_some_and(|p| p != FUNCTION_FACTS_PROFILE)
    {
        return Err(bad("unknown checked facts profile"));
    }
    subjects(&r.validated_context, &r.subject, &r.effective_owner)?;
    if let (Some(e), Some(o)) = (&r.validated_context, &r.observed_context) {
        if e.binding_id != o.binding_id {
            return Err(bad("cross-binding observation"));
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    if r.groups.len() > 4 {
        return Err(bad("too many coverage groups"));
    }
    for g in &r.groups {
        if g.group == FunctionFactsGroup::Unknown || !seen.insert(g.group as i32) {
            return Err(bad("duplicate/unknown group"));
        }
        if g.coverage == FunctionFactsCoverage::Complete {
            match g.group {
                FunctionFactsGroup::Annotations => {
                    if g.annotations.as_ref().and_then(|a| a.no_return).is_none()
                        || g.abi_scalars.is_some()
                    {
                        return Err(bad("incomplete annotation group"));
                    }
                }
                FunctionFactsGroup::AbiScalars => {
                    let Some(a) = &g.abi_scalars else {
                        return Err(bad("missing ABI group"));
                    };
                    let (Some(raw), Some(valid), Some(_), Some(_), Some(cc), Some(source)) = (
                        a.raw_stack_purge,
                        a.native_is_valid,
                        a.custom_variable_storage,
                        a.var_args,
                        &a.calling_convention_name,
                        &a.signature_source,
                    ) else {
                        return Err(bad("incomplete ABI scalars"));
                    };
                    let state = if valid {
                        FunctionPurgeState::Known
                    } else if raw == i32::MAX {
                        FunctionPurgeState::Unknown
                    } else {
                        FunctionPurgeState::Invalid
                    };
                    if g.annotations.is_some()
                        || valid != (raw <= 0xffffff)
                        || state != a.purge_state
                        || !text(cc, 256)
                        || !text(source, 64)
                    {
                        return Err(bad("inconsistent native ABI scalars"));
                    }
                }
                _ => return Err(bad("rich group outside profile")),
            }
        } else if g.annotations.is_some() || g.abi_scalars.is_some() {
            return Err(bad("uncovered group has data"));
        }
    }
    Ok(r)
}
pub(crate) fn valid_read(r: &FunctionFactsReport, q: &GetFunctionFactsRequest) -> Result<()> {
    let (Some(e), Some(o), Some(s), Some(owner)) = (
        &r.validated_context,
        &r.observed_context,
        &r.subject,
        &r.effective_owner,
    ) else {
        return Err(bad("missing facts authority"));
    };
    let mut valid = r.profile_id.as_deref() == Some(q.profile_id.as_str())
        && r.reason == FunctionAnnotationReason::Unknown
        && q.expected_context == *e
        && e == o
        && s == owner
        && s.symbol_id.is_some()
        && s.entry.as_ref() == Some(&q.target)
        && (q.expected_symbol_id.is_none() || q.expected_symbol_id == s.symbol_id)
        && r.groups.len() == 4;
    for g in &r.groups {
        let expected = if !q.groups.contains(&g.group) {
            FunctionFactsCoverage::NotRequested
        } else if matches!(
            g.group,
            FunctionFactsGroup::Annotations | FunctionFactsGroup::AbiScalars
        ) {
            FunctionFactsCoverage::Complete
        } else {
            FunctionFactsCoverage::UnavailableProfile
        };
        valid = valid
            && g.coverage == expected
            && (!q.required_groups.contains(&g.group)
                || g.coverage == FunctionFactsCoverage::Complete);
    }
    if !valid {
        return Err(bad("invalid originating facts report"));
    }
    Ok(())
}
pub(crate) fn preserve_error(error: &mut Error, details: prost_types::Any) {
    crate::function_deletion::preserve_error(error, details.clone());
    if matches!(
        details.type_url.rsplit('/').next(),
        Some("libghidra.NoReturnMutationReport" | "libghidra.FunctionFactsReport")
    ) && details.value.len() > 16384
    {
        error.details_error = Some("function report exceeds qualified wire bound".into());
        return;
    }
    let decoded = match details.type_url.rsplit('/').next() {
        Some("libghidra.NoReturnMutationReport") => Some(
            pb::NoReturnMutationReport::decode(details.value.as_slice())
                .map_err(|_| bad("malformed annotation details"))
                .and_then(decode_write)
                .map(|r| ErrorDetails::NoReturn(Box::new(r))),
        ),
        Some("libghidra.FunctionFactsReport") => Some(
            pb::FunctionFactsReport::decode(details.value.as_slice())
                .map_err(|_| bad("malformed facts details"))
                .and_then(decode_read)
                .map(|r| ErrorDetails::FunctionFacts(Box::new(r))),
        ),
        _ => None,
    };
    if let Some(result) = decoded {
        match result {
            Ok(r) => error.details = Some(r),
            Err(e) => error.details_error = Some(e.message),
        }
    }
}
