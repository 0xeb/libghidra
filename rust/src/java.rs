// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::collections::{BTreeMap, HashMap};

use prost::Message;

use crate::error::{Error, ErrorCode, ErrorDetails, Result};
use crate::models::{
    JavaDiagnostic, JavaException, JavaExecutionInput, JavaExecutionReport, JavaExecutionRequest,
    JavaSessionInfo, JavaTransactionMode, JavaValue,
};
use crate::proto::libghidra as pb;

pub(crate) const LIST_METHOD: &str = "libghidra.JavaService/ListJavaSessions";
const MAX_DEPTH: usize = 64;
const MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;

pub(crate) fn mutation(method: &str) -> bool {
    method.starts_with("libghidra.JavaService/") && method != LIST_METHOD
}

fn check_depth(depth: usize, code: ErrorCode) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(Error::new(
            code,
            format!("Java value exceeds depth {MAX_DEPTH}"),
        ));
    }
    Ok(())
}

pub(crate) fn encode_value(value: &JavaValue, depth: usize) -> Result<pb::JavaValue> {
    check_depth(depth, ErrorCode::InvalidArgument)?;
    let kind = match value {
        JavaValue::Null => pb::java_value::Kind::NullValue(true),
        JavaValue::Bool(v) => pb::java_value::Kind::BoolValue(*v),
        JavaValue::Int(v) => pb::java_value::Kind::IntValue(*v),
        JavaValue::Uint(v) => pb::java_value::Kind::UintValue(*v),
        JavaValue::Double(v) => {
            if !v.is_finite() {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "Java value must be finite",
                ));
            }
            pb::java_value::Kind::DoubleValue(*v)
        }
        JavaValue::String(v) => pb::java_value::Kind::StringValue(v.clone()),
        JavaValue::Bytes(v) => pb::java_value::Kind::BytesValue(v.clone()),
        JavaValue::List(items) => {
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                values.push(encode_value(item, depth + 1)?);
            }
            pb::java_value::Kind::ListValue(pb::JavaValueList { values })
        }
        JavaValue::Object(entries) => {
            let mut values = HashMap::with_capacity(entries.len());
            for (key, item) in entries {
                let _ = values.insert(key.clone(), encode_value(item, depth + 1)?);
            }
            pb::java_value::Kind::ObjectValue(pb::JavaValueObject { values })
        }
    };
    Ok(pb::JavaValue { kind: Some(kind) })
}

pub(crate) fn decode_value(value: pb::JavaValue, depth: usize) -> Result<JavaValue> {
    check_depth(depth, ErrorCode::InvalidPayload)?;
    match value.kind {
        Some(pb::java_value::Kind::NullValue(_)) => Ok(JavaValue::Null),
        Some(pb::java_value::Kind::BoolValue(v)) => Ok(JavaValue::Bool(v)),
        Some(pb::java_value::Kind::IntValue(v)) => Ok(JavaValue::Int(v)),
        Some(pb::java_value::Kind::UintValue(v)) => Ok(JavaValue::Uint(v)),
        Some(pb::java_value::Kind::DoubleValue(v)) => {
            if !v.is_finite() {
                return Err(Error::new(
                    ErrorCode::InvalidPayload,
                    "non-finite Java value",
                ));
            }
            Ok(JavaValue::Double(v))
        }
        Some(pb::java_value::Kind::StringValue(v)) => Ok(JavaValue::String(v)),
        Some(pb::java_value::Kind::BytesValue(v)) => Ok(JavaValue::Bytes(v)),
        Some(pb::java_value::Kind::ListValue(list)) => {
            let mut out = Vec::with_capacity(list.values.len());
            for item in list.values {
                out.push(decode_value(item, depth + 1)?);
            }
            Ok(JavaValue::List(out))
        }
        Some(pb::java_value::Kind::ObjectValue(object)) => {
            let mut out = BTreeMap::new();
            for (key, item) in object.values {
                let _ = out.insert(key, decode_value(item, depth + 1)?);
            }
            Ok(JavaValue::Object(out))
        }
        None => Err(Error::new(
            ErrorCode::InvalidPayload,
            "Java value has no kind",
        )),
    }
}

pub(crate) fn encode_request(spec: &JavaExecutionRequest) -> Result<pb::JavaExecutionRequest> {
    let input = match &spec.input {
        JavaExecutionInput::Snippet(snippet) => {
            pb::java_execution_request::Input::Snippet(pb::JavaSnippet {
                source: snippet.source.clone(),
            })
        }
        JavaExecutionInput::Script(script) => {
            pb::java_execution_request::Input::Script(pb::JavaScriptSource {
                entry_class: script.entry_class.clone(),
                files: script
                    .files
                    .iter()
                    .map(|f| pb::JavaSourceFile {
                        name: f.name.clone(),
                        source: f.source.clone(),
                    })
                    .collect(),
            })
        }
    };
    let mut arguments = HashMap::with_capacity(spec.arguments.len());
    for (key, value) in &spec.arguments {
        let _ = arguments.insert(key.clone(), encode_value(value, 0)?);
    }
    let transaction_mode = match spec.transaction_mode {
        JavaTransactionMode::Unspecified => pb::JavaTransactionMode::Unspecified as i32,
        JavaTransactionMode::Commit => pb::JavaTransactionMode::Commit as i32,
        JavaTransactionMode::Preview => pb::JavaTransactionMode::Preview as i32,
    };
    let request = pb::JavaExecutionRequest {
        input: Some(input),
        session_id: spec.session_id.clone(),
        arguments,
        script_args: spec.script_args.clone(),
        transaction_mode,
        timeout_ms: spec.timeout_ms,
    };
    if request.encoded_len() > MAX_REQUEST_BYTES {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "Java request exceeds 8 MiB",
        ));
    }
    Ok(request)
}

pub(crate) fn decode_session(value: pb::JavaSessionInfo) -> JavaSessionInfo {
    JavaSessionInfo {
        session_id: value.session_id,
        program_id: value.program_id,
        created_unix_ms: value.created_unix_ms,
    }
}

pub(crate) fn decode_report(value: pb::JavaExecutionReport) -> Result<JavaExecutionReport> {
    let result = value.result.map(|item| decode_value(item, 0)).transpose()?;
    let diagnostics = value
        .diagnostics
        .into_iter()
        .map(|d| JavaDiagnostic {
            source_name: d.source_name,
            severity: d.severity,
            message: d.message,
            line: d.line,
            column: d.column,
        })
        .collect();
    let exception = value.exception.map(|e| JavaException {
        r#type: e.r#type,
        message: e.message,
        stack_trace: e.stack_trace,
    });
    Ok(JavaExecutionReport {
        result,
        stdout_text: value.stdout_text,
        stderr_text: value.stderr_text,
        diagnostics,
        exception,
        phase: value.phase,
        transaction: value.transaction,
        elapsed_ms: value.elapsed_ms,
        stdout_truncated: value.stdout_truncated,
        stderr_truncated: value.stderr_truncated,
    })
}

pub(crate) fn attach_error_details(error: &mut Error, details: &prost_types::Any) -> Result<()> {
    if details.type_url.rsplit('/').next() != Some("libghidra.JavaExecutionReport") {
        return Ok(());
    }
    let pb_report = pb::JavaExecutionReport::decode(details.value.as_slice())
        .map_err(|_| Error::new(ErrorCode::InvalidPayload, "invalid Java error details"))?;
    let report = decode_report(pb_report)?;
    error.details = Some(ErrorDetails::JavaExecution(Box::new(report)));
    Ok(())
}
