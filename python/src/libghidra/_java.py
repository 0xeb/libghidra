# Copyright (c) 2024-2026 Elias Bachaalany
# SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#
# This file is licensed under the Human-Origin Source License v1.0.
# See LICENSE.
"""Typed Java execution wire helpers shared by sync and async clients."""

from __future__ import annotations

import math

from google.protobuf.message import DecodeError

from . import java_pb2, models as m
from .errors import ErrorCode, GhidraError

CREATE_METHOD = "libghidra.JavaService/CreateJavaSession"
LIST_METHOD = "libghidra.JavaService/ListJavaSessions"
RESET_METHOD = "libghidra.JavaService/ResetJavaSession"
CLOSE_METHOD = "libghidra.JavaService/CloseJavaSession"
EXECUTE_METHOD = "libghidra.JavaService/ExecuteJava"

MAX_DEPTH = 64
MAX_REQUEST_BYTES = 8 * 1024 * 1024
INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1
UINT64_MAX = (1 << 64) - 1


def mutation(method: str) -> bool:
    return method.startswith("libghidra.JavaService/") and method != LIST_METHOD


def _check_depth(depth: int) -> None:
    if depth > MAX_DEPTH:
        raise ValueError(f"Java value exceeds depth {MAX_DEPTH}")


def _validate_utf8(text: str, label: str = "Java string") -> str:
    if not isinstance(text, str):
        raise ValueError(f"{label} must be str")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ValueError(f"invalid UTF-8 {label}") from error
    return text


def _validate_uint64(value: int, label: str) -> int:
    if type(value) is not int or not (0 <= value <= UINT64_MAX):
        raise ValueError(f"{label} must be an unsigned 64-bit integer")
    return value


def encode_value(value: m.JavaValue, out: java_pb2.JavaValue, depth: int = 0) -> None:
    _check_depth(depth)
    if not isinstance(value, m.JavaValue):
        raise ValueError("JavaValue required")
    kind = value.kind
    raw = value.value
    if kind is m.JavaValueKind.NULL:
        out.null_value = True
    elif kind is m.JavaValueKind.BOOL:
        if type(raw) is not bool:
            raise ValueError("JavaValueKind.BOOL requires bool")
        out.bool_value = raw
    elif kind is m.JavaValueKind.INT:
        if type(raw) is not int or not (INT64_MIN <= raw <= INT64_MAX):
            raise ValueError("JavaValueKind.INT requires signed 64-bit int")
        out.int_value = raw
    elif kind is m.JavaValueKind.UINT:
        out.uint_value = _validate_uint64(raw, "JavaValueKind.UINT")
    elif kind is m.JavaValueKind.DOUBLE:
        if type(raw) not in (int, float) or not math.isfinite(float(raw)):
            raise ValueError("Java value must be finite")
        out.double_value = float(raw)
    elif kind is m.JavaValueKind.STRING:
        out.string_value = _validate_utf8(raw)
    elif kind is m.JavaValueKind.BYTES:
        if not isinstance(raw, (bytes, bytearray)):
            raise ValueError("JavaValueKind.BYTES requires bytes")
        out.bytes_value = bytes(raw)
    elif kind is m.JavaValueKind.LIST:
        if not isinstance(raw, (list, tuple)):
            raise ValueError("JavaValueKind.LIST requires sequence of JavaValue")
        lst = out.list_value
        for item in raw:
            encode_value(item, lst.values.add(), depth + 1)
    elif kind is m.JavaValueKind.OBJECT:
        if not isinstance(raw, dict):
            raise ValueError("JavaValueKind.OBJECT requires dict[str, JavaValue]")
        obj = out.object_value.values
        for key, item in raw.items():
            _validate_utf8(key, "Java object key")
            encode_value(item, obj[key], depth + 1)
    else:
        raise ValueError(f"unsupported JavaValueKind: {kind!r}")


def decode_value(pb_value: java_pb2.JavaValue, depth: int = 0) -> m.JavaValue:
    _check_depth(depth)
    which = pb_value.WhichOneof("kind")
    if which == "null_value":
        return m.JavaValue.null()
    if which == "bool_value":
        return m.JavaValue.bool_(pb_value.bool_value)
    if which == "int_value":
        return m.JavaValue.int_(pb_value.int_value)
    if which == "uint_value":
        return m.JavaValue.uint_(pb_value.uint_value)
    if which == "double_value":
        if not math.isfinite(pb_value.double_value):
            raise ValueError("non-finite Java value")
        return m.JavaValue.double_(pb_value.double_value)
    if which == "string_value":
        return m.JavaValue.string_(pb_value.string_value)
    if which == "bytes_value":
        return m.JavaValue.bytes_(bytes(pb_value.bytes_value))
    if which == "list_value":
        return m.JavaValue.list_([
            decode_value(item, depth + 1) for item in pb_value.list_value.values
        ])
    if which == "object_value":
        return m.JavaValue.object_({
            key: decode_value(item, depth + 1)
            for key, item in pb_value.object_value.values.items()
        })
    raise ValueError("Java value has no kind")


def encode_request(spec: m.JavaExecutionRequest) -> java_pb2.JavaExecutionRequest:
    try:
        if not isinstance(spec, m.JavaExecutionRequest):
            raise ValueError("JavaExecutionRequest required")
        req = java_pb2.JavaExecutionRequest()
        if isinstance(spec.input, m.JavaSnippet):
            req.snippet.source = _validate_utf8(spec.input.source, "Java snippet")
        elif isinstance(spec.input, m.JavaScriptSource):
            req.script.entry_class = _validate_utf8(spec.input.entry_class, "entry_class")
            for source_file in spec.input.files:
                if not isinstance(source_file, m.JavaSourceFile):
                    raise ValueError("JavaSourceFile required")
                item = req.script.files.add()
                item.name = _validate_utf8(source_file.name, "source file name")
                item.source = _validate_utf8(source_file.source, "source file content")
        else:
            raise ValueError("JavaSnippet or JavaScriptSource required")
        req.session_id = _validate_utf8(spec.session_id, "session_id")
        if not isinstance(spec.transaction_mode, m.JavaTransactionMode):
            raise ValueError("JavaTransactionMode required")
        req.transaction_mode = int(spec.transaction_mode)
        req.timeout_ms = _validate_uint64(spec.timeout_ms, "timeout_ms")
        for arg in spec.script_args:
            req.script_args.append(_validate_utf8(arg, "script_arg"))
        if not isinstance(spec.arguments, dict):
            raise ValueError("arguments must be dict[str, JavaValue]")
        for key, value in spec.arguments.items():
            _validate_utf8(key, "argument key")
            encode_value(value, req.arguments[key])
        if req.ByteSize() > MAX_REQUEST_BYTES:
            raise ValueError("Java request exceeds 8 MiB")
        return req
    except ValueError as error:
        raise GhidraError(ErrorCode.INVALID_ARGUMENT, str(error)) from error


def decode_session(pb_session: java_pb2.JavaSessionInfo) -> m.JavaSessionInfo:
    return m.JavaSessionInfo(
        session_id=pb_session.session_id,
        program_id=pb_session.program_id,
        created_unix_ms=pb_session.created_unix_ms,
    )


def decode_report(pb_report: java_pb2.JavaExecutionReport) -> m.JavaExecutionReport:
    try:
        result = decode_value(pb_report.result) if pb_report.HasField("result") else None
        diagnostics = [
            m.JavaDiagnostic(
                source_name=d.source_name,
                severity=d.severity,
                message=d.message,
                line=d.line,
                column=d.column,
            )
            for d in pb_report.diagnostics
        ]
        exception = (
            m.JavaException(
                type=pb_report.exception.type,
                message=pb_report.exception.message,
                stack_trace=pb_report.exception.stack_trace,
            )
            if pb_report.HasField("exception")
            else None
        )
        return m.JavaExecutionReport(
            result=result,
            stdout_text=pb_report.stdout_text,
            stderr_text=pb_report.stderr_text,
            diagnostics=diagnostics,
            exception=exception,
            phase=pb_report.phase,
            transaction=pb_report.transaction,
            elapsed_ms=pb_report.elapsed_ms,
            stdout_truncated=pb_report.stdout_truncated,
            stderr_truncated=pb_report.stderr_truncated,
        )
    except (ValueError, DecodeError) as error:
        raise GhidraError(ErrorCode.INVALID_PAYLOAD, str(error)) from error


def attach_error_details(envelope, error: GhidraError) -> None:
    if not envelope.HasField("error_details"):
        return
    detail = envelope.error_details
    if not detail.Is(java_pb2.JavaExecutionReport.DESCRIPTOR):
        return
    pb_report = java_pb2.JavaExecutionReport()
    try:
        if not detail.Unpack(pb_report):
            raise ValueError("invalid Java error details")
    except (DecodeError, ValueError) as problem:
        raise GhidraError(ErrorCode.INVALID_PAYLOAD, "invalid Java error details") from problem
    error.details = decode_report(pb_report)
