# Copyright (c) 2024-2026 Elias Bachaalany
# SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#
# This file is licensed under the Human-Origin Source License v1.0.
# See LICENSE.

"""Error types for the libghidra Python client."""

from __future__ import annotations

from enum import Enum
from dataclasses import dataclass


@dataclass(frozen=True)
class RpcErrorDetails:
    """Lossless typed error bytes, including unrecognized future detail types."""

    type_url: str
    value: bytes


class ErrorCode(Enum):
    """Semantic error codes matching the RPC error protocol."""

    CONNECTION_FAILED = "connection_failed"
    TIMEOUT = "timeout"
    TRANSPORT_ERROR = "transport_error"
    BAD_REQUEST = "bad_request"
    UNAUTHORIZED = "unauthorized"
    FORBIDDEN = "forbidden"
    NOT_FOUND = "not_found"
    CONFLICT = "conflict"
    TOO_MANY_REQUESTS = "too_many_requests"
    INTERNAL_ERROR = "internal_error"
    BAD_GATEWAY = "bad_gateway"
    SERVICE_UNAVAILABLE = "service_unavailable"
    GATEWAY_TIMEOUT = "gateway_timeout"
    HTTP_ERROR = "http_error"
    ENCODE_ERROR = "encode_error"
    PARSE_ERROR = "parse_error"
    API_ERROR = "api_error"
    NOT_SUPPORTED = "not_supported"
    # No program is open. A missing item is not an error: the record is None.
    NOT_LOADED = "not_loaded"
    CONFIG_ERROR = "config_error"
    # The rest of the RPC vocabulary documented on RpcResponse.error_code (rpc.proto).
    # A write either has its effect or fails with one of these codes.
    UNMAPPED_ADDRESS = "unmapped_address"
    INVALID_ARGUMENT = "invalid_argument"
    DUPLICATE_NAME = "duplicate_name"
    UNINITIALIZED_MEMORY = "uninitialized_memory"
    ACCESS_CONFLICT = "access_conflict"
    ANALYSIS_RUNNING = "analysis_running"
    CANCELLED = "cancelled"
    UNKNOWN_METHOD = "unknown_method"
    INVALID_PAYLOAD = "invalid_payload"
    UNKNOWN_TYPE = "unknown_type"
    EXECUTION_ERROR = "execution_error"
    OTHER = "other"

    def is_retryable(self) -> bool:
        return self in {
            ErrorCode.CONNECTION_FAILED,
            ErrorCode.TIMEOUT,
            ErrorCode.TOO_MANY_REQUESTS,
            ErrorCode.INTERNAL_ERROR,
            ErrorCode.BAD_GATEWAY,
            ErrorCode.SERVICE_UNAVAILABLE,
            ErrorCode.GATEWAY_TIMEOUT,
        }

    @staticmethod
    def from_http_status(status: int) -> ErrorCode:
        return {
            400: ErrorCode.BAD_REQUEST,
            401: ErrorCode.UNAUTHORIZED,
            403: ErrorCode.FORBIDDEN,
            404: ErrorCode.NOT_FOUND,
            409: ErrorCode.CONFLICT,
            429: ErrorCode.TOO_MANY_REQUESTS,
            500: ErrorCode.INTERNAL_ERROR,
            502: ErrorCode.BAD_GATEWAY,
            503: ErrorCode.SERVICE_UNAVAILABLE,
            504: ErrorCode.GATEWAY_TIMEOUT,
        }.get(status, ErrorCode.HTTP_ERROR)

    @staticmethod
    def from_rpc_code(code: str) -> ErrorCode:
        try:
            return ErrorCode(code)
        except ValueError:
            return ErrorCode.OTHER


class GhidraError(Exception):
    """Exception raised by GhidraClient on RPC or transport errors."""

    def __init__(self, code: ErrorCode, message: str, *, details: object | None = None,
                 raw_details: RpcErrorDetails | None = None,
                 details_error: str | None = None, rpc_code: str | None = None) -> None:
        self.code = code
        self.message = message
        self.details = details
        self.raw_details = raw_details
        self.details_error = details_error
        self.rpc_code = rpc_code
        super().__init__(f"{code.value}: {message}")
