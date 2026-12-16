// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.contract;

import java.util.List;
import java.util.Map;

public final class JavaContract {
	private JavaContract() {}
	public enum Kind { NULL, BOOL, INT, UINT, DOUBLE, STRING, BYTES, LIST, OBJECT }
	public record Value(Kind kind, Object value) {}
	public record SourceFile(String name, String source) {}
	public record Request(String snippet, String entryClass, List<SourceFile> files, String sessionId,
	    Map<String, Value> arguments, List<String> scriptArgs, boolean preview, long timeoutMs) {}
	public record Diagnostic(String sourceName, String severity, String message, long line, long column) {}
	public record ExceptionInfo(String type, String message, String stackTrace) {}
	public record Report(Value result, String stdoutText, String stderrText, List<Diagnostic> diagnostics,
	    ExceptionInfo exception, String phase, String transaction, long elapsedMs, boolean stdoutTruncated,
	    boolean stderrTruncated) {}
	public record SessionInfo(String sessionId, long programId, long createdUnixMs) {}
	public record CreateRequest() {}
	public record ListRequest() {}
	public record SessionRequest(String sessionId) {}
	public record CloseResponse(boolean closed) {}
}
