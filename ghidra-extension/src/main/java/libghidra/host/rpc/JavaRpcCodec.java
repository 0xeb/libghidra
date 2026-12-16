// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.rpc;

import com.google.protobuf.Any;
import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.Message;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import libghidra.host.contract.JavaContract;
import libghidra.host.runtime.JavaOperations;
import libghidra.host.runtime.SessionRpcException;

/** Protobuf mapping stays at the RPC boundary, outside the runtime. */
final class JavaRpcCodec {
	private JavaRpcCodec() {}
	static libghidra.RpcResponse dispatch(libghidra.RpcRequest request, JavaOperations runtime)
	    throws InvalidProtocolBufferException {
		Message result;
		String name = request.getMethod().substring(request.getMethod().lastIndexOf('/') + 1);
		switch (name) {
			case "CreateJavaSession" -> {
				unpack(request, libghidra.CreateJavaSessionRequest.getDefaultInstance());
				result = libghidra.CreateJavaSessionResponse.newBuilder()
				             .setSession(session(runtime.createJavaSession(new JavaContract.CreateRequest())))
				             .build();
			}
			case "ListJavaSessions" -> {
				unpack(request, libghidra.ListJavaSessionsRequest.getDefaultInstance());
				var out = libghidra.ListJavaSessionsResponse.newBuilder();
				runtime.listJavaSessions(new JavaContract.ListRequest())
				    .forEach(s -> out.addSessions(session(s)));
				result = out.build();
			}
			case "ResetJavaSession" -> {
				var in = unpack(request, libghidra.ResetJavaSessionRequest.getDefaultInstance());
				result = libghidra.ResetJavaSessionResponse.newBuilder()
				             .setSession(session(runtime.resetJavaSession(
				                 new JavaContract.SessionRequest(in.getSessionId()))))
				             .build();
			}
			case "CloseJavaSession" -> {
				var in = unpack(request, libghidra.CloseJavaSessionRequest.getDefaultInstance());
				result = libghidra.CloseJavaSessionResponse.newBuilder()
				             .setClosed(
				                 runtime.closeJavaSession(new JavaContract.SessionRequest(in.getSessionId()))
				                     .closed())
				             .build();
			}
			case "ExecuteJava" -> {
				var in = unpack(request, libghidra.JavaExecutionRequest.getDefaultInstance());
				if (in.getInputCase() == libghidra.JavaExecutionRequest.InputCase.INPUT_NOT_SET
				    || in.getSerializedSize() > 8 * 1024 * 1024)
					throw SessionRpcException.invalidArgument("Java input is required and must fit in 8 MiB");
				int mode = in.getTransactionModeValue();
				if (mode < 0 || mode > 2)
					throw SessionRpcException.invalidArgument("unknown Java transaction mode");
				var args = new LinkedHashMap<String, JavaContract.Value>();
				in.getArgumentsMap().forEach((k, v) -> args.put(k, decode(v, 0)));
				List<JavaContract.SourceFile> files = new ArrayList<>();
				if (in.hasScript())
					for (var file : in.getScript().getFilesList())
						files.add(new JavaContract.SourceFile(file.getName(), file.getSource()));
				result = report(runtime.executeJava(
				    new JavaContract.Request(in.hasSnippet() ? in.getSnippet().getSource() : null,
				        in.hasScript() ? in.getScript().getEntryClass() : "", files, in.getSessionId(), args,
				        in.getScriptArgsList(), mode == 2, in.getTimeoutMs())));
			}
			default -> throw SessionRpcException.invalidArgument("unknown Java operation");
		}
		return libghidra.RpcResponse.newBuilder().setSuccess(true).setPayload(Any.pack(result)).build();
	}
	@SuppressWarnings("unchecked")
	private static <T extends Message> T unpack(libghidra.RpcRequest request, T empty)
	    throws InvalidProtocolBufferException {
		if (!request.hasPayload()
		    || (request.getPayload().getTypeUrl().isEmpty() && request.getPayload().getValue().isEmpty()))
			return empty;
		if (!request.getPayload().is(empty.getClass()))
			throw new InvalidProtocolBufferException("Java request payload has the wrong type");
		var input = request.getPayload().getValue().newCodedInput();
		// Every nested value has a list/object wrapper as well as its own message.
		input.setRecursionLimit(256);
		return (T) empty.getParserForType().parseFrom(input);
	}
	private static libghidra.JavaSessionInfo session(JavaContract.SessionInfo s) {
		return libghidra.JavaSessionInfo.newBuilder()
		    .setSessionId(s.sessionId())
		    .setProgramId(s.programId())
		    .setCreatedUnixMs(s.createdUnixMs())
		    .build();
	}
	static libghidra.JavaExecutionReport report(JavaContract.Report r) {
		var out = libghidra.JavaExecutionReport.newBuilder()
		              .setStdoutText(r.stdoutText())
		              .setStderrText(r.stderrText())
		              .setPhase(r.phase())
		              .setTransaction(r.transaction())
		              .setElapsedMs(r.elapsedMs())
		              .setStdoutTruncated(r.stdoutTruncated())
		              .setStderrTruncated(r.stderrTruncated());
		if (r.result() != null)
			out.setResult(encode(r.result()));
		for (var d : r.diagnostics())
			out.addDiagnostics(libghidra.JavaDiagnostic.newBuilder()
			        .setSourceName(d.sourceName())
			        .setSeverity(d.severity())
			        .setMessage(d.message())
			        .setLine(d.line())
			        .setColumn(d.column()));
		if (r.exception() != null)
			out.setException(libghidra.JavaException.newBuilder()
			        .setType(r.exception().type())
			        .setMessage(r.exception().message())
			        .setStackTrace(r.exception().stackTrace()));
		return out.build();
	}
	@SuppressWarnings("unchecked")
	private static libghidra.JavaValue encode(JavaContract.Value v) {
		var out = libghidra.JavaValue.newBuilder();
		switch (v.kind()) {
			case NULL -> out.setNullValue(true);
			case BOOL -> out.setBoolValue((Boolean) v.value());
			case INT -> out.setIntValue((Long) v.value());
			case UINT -> out.setUintValue(((BigInteger) v.value()).longValue());
			case DOUBLE -> out.setDoubleValue((Double) v.value());
			case STRING -> out.setStringValue((String) v.value());
			case BYTES -> out.setBytesValue(ByteString.copyFrom((byte[]) v.value()));
			case LIST -> {
				var list = libghidra.JavaValueList.newBuilder();
				for (var item : (List<JavaContract.Value>) v.value()) list.addValues(encode(item));
				out.setListValue(list);
			}
			case OBJECT -> {
				var object = libghidra.JavaValueObject.newBuilder();
				((Map<String, JavaContract.Value>) v.value())
				    .forEach((k, item) -> object.putValues(k, encode(item)));
				out.setObjectValue(object);
			}
		}
		return out.build();
	}
	private static JavaContract.Value decode(libghidra.JavaValue v, int depth) {
		if (depth > 64)
			throw SessionRpcException.invalidArgument("Java argument exceeds depth 64");
		return switch (v.getKindCase()) {
			case NULL_VALUE -> new JavaContract.Value(JavaContract.Kind.NULL, null);
			case BOOL_VALUE -> new JavaContract.Value(JavaContract.Kind.BOOL, v.getBoolValue());
			case INT_VALUE -> new JavaContract.Value(JavaContract.Kind.INT, v.getIntValue());
			case UINT_VALUE ->
				new JavaContract.Value(
				    JavaContract.Kind.UINT, new BigInteger(Long.toUnsignedString(v.getUintValue())));
			case DOUBLE_VALUE -> {
				if (!Double.isFinite(v.getDoubleValue()))
					throw SessionRpcException.invalidArgument("Java arguments must be finite");
				yield new JavaContract.Value(JavaContract.Kind.DOUBLE, v.getDoubleValue());
			}
			case STRING_VALUE -> new JavaContract.Value(JavaContract.Kind.STRING, v.getStringValue());
			case BYTES_VALUE ->
				new JavaContract.Value(JavaContract.Kind.BYTES, v.getBytesValue().toByteArray());
			case LIST_VALUE -> {
				var list = new ArrayList<JavaContract.Value>();
				for (var item : v.getListValue().getValuesList()) list.add(decode(item, depth + 1));
				yield new JavaContract.Value(JavaContract.Kind.LIST, list);
			}
			case OBJECT_VALUE -> {
				var map = new LinkedHashMap<String, JavaContract.Value>();
				v.getObjectValue().getValuesMap().forEach((k, item) -> map.put(k, decode(item, depth + 1)));
				yield new JavaContract.Value(JavaContract.Kind.OBJECT, map);
			}
			default -> throw SessionRpcException.invalidArgument("Java argument has no kind");
		};
	}
}
