// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.rpc;

import com.google.protobuf.Any;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.Message;
import libghidra.host.contract.UiContract;
import libghidra.host.runtime.SessionRpcException;
import libghidra.host.runtime.UiOperations;

/** Protobuf mapping for UiService stays at the RPC boundary, outside the runtime. */
final class UiRpcCodec {
	private UiRpcCodec() {}

	static libghidra.RpcResponse dispatch(libghidra.RpcRequest request, UiOperations runtime)
			throws InvalidProtocolBufferException {
		Message result;
		String name = request.getMethod().substring(request.getMethod().lastIndexOf('/') + 1);
		switch (name) {
			case "GetUiContext" -> {
				unpack(request, libghidra.GetUiContextRequest.getDefaultInstance());
				result = encodeContext(runtime.getUiContext(new UiContract.GetUiContextRequest()));
			}
			case "NavigateUi" -> {
				var in = unpack(request, libghidra.NavigateUiRequest.getDefaultInstance());
				var out = runtime.navigateUi(new UiContract.NavigateUiRequest(
					in.getTargetKind(),
					in.getHasAddr(),
					in.getAddr(),
					in.getAddressSpace(),
					in.getName(),
					in.getView(),
					in.getBringToFront(),
					in.getHasSelection(),
					in.getSelectionStart(),
					in.getSelectionEnd()));
				result = libghidra.NavigateUiResponse.newBuilder()
					.setNavigated(out.navigated())
					.setResolvedView(nullSafe(out.resolvedView()))
					.setHasAddr(out.hasAddr())
					.setResolvedAddr(out.resolvedAddr())
					.setDiagnostic(nullSafe(out.diagnostic()))
					.build();
			}
			default -> throw SessionRpcException.invalidArgument("unknown UI operation");
		}
		return libghidra.RpcResponse.newBuilder()
			.setSuccess(true)
			.setPayload(Any.pack(result))
			.build();
	}

	@SuppressWarnings("unchecked")
	private static <T extends Message> T unpack(libghidra.RpcRequest request, T empty)
			throws InvalidProtocolBufferException {
		if (!request.hasPayload()
				|| (request.getPayload().getTypeUrl().isEmpty()
					&& request.getPayload().getValue().isEmpty())) {
			return empty;
		}
		if (!request.getPayload().is(empty.getClass())) {
			throw new InvalidProtocolBufferException("UI request payload has the wrong type");
		}
		return (T) empty.getParserForType().parseFrom(request.getPayload().getValue());
	}

	private static String nullSafe(String s) {
		return s == null ? "" : s;
	}

	private static libghidra.UiViewInfo encodeView(UiContract.ViewInfo v) {
		return libghidra.UiViewInfo.newBuilder()
			.setName(nullSafe(v.name()))
			.setTitle(nullSafe(v.title()))
			.setSubTitle(nullSafe(v.subTitle()))
			.setOwner(nullSafe(v.owner()))
			.setCategory(nullSafe(v.category()))
			.setIsAddress(v.isAddress())
			.setIsDecompiler(v.isDecompiler())
			.setIsChooserLike(v.isChooserLike())
			.setVisible(v.visible())
			.setIsFocused(v.isFocused())
			.build();
	}

	private static libghidra.UiRange encodeRange(UiContract.RangeInfo r) {
		var b = libghidra.UiRange.newBuilder()
			.setHasRange(r.hasRange())
			.setStart(r.start())
			.setEnd(r.end())
			.setRangeCount(r.rangeCount())
			.setByteCount(r.byteCount())
			.setText(nullSafe(r.text()));
		if (r.previewLines() != null) {
			b.addAllPreviewLines(r.previewLines());
		}
		return b.build();
	}

	private static libghidra.GetUiContextResponse encodeContext(UiContract.GetUiContextResponse r) {
		var b = libghidra.GetUiContextResponse.newBuilder()
			.setAvailable(r.available())
			.setSource(nullSafe(r.source()))
			.setTimestampMs(r.timestampMs())
			.setSequence(r.sequence())
			.setError(nullSafe(r.error()));
		if (r.focusedView() != null) {
			b.setFocusedView(encodeView(r.focusedView()));
		}
		if (r.openViews() != null) {
			for (var v : r.openViews()) {
				b.addOpenViews(encodeView(v));
			}
		}
		if (r.codeContext() != null) {
			var c = r.codeContext();
			var cb = libghidra.UiCodeContext.newBuilder()
				.setHasAddress(c.hasAddress())
				.setAddr(c.addr())
				.setAddressSpace(nullSafe(c.addressSpace()))
				.setLocationKind(nullSafe(c.locationKind()))
				.setSource(nullSafe(c.source()));
			if (c.function() != null) {
				cb.setFunction(libghidra.UiFunctionRef.newBuilder()
					.setName(nullSafe(c.function().name()))
					.setStart(c.function().start())
					.setEnd(c.function().end())
					.setSize(c.function().size())
					.build());
			}
			if (c.block() != null) {
				cb.setBlock(libghidra.UiBlockRef.newBuilder()
					.setName(nullSafe(c.block().name()))
					.setStart(c.block().start())
					.setEnd(c.block().end())
					.build());
			}
			if (c.decompiler() != null) {
				var d = c.decompiler();
				cb.setDecompiler(libghidra.UiDecompilerContext.newBuilder()
					.setLineNumber(d.lineNumber())
					.setCharPos(d.charPos())
					.setTokenText(nullSafe(d.tokenText()))
					.setSelectedText(nullSafe(d.selectedText()))
					.setHighlightedText(nullSafe(d.highlightedText()))
					.setHasFunctionEntry(d.hasFunctionEntry())
					.setFunctionEntry(d.functionEntry())
					.build());
			}
			b.setCodeContext(cb.build());
		}
		if (r.selection() != null) {
			b.setSelection(encodeRange(r.selection()));
		}
		if (r.highlight() != null) {
			b.setHighlight(encodeRange(r.highlight()));
		}
		if (r.program() != null) {
			var p = r.program();
			b.setProgram(libghidra.UiProgramContext.newBuilder()
				.setProjectPath(nullSafe(p.projectPath()))
				.setProjectName(nullSafe(p.projectName()))
				.setProgramPath(nullSafe(p.programPath()))
				.setProgramName(nullSafe(p.programName()))
				.setSha256(nullSafe(p.sha256()))
				.setHasImageBase(p.hasImageBase())
				.setImageBase(p.imageBase())
				.build());
		}
		return b.build();
	}
}
