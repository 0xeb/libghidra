// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.contract;

import java.util.List;

public final class UiContract {
	private UiContract() {}

	public record GetUiContextRequest() {}

	public record ViewInfo(
			String name,
			String title,
			String subTitle,
			String owner,
			String category,
			boolean isAddress,
			boolean isDecompiler,
			boolean isChooserLike,
			boolean visible,
			boolean isFocused) {}

	public record FunctionRef(String name, long start, long end, long size) {}

	public record BlockRef(String name, long start, long end) {}

	public record DecompilerContext(
			int lineNumber,
			int charPos,
			String tokenText,
			String selectedText,
			String highlightedText,
			boolean hasFunctionEntry,
			long functionEntry) {}

	public record CodeContext(
			boolean hasAddress,
			long addr,
			String addressSpace,
			String locationKind,
			String source,
			FunctionRef function,
			BlockRef block,
			DecompilerContext decompiler) {}

	public record RangeInfo(
			boolean hasRange,
			long start,
			long end,
			long rangeCount,
			long byteCount,
			List<String> previewLines,
			String text) {}

	public record ProgramContext(
			String projectPath,
			String projectName,
			String programPath,
			String programName,
			String sha256,
			boolean hasImageBase,
			long imageBase) {}

	public record GetUiContextResponse(
			boolean available,
			String source,
			long timestampMs,
			long sequence,
			String error,
			ViewInfo focusedView,
			List<ViewInfo> openViews,
			CodeContext codeContext,
			RangeInfo selection,
			RangeInfo highlight,
			ProgramContext program) {}

	public record NavigateUiRequest(
			String targetKind,
			boolean hasAddr,
			long addr,
			String addressSpace,
			String name,
			String view,
			boolean bringToFront,
			boolean hasSelection,
			long selectionStart,
			long selectionEnd) {}

	public record NavigateUiResponse(
			boolean navigated,
			String resolvedView,
			boolean hasAddr,
			long resolvedAddr,
			String diagnostic) {}
}
