// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.runtime;

import java.awt.EventQueue;
import java.lang.reflect.InvocationTargetException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.SwingUtilities;

import docking.ComponentProvider;
import docking.DockingWindowManager;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.DecompilerLocation;
import ghidra.app.decompiler.component.DecompilerPanel;
import ghidra.app.plugin.core.decompile.DecompilerProvider;
import ghidra.app.services.DataTypeManagerService;
import ghidra.app.services.GoToService;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CodeUnitIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.util.ProgramLocation;
import ghidra.program.util.ProgramSelection;
import libghidra.host.contract.UiContract;

public final class UiRuntime extends RuntimeSupport implements UiOperations {

	private static final int MAX_PREVIEW_LINES = 10;

	public record GuiContext(
			PluginTool tool,
			Program program,
			ProgramLocation location,
			ProgramSelection selection,
			ProgramSelection highlight) {}

	private volatile GuiContext gui;
	private final AtomicLong sequence = new AtomicLong(0);

	public UiRuntime(HostState state) {
		super(state);
	}

	public void setGuiContext(GuiContext context) {
		this.gui = context;
	}

	public boolean isGuiAvailable() {
		GuiContext ctx = this.gui;
		return ctx != null && ctx.tool() != null;
	}

	@Override
	public UiContract.GetUiContextResponse getUiContext(UiContract.GetUiContextRequest request) {
		long seq = sequence.incrementAndGet();
		long now = System.currentTimeMillis();
		GuiContext ctx = this.gui;
		if (ctx == null || ctx.tool() == null) {
			String src = "gui".equalsIgnoreCase(hostMode()) ? "no_tool" : "headless";
			return unavailable(src, now, seq, "");
		}
		if (SwingUtilities.isEventDispatchThread() || !EventQueue.isDispatchThread()) {
			return runOnEdt(() -> captureGuiContext(ctx, now, seq));
		}
		return captureGuiContext(ctx, now, seq);
	}

	@Override
	public UiContract.NavigateUiResponse navigateUi(UiContract.NavigateUiRequest request) {
		GuiContext ctx = this.gui;
		if (ctx == null || ctx.tool() == null) {
			throw new SessionRpcException(
				SessionRpcException.NOT_SUPPORTED,
				"UI navigation requires a live Ghidra GUI host");
		}
		Program program = ctx.program() != null ? ctx.program() : currentProgram();
		if (program == null) {
			throw new SessionRpcException(
				SessionRpcException.NOT_LOADED,
				"no active program in Ghidra GUI");
		}
		return runOnEdt(() -> performNavigate(ctx.tool(), program, request));
	}

	private static <T> T runOnEdt(java.util.concurrent.Callable<T> action) {
		if (SwingUtilities.isEventDispatchThread()) {
			try {
				return action.call();
			}
			catch (RuntimeException e) {
				throw e;
			}
			catch (Exception e) {
				throw new SessionRpcException(SessionRpcException.INTERNAL_ERROR, e.getMessage());
			}
		}
		AtomicReference<T> result = new AtomicReference<>();
		AtomicReference<Throwable> failure = new AtomicReference<>();
		try {
			SwingUtilities.invokeAndWait(() -> {
				try {
					result.set(action.call());
				}
				catch (Throwable t) {
					failure.set(t);
				}
			});
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new SessionRpcException(SessionRpcException.CANCELLED, "interrupted waiting for Swing EDT");
		}
		catch (InvocationTargetException e) {
			Throwable cause = e.getCause() != null ? e.getCause() : e;
			if (cause instanceof SessionRpcException sre) {
				throw sre;
			}
			throw new SessionRpcException(SessionRpcException.INTERNAL_ERROR, String.valueOf(cause.getMessage()));
		}
		Throwable err = failure.get();
		if (err != null) {
			if (err instanceof SessionRpcException sre) {
				throw sre;
			}
			if (err instanceof RuntimeException re) {
				throw re;
			}
			throw new SessionRpcException(SessionRpcException.INTERNAL_ERROR, String.valueOf(err.getMessage()));
		}
		return result.get();
	}

	private UiContract.GetUiContextResponse unavailable(String source, long now, long seq, String error) {
		return new UiContract.GetUiContextResponse(
			false,
			source,
			now,
			seq,
			error,
			null,
			List.of(),
			new UiContract.CodeContext(false, 0L, "", "", "", null, null, null),
			new UiContract.RangeInfo(false, 0L, 0L, 0L, 0L, List.of(), ""),
			new UiContract.RangeInfo(false, 0L, 0L, 0L, 0L, List.of(), ""),
			null);
	}

	private UiContract.GetUiContextResponse captureGuiContext(GuiContext ctx, long now, long seq) {
		PluginTool tool = ctx.tool();
		Program program = ctx.program() != null ? ctx.program() : currentProgram();
		ProgramLocation location = ctx.location();
		ProgramSelection selection = ctx.selection();
		ProgramSelection highlight = ctx.highlight();

		ComponentProvider activeProvider = null;
		List<UiContract.ViewInfo> openViews = new ArrayList<>();
		try {
			activeProvider = tool.getActiveComponentProvider();
			DockingWindowManager wm = tool.getWindowManager();
			if (wm != null) {
				List<ComponentProvider> providers = wm.getComponentProviders(ComponentProvider.class);
				if (providers != null) {
					for (ComponentProvider p : providers) {
						if (p == null) continue;
						boolean vis = wm.isVisible(p);
						if (!vis && p != activeProvider) continue;
						openViews.add(describeProvider(p, vis, p == activeProvider));
					}
				}
			}
		}
		catch (Throwable ignored) {
			// Best-effort provider enumeration; keep location capture intact.
		}

		UiContract.ViewInfo focusedView = activeProvider != null
			? describeProvider(activeProvider, true, true)
			: null;

		UiContract.DecompilerContext decompCtx = null;
		String decompSelectedText = "";
		if (activeProvider instanceof DecompilerProvider dp) {
			try {
				DecompilerPanel panel = dp.getDecompilerPanel();
				if (panel != null) {
					ProgramLocation panelLoc = panel.getCurrentLocation();
					if (panelLoc != null && (location == null || !(location instanceof DecompilerLocation))) {
						location = panelLoc;
					}
					decompSelectedText = safe(panel.getSelectedText());
					String highlightedText = safe(panel.getHighlightedText());
					ClangToken tok = panel.getTokenAtCursor();
					String tokenText = tok != null ? safe(tok.getText()) : "";
					int lineNum = 0;
					int charPos = 0;
					boolean hasEntry = false;
					long entryOffset = 0L;
					if (location instanceof DecompilerLocation dloc) {
						lineNum = dloc.getLineNumber();
						charPos = dloc.getCharPos();
						if (tokenText.isEmpty()) {
							tokenText = safe(dloc.getTokenName());
						}
						if (dloc.getDecompile() != null && dloc.getDecompile().getFunction() != null) {
							Address ep = dloc.getDecompile().getFunction().getEntryPoint();
							if (ep != null) {
								hasEntry = true;
								entryOffset = ep.getOffset();
							}
						}
					}
					decompCtx = new UiContract.DecompilerContext(
						lineNum, charPos, tokenText, decompSelectedText, highlightedText,
						hasEntry, entryOffset);
				}
			}
			catch (Throwable ignored) {
				// Best-effort decompiler panel inspection.
			}
		}
		else if (location instanceof DecompilerLocation dloc) {
			boolean hasEntry = false;
			long entryOffset = 0L;
			if (dloc.getDecompile() != null && dloc.getDecompile().getFunction() != null) {
				Address ep = dloc.getDecompile().getFunction().getEntryPoint();
				if (ep != null) {
					hasEntry = true;
					entryOffset = ep.getOffset();
				}
			}
			decompCtx = new UiContract.DecompilerContext(
				dloc.getLineNumber(),
				dloc.getCharPos(),
				safe(dloc.getTokenName()),
				"",
				"",
				hasEntry,
				entryOffset);
		}

		UiContract.CodeContext codeCtx = buildCodeContext(program, location, focusedView, decompCtx);
		UiContract.RangeInfo selInfo = buildRangeInfo(program, selection, decompSelectedText);
		UiContract.RangeInfo hlInfo = buildRangeInfo(
			program, highlight, decompCtx != null ? decompCtx.highlightedText() : "");
		UiContract.ProgramContext progCtx = buildProgramContext(tool, program);

		return new UiContract.GetUiContextResponse(
			true,
			"gui",
			now,
			seq,
			"",
			focusedView,
			openViews,
			codeCtx,
			selInfo,
			hlInfo,
			progCtx);
	}

	private static UiContract.CodeContext buildCodeContext(
			Program program,
			ProgramLocation location,
			UiContract.ViewInfo focusedView,
			UiContract.DecompilerContext decompCtx) {
		Address addr = location != null ? location.getAddress() : null;
		if (addr == null) {
			return new UiContract.CodeContext(false, 0L, "", "", "", null, null, decompCtx);
		}
		String spaceName = addr.getAddressSpace() != null ? safe(addr.getAddressSpace().getName()) : "";
		String locKind = location.getClass().getSimpleName();
		String anchorSource = (focusedView != null && focusedView.isAddress())
			? "focused_view"
			: "main_viewer";

		UiContract.FunctionRef fnRef = null;
		UiContract.BlockRef blkRef = null;
		if (program != null) {
			try {
				Function fn = program.getFunctionManager().getFunctionContaining(addr);
				if (fn != null) {
					long start = fn.getEntryPoint().getOffset();
					long end = fn.getBody() != null && fn.getBody().getMaxAddress() != null
						? fn.getBody().getMaxAddress().getOffset()
						: start;
					long size = fn.getBody() != null ? fn.getBody().getNumAddresses() : 0L;
					fnRef = new UiContract.FunctionRef(safe(fn.getName()), start, end, size);
				}
			}
			catch (Throwable ignored) {}
			try {
				MemoryBlock blk = program.getMemory().getBlock(addr);
				if (blk != null) {
					blkRef = new UiContract.BlockRef(
						safe(blk.getName()),
						blk.getStart().getOffset(),
						blk.getEnd().getOffset());
				}
			}
			catch (Throwable ignored) {}
		}
		return new UiContract.CodeContext(
			true, addr.getOffset(), spaceName, locKind, anchorSource, fnRef, blkRef, decompCtx);
	}

	private static UiContract.RangeInfo buildRangeInfo(
			Program program,
			ProgramSelection selection,
			String explicitText) {
		boolean hasRanges = selection != null && !selection.isEmpty();
		boolean hasText = explicitText != null && !explicitText.isEmpty();
		if (!hasRanges && !hasText) {
			return new UiContract.RangeInfo(false, 0L, 0L, 0L, 0L, List.of(), "");
		}
		long start = 0L;
		long end = 0L;
		long rangeCount = 0L;
		long byteCount = 0L;
		List<String> preview = new ArrayList<>();
		if (hasRanges) {
			Address min = selection.getMinAddress();
			Address max = selection.getMaxAddress();
			if (min != null) start = min.getOffset();
			if (max != null) end = max.getOffset();
			rangeCount = selection.getNumAddressRanges();
			byteCount = selection.getNumAddresses();
		}
		if (hasText) {
			String[] lines = explicitText.split("\\R");
			for (int i = 0; i < lines.length && preview.size() < MAX_PREVIEW_LINES; ++i) {
				preview.add(lines[i]);
			}
		}
		else if (hasRanges && program != null) {
			try {
				CodeUnitIterator it = program.getListing().getCodeUnits(selection, true);
				while (it.hasNext() && preview.size() < MAX_PREVIEW_LINES) {
					CodeUnit cu = it.next();
					preview.add("0x" + Long.toHexString(cu.getMinAddress().getOffset()) + ": " + cu.toString());
				}
			}
			catch (Throwable ignored) {}
		}
		return new UiContract.RangeInfo(
			true, start, end, rangeCount, byteCount, preview, hasText ? explicitText : "");
	}

	private static UiContract.ProgramContext buildProgramContext(PluginTool tool, Program program) {
		String projectPath = "";
		String projectName = "";
		try {
			Project proj = tool != null ? tool.getProject() : null;
			if (proj != null) {
				ProjectLocator loc = proj.getProjectLocator();
				if (loc != null) {
					projectPath = safe(loc.getLocation());
					projectName = safe(loc.getName());
				}
			}
		}
		catch (Throwable ignored) {}
		if (program == null) {
			if (projectPath.isEmpty() && projectName.isEmpty()) {
				return null;
			}
			return new UiContract.ProgramContext(projectPath, projectName, "", "", "", false, 0L);
		}
		String programPath = "";
		try {
			DomainFile df = program.getDomainFile();
			if (df != null) {
				programPath = safe(df.getPathname());
			}
		}
		catch (Throwable ignored) {}
		String sha256 = safe(program.getExecutableSHA256());
		Address base = program.getImageBase();
		return new UiContract.ProgramContext(
			projectPath,
			projectName,
			programPath,
			safe(program.getName()),
			sha256,
			base != null,
			base != null ? base.getOffset() : 0L);
	}

	static UiContract.ViewInfo describeProvider(ComponentProvider provider, boolean visible, boolean focused) {
		String name = safe(provider.getName());
		String title = safe(provider.getTitle());
		String subTitle = safe(provider.getSubTitle());
		String owner = safe(provider.getOwner());
		String category = classifyProvider(name, owner, provider);
		boolean isDecompiler = "decompiler".equals(category);
		boolean isAddress = isDecompiler
			|| "disassembly".equals(category)
			|| "hex_view".equals(category)
			|| "graph".equals(category);
		boolean isChooser = "chooser".equals(category) || "type_view".equals(category);
		return new UiContract.ViewInfo(
			name, title, subTitle, owner, category, isAddress, isDecompiler, isChooser, visible, focused);
	}

	static String classifyProvider(String name, String owner, ComponentProvider provider) {
		if (provider instanceof DecompilerProvider) {
			return "decompiler";
		}
		String lower = (name + " " + owner).toLowerCase(Locale.ROOT);
		if (lower.contains("decompile")) return "decompiler";
		if (lower.contains("listing") || lower.contains("codebrowser")) return "disassembly";
		if (lower.contains("byte")) return "hex_view";
		if (lower.contains("function graph") || lower.contains("functiongraph")) return "graph";
		if (lower.contains("data type") || lower.contains("datatype")) return "type_view";
		if (lower.contains("function") || lower.contains("symbol")
				|| lower.contains("string") || lower.contains("bookmark")
				|| lower.contains("memory map") || lower.contains("program trees")) {
			return "chooser";
		}
		if (lower.contains("script") || lower.contains("python") || lower.contains("console")) {
			return "script";
		}
		if (lower.contains("log") || lower.contains("output")) {
			return "output";
		}
		return "auxiliary";
	}

	private UiContract.NavigateUiResponse performNavigate(
			PluginTool tool,
			Program program,
			UiContract.NavigateUiRequest request) {
		String kind = safe(request.targetKind()).toLowerCase(Locale.ROOT);
		if (kind.isEmpty()) {
			kind = request.hasAddr() ? "address" : (!safe(request.name()).isEmpty() ? "type" : "address");
		}
		String requestedView = safe(request.view()).toLowerCase(Locale.ROOT);

		if ("type".equals(kind)) {
			String typeName = safe(request.name());
			if (typeName.isEmpty()) {
				throw SessionRpcException.invalidArgument("type navigation requires name");
			}
			DataType dt = findDataType(program.getDataTypeManager(), typeName);
			if (dt == null) {
				return new UiContract.NavigateUiResponse(false, "", false, 0L, "type not found: " + typeName);
			}
			DataTypeManagerService dtmService = tool.getService(DataTypeManagerService.class);
			if (dtmService == null) {
				throw new SessionRpcException(
					SessionRpcException.NOT_SUPPORTED,
					"DataTypeManagerService unavailable in active tool");
			}
			String viewName = focusProvider(tool, requestedView.isEmpty() ? "types" : requestedView);
			dtmService.setDataTypeSelected(dt);
			if (request.bringToFront()) {
				tool.toFront();
			}
			return new UiContract.NavigateUiResponse(true, viewName, false, 0L, "");
		}

		Address targetAddr = null;
		if (request.hasAddr()) {
			AddressSpace space = resolveSpace(program, request.addressSpace());
			targetAddr = space.getAddress(request.addr());
		}
		else if (!safe(request.name()).isEmpty()) {
			String symName = safe(request.name());
			for (Symbol sym : program.getSymbolTable().getSymbols(symName)) {
				if (sym != null && sym.getAddress() != null && !sym.isExternal()) {
					targetAddr = sym.getAddress();
					break;
				}
			}
			if (targetAddr == null) {
				return new UiContract.NavigateUiResponse(false, "", false, 0L, "symbol not found: " + symName);
			}
		}
		else {
			throw SessionRpcException.invalidArgument("navigation requires addr or name");
		}

		GoToService goTo = tool.getService(GoToService.class);
		if (goTo == null) {
			throw new SessionRpcException(
				SessionRpcException.NOT_SUPPORTED,
				"GoToService unavailable in active tool");
		}

		boolean moved = goTo.goTo(targetAddr, program);
		if (!moved) {
			return new UiContract.NavigateUiResponse(
				false, "", true, targetAddr.getOffset(), "GoToService rejected target address");
		}

		String effectiveView = requestedView;
		if (effectiveView.isEmpty()) {
			effectiveView = "function".equals(kind) ? "decompiler" : "disasm";
		}
		String resolvedView = focusProvider(tool, effectiveView);

		if (request.hasSelection()) {
			try {
				AddressSpace space = targetAddr.getAddressSpace();
				Address s0 = space.getAddress(request.selectionStart());
				Address s1 = space.getAddress(request.selectionEnd());
				if (s0.compareTo(s1) > 0) {
					Address tmp = s0;
					s0 = s1;
					s1 = tmp;
				}
				ProgramSelection sel = new ProgramSelection(new AddressSet(s0, s1));
				tool.firePluginEvent(new ghidra.app.events.ProgramSelectionPluginEvent(
					"LibGhidraHost", sel, program));
			}
			catch (Throwable ignored) {}
		}

		if (request.bringToFront()) {
			tool.toFront();
		}
		return new UiContract.NavigateUiResponse(true, resolvedView, true, targetAddr.getOffset(), "");
	}

	private static AddressSpace resolveSpace(Program program, String spaceName) {
		if (spaceName != null && !spaceName.isEmpty()) {
			AddressSpace sp = program.getAddressFactory().getAddressSpace(spaceName);
			if (sp == null) {
				throw SessionRpcException.invalidArgument("unknown address space: " + spaceName);
			}
			return sp;
		}
		return program.getAddressFactory().getDefaultAddressSpace();
	}

	private static DataType findDataType(DataTypeManager dtm, String name) {
		if (dtm == null) return null;
		DataType direct = dtm.getDataType(name);
		if (direct != null) return direct;
		if (!name.startsWith("/")) {
			direct = dtm.getDataType("/" + name);
			if (direct != null) return direct;
		}
		var it = dtm.getAllDataTypes();
		while (it.hasNext()) {
			DataType dt = it.next();
			if (name.equals(dt.getName()) || name.equals(dt.getPathName())) {
				return dt;
			}
		}
		return null;
	}

	private static String focusProvider(PluginTool tool, String view) {
		String providerName = switch (view) {
			case "decompiler", "pseudocode" -> "Decompiler";
			case "disasm", "listing" -> "Listing";
			case "bytes", "hexdump" -> "Bytes";
			case "graph" -> "Function Graph";
			case "types" -> "Data Types";
			case "functions" -> "Functions";
			case "symbols", "names", "imports", "exports" -> "Symbol Table";
			case "strings" -> "Defined Strings";
			case "bookmarks" -> "Bookmarks";
			default -> view;
		};
		ComponentProvider provider = tool.getComponentProvider(providerName);
		if (provider != null) {
			tool.showComponentProvider(provider, true);
			tool.toFront(provider);
			return safe(provider.getName());
		}
		// Fallback: search visible/registered providers by case-insensitive substring.
		DockingWindowManager wm = tool.getWindowManager();
		if (wm != null) {
			List<ComponentProvider> all = wm.getComponentProviders(ComponentProvider.class);
			if (all != null) {
				String needle = providerName.toLowerCase(Locale.ROOT);
				for (ComponentProvider p : all) {
					if (p != null && safe(p.getName()).toLowerCase(Locale.ROOT).contains(needle)) {
						tool.showComponentProvider(p, true);
						tool.toFront(p);
						return safe(p.getName());
					}
				}
			}
		}
		return providerName;
	}

	private static String safe(String s) {
		return s == null ? "" : s;
	}
}
