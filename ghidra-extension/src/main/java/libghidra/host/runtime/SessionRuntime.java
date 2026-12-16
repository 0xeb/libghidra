// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.runtime;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import generic.stl.Pair;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.app.util.opinion.LoadResults;
import ghidra.app.util.opinion.Loaded;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectData;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.model.TransactionInfo;
import ghidra.framework.project.DefaultProjectManager;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import libghidra.host.contract.SessionContract;

public final class SessionRuntime extends RuntimeSupport implements SessionOperations {

	private enum ControlMode {
		ATTACHED_GUI,
		FIXED_HEADLESS,
		MANAGED_HEADLESS
	}

	private final ControlMode controlMode;
	private final LibGhidraProjectManager projectManager;
	private Project project;
	private ProjectData projectData;
	private final Object programConsumer;
	private final TaskMonitor taskMonitor;
	private String managedProjectPath;
	private String managedProjectName;
	private final Map<String, DomainFile> knownProgramFiles = new HashMap<>();

	private SessionRuntime(
			HostState state,
			ControlMode controlMode,
			Project project,
			Object programConsumer,
			TaskMonitor taskMonitor,
			String managedProjectPath,
			String managedProjectName) {
		super(state);
		this.controlMode = controlMode;
		this.projectManager = new LibGhidraProjectManager();
		this.project = project;
		this.projectData = project != null ? project.getProjectData() : null;
		this.programConsumer = programConsumer;
		this.taskMonitor = taskMonitor != null ? taskMonitor : TaskMonitor.DUMMY;
		this.managedProjectPath = ManagedProgramSupport.normalizeProjectPath(managedProjectPath);
		this.managedProjectName = managedProjectName != null ? managedProjectName : "";
	}

	public static SessionRuntime forAttachedGui(HostState state) {
		return new SessionRuntime(state, ControlMode.ATTACHED_GUI, null, null, TaskMonitor.DUMMY, "", "");
	}

	public static SessionRuntime forFixedHeadless(HostState state) {
		return new SessionRuntime(state, ControlMode.FIXED_HEADLESS, null, null, TaskMonitor.DUMMY, "", "");
	}

	public static SessionRuntime forManagedHeadless(
			HostState state,
			Project project,
			Object programConsumer,
			TaskMonitor taskMonitor,
			String managedProjectPath,
			String managedProjectName) {
		return new SessionRuntime(
			state,
			ControlMode.MANAGED_HEADLESS,
			project,
			programConsumer,
			taskMonitor,
			managedProjectPath,
			managedProjectName);
	}

	public void bindProgram(Program program, String mode) {
		state.bindProgram(program, mode);
		ensureAnalysisManager(program);
	}

	public void bindProgram(Program program, String mode, String programPath) {
		String normalizedPath = ManagedProgramSupport.normalizeProgramPath(programPath);
		if (controlMode == ControlMode.MANAGED_HEADLESS &&
			!normalizedPath.isBlank() &&
			program != null &&
			program.getDomainFile() != null) {
			knownProgramFiles.put(normalizedPath, program.getDomainFile());
		}
		state.bindProgram(program, mode, programPath);
		ensureAnalysisManager(program);
	}

	// Headless hosts create the program's AutoAnalysisManager up front: it registers the
	// analyzer options (measured: 1 option before, 127 after, no revision change) and
	// queues analysis work for later edits, which a "changed" analysis job then runs.
	// Without a PluginTool it never starts analysis by itself. GUI hosts already have one.
	private void ensureAnalysisManager(Program program) {
		if (program != null && controlMode != ControlMode.ATTACHED_GUI) {
			AutoAnalysisManager.getAnalysisManager(program);
		}
	}

	public void unbindProgram(Program program) {
		state.unbindProgram(program);
	}


	public void releaseOwnedProgram() {
		try (LockScope ignored = writeLock()) {
			releaseOwnedProgramLocked();
		}
	}

	@Override
	public SessionContract.OpenProjectResponse openProject(SessionContract.OpenProjectRequest request) {
		try (LockScope ignored = writeLock()) {
			requireManagedProjectLifecycle("open_project()");
			SessionContract.OpenProjectRequest safeRequest = request != null
					? request
					: new SessionContract.OpenProjectRequest("", "", false, false);
			if (safeRequest.readOnly()) {
				throw new SessionRpcException(
					SessionRpcException.NOT_SUPPORTED,
					"read-only project open is not supported by this host");
			}
			String projectPath = safeRequest.projectPath() != null ? safeRequest.projectPath().trim() : "";
			String projectName = safeRequest.projectName() != null ? safeRequest.projectName().trim() : "";
			if (projectPath.isBlank() || projectName.isBlank()) {
				throw new SessionRpcException(
					SessionRpcException.INVALID_ARGUMENT,
					"project_path and project_name are required");
			}
			String normalizedPath = ManagedProgramSupport.normalizeProjectPath(projectPath);
			if (project != null && normalizedPath.equals(managedProjectPath) &&
				projectName.equals(managedProjectName)) {
				return new SessionContract.OpenProjectResponse(
					managedProjectPath,
					managedProjectName,
					false);
			}
			if (currentProgram() != null) {
				throw new SessionRpcException(
					SessionRpcException.ACCESS_CONFLICT,
					"close the current program before opening another project on this host");
			}
			ProjectLocator locator;
			try {
				locator = new ProjectLocator(projectPath, projectName);
			}
			catch (IllegalArgumentException e) {
				throw SessionRpcException.from("open_project", e);
			}
			if (!safeRequest.create() && !locator.exists()) {
				// Checked before the current project is closed: a failed open must not
				// leave the host with no project at all.
				throw SessionRpcException.notFound(
					"no project '" + projectName + "' at " + projectPath);
			}
			closeProjectOnlyLocked();
			try {
				Project opened = safeRequest.create()
						? projectManager.createProject(locator, null, false)
						: projectManager.openProject(locator, false, false);
				if (opened == null) {
					throw new IOException("failed to open project: " + projectPath + "/" + projectName);
				}
				adoptProjectLocked(opened);
				return new SessionContract.OpenProjectResponse(
					managedProjectPath,
					managedProjectName,
					safeRequest.create());
			}
			catch (Exception e) {
				throw toSessionException("open_project", e);
			}
		}
	}

	@Override
	public SessionContract.CloseProjectResponse closeProject(SessionContract.CloseProjectRequest request) {
		try (LockScope ignored = writeLock()) {
			requireManagedProjectLifecycle("close_project()");
			SessionContract.ShutdownPolicy policy = request != null
					? request.shutdownPolicy()
					: SessionContract.ShutdownPolicy.UNSPECIFIED;
			requireProjectLocked();
			if (currentProgram() != null) {
				closeManagedProgramLocked(policy);
			}
			closeProjectOnlyLocked();
			return new SessionContract.CloseProjectResponse(true);
		}
	}

	@Override
	public SessionContract.ListProjectFilesResponse listProjectFiles(
			SessionContract.ListProjectFilesRequest request) {
		try (LockScope ignored = readLock()) {
			ProjectData data = requireProjectDataLocked();
			SessionContract.ListProjectFilesRequest safeRequest = request != null
					? request
					: new SessionContract.ListProjectFilesRequest(false, false);
			List<SessionContract.ProjectFile> files = new ArrayList<>();
			if (safeRequest.includeFolders() && !safeRequest.programsOnly()) {
				collectFolders(data.getRootFolder(), files);
			}
			for (DomainFile file : data) {
				SessionContract.ProjectFile mapped = toProjectFile(file);
				if (safeRequest.programsOnly() && !mapped.isProgram()) {
					continue;
				}
				files.add(mapped);
			}
			files.sort((a, b) -> a.path().compareToIgnoreCase(b.path()));
			return new SessionContract.ListProjectFilesResponse(files);
		}
	}

	@Override
	public SessionContract.ImportProgramResponse importProgram(
			SessionContract.ImportProgramRequest request) {
		try (LockScope ignored = writeLock()) {
			requireManagedProjectLifecycle("import_program()");
			Project targetProject = requireProjectLocked();
			SessionContract.ImportProgramRequest safeRequest = request != null
					? request
					: new SessionContract.ImportProgramRequest(
						"", "", "", false, false, "", "", "", List.of(), List.of(), List.of());
			String sourcePath = safeRequest.sourcePath() != null ? safeRequest.sourcePath().trim() : "";
			if (sourcePath.isBlank()) {
				throw new SessionRpcException(SessionRpcException.INVALID_ARGUMENT, "source_path is required");
			}
			File source = new File(sourcePath);
			if (!source.isFile()) {
				throw new SessionRpcException(SessionRpcException.NOT_FOUND, "source binary not found: " + sourcePath);
			}
			String folderPath = normalizeProjectFolderPath(safeRequest.projectFolderPath());
			try {
				if (safeRequest.overwrite()) {
					deleteExistingImportTargetLocked(safeRequest, source, folderPath);
				}
				try (LoadResults<Program> results = buildProgramLoader(targetProject, safeRequest, source, folderPath)
					.load()) {
					List<String> paths = new ArrayList<>();
					List<SessionContract.AnalyzerPatternMatch> matches = new ArrayList<>();
					for (Loaded<Program> loaded : results) {
						Program loadedProgram = loaded.getDomainObject(programConsumer);
						try {
							// Overrides land before analysis and are saved with the program,
							// for every loaded program (libraries included), not just the first.
							ProgramOptionsSupport.applyAnalyzerPatterns(loadedProgram,
								safeRequest.analyzersOff(), safeRequest.analyzersOn(), matches);
							if (safeRequest.analyze()) {
								analyzeProgramLocked(loadedProgram, true, "libghidra import analysis");
							}
							DomainFile saved = loaded.save(taskMonitor);
							String path = ManagedProgramSupport.normalizeProgramPath(saved.getPathname());
							paths.add(path);
							knownProgramFiles.put(path, saved);
						}
						finally {
							loadedProgram.release(programConsumer);
						}
					}
					String primary = paths.isEmpty() ? "" : paths.get(0);
					return new SessionContract.ImportProgramResponse(paths, primary, matches);
				}
			}
			catch (Exception e) {
				throw toSessionException("import_program", e);
			}
		}
	}

	@Override
	public SessionContract.OpenProgramResponse openProgram(SessionContract.OpenProgramRequest request) {
		try (LockScope ignored = writeLock()) {
			return switch (controlMode) {
				case ATTACHED_GUI -> openAttachedGui(request);
				case FIXED_HEADLESS -> openFixedProgram();
				case MANAGED_HEADLESS -> openManagedHeadless(request);
			};
		}
	}

	@Override
	public SessionContract.CloseProgramResponse closeProgram(SessionContract.CloseProgramRequest request) {
		try (LockScope ignored = writeLock()) {
			requireProgram();
			SessionContract.ShutdownPolicy policy = request != null
					? request.shutdownPolicy()
					: SessionContract.ShutdownPolicy.UNSPECIFIED;
			switch (controlMode) {
				case ATTACHED_GUI ->
					throw new SessionRpcException(
						SessionRpcException.NOT_SUPPORTED,
						"close_program() is not supported for an attached GUI host");
				case FIXED_HEADLESS -> applyShutdownPolicyLocked(policy);
				case MANAGED_HEADLESS -> closeManagedProgramLocked(policy);
			}
			return new SessionContract.CloseProgramResponse(true);
		}
	}

	@Override
	public SessionContract.SaveProgramResponse saveProgram(SessionContract.SaveProgramRequest request) {
		try (LockScope ignored = writeLock()) {
			requireProgram();
			saveProgramLocked(false);
			return new SessionContract.SaveProgramResponse(true);
		}
	}

	@Override
	public SessionContract.DiscardProgramResponse discardProgram(
			SessionContract.DiscardProgramRequest request) {
		try (LockScope ignored = writeLock()) {
			requireProgram();
			discardProgramLocked();
			return new SessionContract.DiscardProgramResponse(true);
		}
	}

	@Override
	public SessionContract.GetRevisionResponse getRevision(SessionContract.GetRevisionRequest request) {
		return state.revisionSnapshot();
	}

	@Override
	public SessionContract.ShutdownResponse shutdown(SessionContract.ShutdownRequest request) {
		// A running analysis job owns the program; stop it rather than refuse to shut down.
		state.cancelAnalysisAndWait();
		try (LockScope ignored = writeLock()) {
			SessionContract.ShutdownPolicy policy = request != null
					? request.shutdownPolicy()
					: SessionContract.ShutdownPolicy.UNSPECIFIED;
			applyShutdownPolicyLocked(policy);
			return new SessionContract.ShutdownResponse(true);
		}
	}

	@Override
	public SessionContract.AddPerfBenchmarkResponse addPerfBenchmark(
			SessionContract.AddPerfBenchmarkRequest request) {
		try (LockScope ignored = writeLock()) {
			Program program = requireProgram();
			SessionContract.PerfBenchmarkRecord record = request != null ? request.record() : null;
			if (record == null) {
				throw new SessionRpcException(SessionRpcException.INVALID_ARGUMENT, "record is required");
			}
			if (record.benchId() == null || record.benchId().isBlank()) {
				throw new SessionRpcException(SessionRpcException.INVALID_ARGUMENT, "bench_id is required");
			}
			int tx = program.startTransaction("libghidra add perf benchmark");
			boolean commit = false;
			try {
				PerfBenchmarkStore.add(program, record);
				commit = true;
				return new SessionContract.AddPerfBenchmarkResponse(true);
			}
			finally {
				program.endTransaction(tx, commit);
				if (commit) {
					flushProgramEvents(program);
				}
			}
		}
	}

	@Override
	public SessionContract.ListPerfBenchmarksResponse listPerfBenchmarks(
			SessionContract.ListPerfBenchmarksRequest request) {
		try (LockScope ignored = readLock()) {
			Program program = requireProgram();
			return new SessionContract.ListPerfBenchmarksResponse(
				PerfBenchmarkStore.all(program));
		}
	}

	@Override
	public SessionContract.ClearPerfBenchmarksResponse clearPerfBenchmarks(
			SessionContract.ClearPerfBenchmarksRequest request) {
		try (LockScope ignored = writeLock()) {
			Program program = requireProgram();
			int tx = program.startTransaction("libghidra clear perf benchmarks");
			boolean commit = false;
			try {
				int removed = PerfBenchmarkStore.clear(program);
				commit = true;
				return new SessionContract.ClearPerfBenchmarksResponse(true, removed);
			}
			finally {
				program.endTransaction(tx, commit);
				if (commit) {
					flushProgramEvents(program);
				}
			}
		}
	}

	@Override
	public SessionContract.DeletePerfBenchmarkResponse deletePerfBenchmark(
			SessionContract.DeletePerfBenchmarkRequest request) {
		try (LockScope ignored = writeLock()) {
			Program program = requireProgram();
			String benchId = request != null ? request.benchId() : null;
			if (benchId == null || benchId.isBlank()) {
				throw SessionRpcException.invalidArgument("bench_id is required");
			}
			int tx = program.startTransaction("libghidra delete perf benchmark");
			boolean commit = false;
			try {
				if (PerfBenchmarkStore.delete(program, benchId) <= 0) {
					throw SessionRpcException.notFound("no perf benchmark '" + benchId + "'");
				}
				commit = true;
				return new SessionContract.DeletePerfBenchmarkResponse(true);
			}
			finally {
				program.endTransaction(tx, commit);
				if (commit) {
					flushProgramEvents(program);
				}
			}
		}
	}

	@Override
	public SessionContract.ListProgramOptionsResponse listProgramOptions(
			SessionContract.ListProgramOptionsRequest request) {
		try (LockScope ignored = readLock()) {
			Program program = requireProgram();
			return new SessionContract.ListProgramOptionsResponse(ProgramOptionsSupport.list(
				program,
				request != null ? request.category() : "",
				request != null ? request.nameFilter() : ""));
		}
	}

	@Override
	public SessionContract.SetProgramOptionResponse setProgramOption(
			SessionContract.SetProgramOptionRequest request) {
		try (LockScope ignored = writeLock()) {
			Program program = requireProgram();
			String previous = ProgramOptionsSupport.set(
				program,
				request != null ? request.category() : "",
				request != null ? request.name() : "",
				request != null ? request.value() : "");
			flushProgramEvents(program);
			return new SessionContract.SetProgramOptionResponse(true, previous);
		}
	}

	@Override
	public SessionContract.ListTransactionsResponse listTransactions(
			SessionContract.ListTransactionsRequest request) {
		try (LockScope ignored = readLock()) {
			Program program = requireProgram();
			List<SessionContract.TransactionRecord> out = new ArrayList<>();
			TransactionInfo open = program.getCurrentTransactionInfo();
			if (open != null) {
				List<String> subs = open.getOpenSubTransactions();
				out.add(new SessionContract.TransactionRecord(0, nullableString(open.getDescription()),
					"open", subs != null ? new ArrayList<>(subs) : List.of()));
			}
			// Both lists are newest first: position 1 is the next undo (or redo).
			int position = 1;
			for (String name : program.getAllUndoNames()) {
				out.add(new SessionContract.TransactionRecord(position++, nullableString(name), "undo",
					Collections.emptyList()));
			}
			position = 1;
			for (String name : program.getAllRedoNames()) {
				out.add(new SessionContract.TransactionRecord(position++, nullableString(name), "redo",
					Collections.emptyList()));
			}
			return new SessionContract.ListTransactionsResponse(out);
		}
	}

	private SessionContract.OpenProgramResponse openAttachedGui(SessionContract.OpenProgramRequest request) {
		Program program = currentProgram();
		if (program == null) {
			return emptyProgram();
		}
		if (request == null || request.programPath() == null || request.programPath().isBlank()) {
			return describeCurrentProgram(program);
		}
		if (matchesCurrentProgram(program, request.programPath())) {
			return describeCurrentProgram(program);
		}
		throw new SessionRpcException(
			SessionRpcException.NOT_SUPPORTED,
			"open_program() cannot switch the active program for an attached GUI host");
	}

	private SessionContract.OpenProgramResponse openFixedProgram() {
		Program program = currentProgram();
		if (program == null) {
			return emptyProgram();
		}
		return describeCurrentProgram(program);
	}

	private SessionContract.OpenProgramResponse openManagedHeadless(
			SessionContract.OpenProgramRequest request) {
		if (!matchesManagedProject(request)) {
			throw new SessionRpcException(
				SessionRpcException.NOT_SUPPORTED,
				"managed headless hosts only operate on their configured project");
		}
		if (projectData == null) {
			throw new SessionRpcException(SessionRpcException.NOT_FOUND, "no project is open on this host");
		}
		String requestedProgramPath = request != null
				? ManagedProgramSupport.normalizeProgramPath(request.programPath())
				: "";
		Program current = currentProgram();
		if (requestedProgramPath.isBlank()) {
			return current != null ? describeCurrentProgram(current) : emptyProgram();
		}
		if (current != null) {
			if (currentProgramPath().equals(requestedProgramPath)) {
				return describeCurrentProgram(current);
			}
			throw new SessionRpcException(
				SessionRpcException.ACCESS_CONFLICT,
				"close the current program before opening another one on this host");
		}
		try {
			DomainFile file = projectData.getFile(requestedProgramPath);
			if (file == null) {
				file = knownProgramFiles.get(requestedProgramPath);
			}
			if (file == null) {
				throw new IllegalArgumentException("program not found in project: " + requestedProgramPath);
			}
			Program opened = ManagedProgramSupport.openDomainFile(
				file,
				programConsumer,
				taskMonitor,
				request != null && request.readOnly());
			bindProgram(opened, "headless", requestedProgramPath);
			return describeCurrentProgram(opened);
		}
		catch (IllegalArgumentException e) {
			throw new SessionRpcException(SessionRpcException.NOT_FOUND, e.getMessage());
		}
		catch (Exception e) {
			String message = e.getMessage();
			throw new SessionRpcException(
				SessionRpcException.INTERNAL_ERROR,
				message != null && !message.isBlank() ? message : e.toString());
		}
	}

	/** Applies the close policy to the current program, then releases it. */
	private void closeManagedProgramLocked(SessionContract.ShutdownPolicy policy) {
		applyShutdownPolicyLocked(policy);
		releaseOwnedProgramLocked();
	}

	private void releaseOwnedProgramLocked() {
		if (controlMode != ControlMode.MANAGED_HEADLESS) {
			return;
		}
		Program program = currentProgram();
		if (program == null) {
			return;
		}
		unbindProgram(program);
		try {
			program.release(programConsumer);
		}
		catch (RuntimeException e) {
			Msg.warn(this, "program release failed: " + e.getMessage(), e);
		}
	}

	private void requireManagedProjectLifecycle(String operation) {
		if (controlMode != ControlMode.MANAGED_HEADLESS) {
			throw new SessionRpcException(
				SessionRpcException.NOT_SUPPORTED,
				operation + " is only supported for managed headless hosts");
		}
	}

	ghidra.framework.model.Project projectForJava() { return project; }

	private Project requireProjectLocked() {
		if (project == null || projectData == null) {
			throw new SessionRpcException(SessionRpcException.NOT_FOUND, "no project is open on this host");
		}
		return project;
	}

	private ProjectData requireProjectDataLocked() {
		return requireProjectLocked().getProjectData();
	}

	private void adoptProjectLocked(Project opened) {
		project = opened;
		projectData = opened.getProjectData();
		ProjectLocator locator = projectData.getProjectLocator();
		managedProjectPath = locator != null
				? ManagedProgramSupport.normalizeProjectPath(locator.getLocation())
				: "";
		managedProjectName = locator != null ? locator.getName() : "";
		knownProgramFiles.clear();
	}

	/** Closes the open project, if any; true when one was closed. */
	private boolean closeProjectOnlyLocked() {
		if (project == null) {
			projectData = null;
			managedProjectPath = "";
			managedProjectName = "";
			knownProgramFiles.clear();
			return false;
		}
		try {
			project.close();
			project = null;
			projectData = null;
			managedProjectPath = "";
			managedProjectName = "";
			knownProgramFiles.clear();
			return true;
		}
		catch (RuntimeException e) {
			throw SessionRpcException.internalError(e.getMessage());
		}
	}

	private void collectFolders(DomainFolder folder, List<SessionContract.ProjectFile> out) {
		if (folder == null) {
			return;
		}
		if (!"/".equals(folder.getPathname())) {
			out.add(new SessionContract.ProjectFile(
				ManagedProgramSupport.normalizeProgramPath(folder.getPathname()),
				folder.getName(),
				folder.getParent() != null ? folder.getParent().getPathname() : "",
				"folder",
				"",
				true,
				false));
		}
		for (DomainFolder child : folder.getFolders()) {
			collectFolders(child, out);
		}
	}

	private SessionContract.ProjectFile toProjectFile(DomainFile file) {
		Class<?> clazz = file.getDomainObjectClass();
		boolean isProgram = clazz != null && Program.class.isAssignableFrom(clazz);
		String path = ManagedProgramSupport.normalizeProgramPath(file.getPathname());
		int slash = path.lastIndexOf('/');
		String folderPath = slash > 0 ? path.substring(0, slash) : "/";
		return new SessionContract.ProjectFile(
			path,
			file.getName(),
			folderPath,
			file.getContentType(),
			clazz != null ? clazz.getName() : "",
			false,
			isProgram);
	}

	private ProgramLoader.Builder buildProgramLoader(
			Project targetProject,
			SessionContract.ImportProgramRequest request,
			File source,
			String folderPath) throws Exception {
		ProgramLoader.Builder builder = ProgramLoader.builder()
			.source(source)
			.project(targetProject)
			.projectFolderPath(folderPath)
			.monitor(taskMonitor);
		if (request.programName() != null && !request.programName().isBlank()) {
			builder.name(request.programName().trim());
		}
		if (request.languageId() != null && !request.languageId().isBlank()) {
			builder.language(request.languageId().trim());
		}
		if (request.compilerSpecId() != null && !request.compilerSpecId().isBlank()) {
			builder.compiler(request.compilerSpecId().trim());
		}
		if (request.loaderClass() != null && !request.loaderClass().isBlank()) {
			applyLoaderClass(builder, request.loaderClass().trim());
		}
		// Skip external-library loading/linking by default -- it drives a slow disk
		// search that loads system DLLs (kernel32, api-ms-win-crt-*) and applies their
		// exports on every import, which is unwanted for SQL analysis of the target
		// binary. The disk search is gated by "Perform Library Ordinal Lookup" (default
		// true); disable it and the link-existing pass. Loader args match by their
		// command-line argument (ProgramLoader matches Option.getArg()), so use the
		// "-loader-..." forms; a request may override any of these (e.g. ghidrasql's
		// --load-libraries re-enables them). Args unsupported by a non-PE loader are
		// skipped harmlessly.
		Map<String, String> mergedArgs = new LinkedHashMap<>();
		mergedArgs.put("-loader-ordinalLookup", "false");
		mergedArgs.put("-loader-linkExistingProjectLibraries", "false");
		mergedArgs.put("-loader-loadLibraries", "false");
		if (request.loaderArgs() != null) {
			for (SessionContract.LoaderArg arg : request.loaderArgs()) {
				if (arg == null || arg.name() == null || arg.name().isBlank()) {
					continue;
				}
				mergedArgs.put(arg.name().trim(), arg.value() != null ? arg.value() : "");
			}
		}
		List<Pair<String, String>> args = new ArrayList<>();
		for (Map.Entry<String, String> entry : mergedArgs.entrySet()) {
			args.add(new Pair<>(entry.getKey(), entry.getValue()));
		}
		builder.loaderArgs(args);
		return builder;
	}

	// Synchronous analysis on the RPC thread, which already holds the write lock. The
	// request's cancellation monitor lets /cancel stop it.
	private void analyzeProgramLocked(Program program, boolean all, String description) {
		int tx = program.startTransaction(description);
		boolean commit = false;
		try {
			ProgramOptionsSupport.analyze(program, all, RequestCancellation.taskMonitor());
			commit = true;
		}
		finally {
			program.endTransaction(tx, commit);
		}
	}

	private void applyLoaderClass(ProgramLoader.Builder builder, String loaderClass) throws Exception {
		try {
			builder.loaders(loaderClass);
		}
		catch (Exception e) {
			int dot = loaderClass.lastIndexOf('.');
			if (dot <= 0 || dot == loaderClass.length() - 1) {
				throw e;
			}
			builder.loaders(loaderClass.substring(dot + 1));
		}
	}

	private void deleteExistingImportTargetLocked(
			SessionContract.ImportProgramRequest request,
			File source,
			String folderPath) throws IOException {
		String name = request.programName() != null && !request.programName().isBlank()
				? request.programName().trim()
				: source.getName();
		String targetPath = ManagedProgramSupport.normalizeProgramPath(folderPath + "/" + name);
		if (targetPath.equals(currentProgramPath())) {
			throw new SessionRpcException(
				SessionRpcException.ACCESS_CONFLICT,
				"close the current program before overwriting it: " + targetPath);
		}
		DomainFile existing = projectData != null ? projectData.getFile(targetPath) : null;
		if (existing != null) {
			existing.delete();
			knownProgramFiles.remove(targetPath);
		}
	}

	private static String normalizeProjectFolderPath(String folderPath) {
		String normalized = ManagedProgramSupport.normalizeProgramPath(folderPath);
		if (normalized.isBlank()) {
			return "/";
		}
		while (normalized.length() > 1 && normalized.endsWith("/")) {
			normalized = normalized.substring(0, normalized.length() - 1);
		}
		return normalized;
	}

	private SessionRpcException toSessionException(String operation, Exception e) {
		return SessionRpcException.from(operation + " failed", e);
	}

	private boolean matchesManagedProject(SessionContract.OpenProgramRequest request) {
		if (request == null) {
			return true;
		}
		if (request.projectName() != null && !request.projectName().isBlank() &&
			!request.projectName().equals(managedProjectName)) {
			return false;
		}
		if (request.projectPath() != null && !request.projectPath().isBlank()) {
			String normalizedRequest = ManagedProgramSupport.normalizeProjectPath(request.projectPath());
			if (!normalizedRequest.equals(managedProjectPath)) {
				return false;
			}
		}
		return true;
	}

	private boolean matchesCurrentProgram(Program program, String requestedProgramPath) {
		String normalizedRequested = ManagedProgramSupport.normalizeProgramPath(requestedProgramPath);
		if (normalizedRequested.isBlank()) {
			return true;
		}
		if (normalizedRequested.equals(currentProgramPath())) {
			return true;
		}
		int slash = normalizedRequested.lastIndexOf('/');
		String requestedName = slash >= 0 ? normalizedRequested.substring(slash + 1) : normalizedRequested;
		return program.getName().equalsIgnoreCase(requestedName);
	}

	private SessionContract.OpenProgramResponse emptyProgram() {
		return new SessionContract.OpenProgramResponse("", "", "", 0L, "", "", "", 0L, false,
			null, null, null, null, null);
	}

	private SessionContract.OpenProgramResponse describeCurrentProgram(Program program) {
		String name = program.getName();
		String languageId = program.getLanguageID().getIdAsString();
		String compiler = program.getCompilerSpec().getCompilerSpecID().toString();
		long imageBase = program.getImageBase().getOffset();
		// Hashes are recorded by the loader at import time. SHA256 may be absent on older
		// imports, so null-guard both into empty strings (proto3 has no null strings).
		String md5 = nullableString(program.getExecutableMD5());
		String sha256 = nullableString(program.getExecutableSHA256());
		String executableFormat = nullableString(program.getExecutableFormat());
		// Entry point: prefer the external entry-point symbol named "entry" (the
		// loader's canonical program entry), else the first external entry point.
		// 0 is a valid address, so presence is carried by hasEntryPoint.
		Address entry = null;
		SymbolTable symbols = program.getSymbolTable();
		AddressIterator entries = symbols.getExternalEntryPointIterator();
		while (entries.hasNext()) {
			Address addr = entries.next();
			if (entry == null) {
				entry = addr;
			}
			Symbol primary = symbols.getPrimarySymbol(addr);
			if (primary != null && "entry".equalsIgnoreCase(primary.getName())) {
				entry = addr;
				break;
			}
		}
		long entryPoint = entry != null ? entry.getOffset() : 0L;
		boolean hasEntryPoint = entry != null;
		return new SessionContract.OpenProgramResponse(name, languageId, compiler, imageBase, md5,
			sha256, executableFormat, entryPoint, hasEntryPoint,
			RuntimeMappers.toAddressSpaceDescriptor(program.getAddressFactory().getDefaultAddressSpace()),
			program.getDefaultPointerSize(), program.getLanguage().getLanguageDescription().getSize(),
			program.getLanguage().getLanguageDescription().getProcessor().toString(),
			program.getLanguage().getLanguageDescription().getEndian().toString());
	}

	/** Saves or discards the current program as {@code policy} says; a failure throws. */
	private void applyShutdownPolicyLocked(SessionContract.ShutdownPolicy policy) {
		if (currentProgram() == null) {
			return;
		}
		SessionContract.ShutdownPolicy resolved = resolveShutdownPolicy(policy);
		switch (resolved) {
			case SAVE:
				saveProgramLocked(true);
				break;
			case DISCARD:
				discardProgramLocked();
				break;
			case NONE:
			case UNSPECIFIED:
			default:
				break;
		}
	}

	/**
	 * Normalize a missing wire policy without selecting an application policy.
	 */
	static SessionContract.ShutdownPolicy resolveShutdownPolicy(
			SessionContract.ShutdownPolicy policy) {
		if (policy == null) {
			return SessionContract.ShutdownPolicy.UNSPECIFIED;
		}
		return policy;
	}

	/** Saves the current program; a save that cannot happen throws. */
	private void saveProgramLocked(boolean allowDeferredHeadless) {
		Program program = currentProgram();
		if (program == null) {
			throw new SessionRpcException(SessionRpcException.NOT_LOADED, "no current program");
		}
		final boolean isHeadless = "headless".equals(hostMode());
		TransactionInfo txInfo = null;
		try {
			txInfo = program.getCurrentTransactionInfo();
		}
		catch (RuntimeException e) {
			Msg.warn(this, "transaction state check failed before save: " + e.getMessage());
		}
		if (txInfo != null) {
			Msg.info(
				this,
				"save blocked by active transaction '" + txInfo.getDescription() +
					"' (host_mode=" + hostMode() + ")");
			for (int i = 0; i < 50; i++) {
				try {
					Thread.sleep(100);
				}
				catch (InterruptedException ie) {
					Thread.currentThread().interrupt();
					break;
				}
				txInfo = null;
				try {
					txInfo = program.getCurrentTransactionInfo();
				}
				catch (RuntimeException e) {
					// ignore — retry
				}
				if (txInfo == null) {
					break;
				}
			}
			if (txInfo != null) {
				if (isHeadless && allowDeferredHeadless) {
					Msg.info(
						this,
						"deferring save until headless shutdown after active transaction '" +
							txInfo.getDescription() + "'");
					return;
				}
				Msg.warn(this, "save timed out waiting for active transaction: " + txInfo.getDescription());
				throw new SessionRpcException(SessionRpcException.ACCESS_CONFLICT,
					"save blocked: transaction '" + txInfo.getDescription() + "' is still open");
			}
			Msg.info(this, "transaction cleared, proceeding with save");
		}
		boolean canSave = false;
		try {
			canSave = program.canSave();
		}
		catch (RuntimeException e) {
			Msg.warn(this, "canSave check failed; attempting save anyway: " + e.getMessage());
		}
		try {
			program.save("libghidra save", TaskMonitor.DUMMY);
		}
		catch (IOException | CancelledException e) {
			Msg.warn(this, "save failed (host_mode=" + hostMode() + ", canSave=" + canSave + "): " +
				e.getMessage());
			throw SessionRpcException.internalError("save failed: " + e.getMessage());
		}
		catch (RuntimeException e) {
			Msg.warn(this, "runtime save failure (host_mode=" + hostMode() + ", canSave=" + canSave + "): " +
				e.getMessage());
			throw SessionRpcException.internalError("save failed: " + e.getMessage());
		}
	}

	/** Undoes every edit to the current program; a failure throws. */
	private void discardProgramLocked() {
		state.invalidateJavaSessions();
		Program program = currentProgram();
		if (program == null) {
			throw new SessionRpcException(SessionRpcException.NOT_LOADED, "no current program");
		}
		try {
			int count = 0;
			while (program.canUndo()) {
				program.undo();
				count++;
				if (count > 10000) {
					break;
				}
			}
		}
		catch (IOException e) {
			throw SessionRpcException.internalError("discard failed: " + e.getMessage());
		}
	}

	private static final class LibGhidraProjectManager extends DefaultProjectManager {
	}
}
