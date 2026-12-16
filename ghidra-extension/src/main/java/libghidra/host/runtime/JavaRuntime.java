// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.runtime;

import ghidra.app.script.GhidraScript;
import ghidra.app.script.GhidraState;
import ghidra.app.script.ScriptControls;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.util.ProgramLocation;
import ghidra.program.util.ProgramSelection;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.InvocationTargetException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.tools.ToolProvider;
import libghidra.host.contract.JavaContract;
import libghidra.host.scripting.*;

public final class JavaRuntime extends RuntimeSupport implements JavaOperations, AutoCloseable {
	public record GuiContext(PluginTool tool, ghidra.program.model.listing.Program program,
	    ProgramLocation location, ProgramSelection selection, ProgramSelection highlight) {}
	private volatile GuiContext gui;
	private final SessionRuntime sessionRuntime;
	private final Map<String, Session> sessions = new ConcurrentHashMap<>();
	private final AtomicBoolean closed = new AtomicBoolean();
	public JavaRuntime(HostState state, SessionRuntime sessionRuntime) {
		super(state);
		this.sessionRuntime = sessionRuntime;
		state.setJavaSessionInvalidator(this::invalidateSessions);
		JavaOutput.acquireRouting();
	}
	public void setGuiContext(GuiContext context) {
		gui = context;
	}
	public void invalidateSessions() {
		for (Session session : sessions.values()) session.invalidate();
		sessions.clear();
	}
	@Override
	public void close() {
		if (closed.compareAndSet(false, true)) {
			invalidateSessions();
			JavaOutput.releaseRouting();
		}
	}
	public static boolean available() {
		return ToolProvider.getSystemJavaCompiler() != null;
	}
	private void ready() {
		if (closed.get() || state.isClosing())
			throw new SessionRpcException(
			    SessionRpcException.ACCESS_CONFLICT, "Java runtime is closed or the program is switching");
		if (!available())
			throw new SessionRpcException(
			    SessionRpcException.CONFIG_ERROR, "Java execution requires a full JDK");
	}
	private Session find(String id) {
		Session session = sessions.get(id);
		if (session != null && session.generation != state.guiBindingGeneration()) {
			sessions.remove(id, session);
			session.invalidate();
			session = null;
		}
		if (session == null)
			throw new SessionRpcException(
			    SessionRpcException.NOT_FOUND, "Java session does not exist or its program was closed");
		return session;
	}
	@Override
	public JavaContract.SessionInfo createJavaSession(JavaContract.CreateRequest request) {
		try (var ignored = writeLock()) {
			ready();
			var program = requireProgram();
			long generation = state.guiBindingGeneration();
			if (state.isClosing())
				throw new SessionRpcException(SessionRpcException.ACCESS_CONFLICT, "program is switching");
			Session session = new Session(new JavaContract.SessionInfo(UUID.randomUUID().toString(),
			                                  program.getUniqueProgramID(), System.currentTimeMillis()),
			    generation);
			sessions.put(session.info.sessionId(), session);
			return session.info;
		}
	}
	@Override
	public List<JavaContract.SessionInfo> listJavaSessions(JavaContract.ListRequest request) {
		try (var ignored = readLock()) {
			ready();
			requireProgram();
			return sessions.values()
			    .stream()
			    .filter(s -> s.generation == state.guiBindingGeneration())
			    .map(s -> s.info)
			    .sorted(java.util.Comparator.comparing(JavaContract.SessionInfo::sessionId))
			    .toList();
		}
	}
	@Override
	public JavaContract.SessionInfo resetJavaSession(JavaContract.SessionRequest request) {
		try (var ignored = writeLock()) {
			ready();
			requireProgram();
			Session session = find(requireText(request.sessionId(), "session_id"));
			session.reset();
			return session.info;
		}
	}
	@Override
	public JavaContract.CloseResponse closeJavaSession(JavaContract.SessionRequest request) {
		try (var ignored = writeLock()) {
			ready();
			requireProgram();
			Session session = find(requireText(request.sessionId(), "session_id"));
			sessions.remove(session.info.sessionId());
			session.invalidate();
			return new JavaContract.CloseResponse(true);
		}
	}
	@Override
	public JavaContract.Report executeJava(JavaContract.Request request) {
		requireRequest(request);
		long started = System.nanoTime();
		var out = new JavaOutput();
		var err = new JavaOutput();
		var diagnostics = new ArrayList<JavaContract.Diagnostic>();
		var writer = new PrintWriter(out, true, StandardCharsets.UTF_8);
		var errors = new PrintWriter(err, true, StandardCharsets.UTF_8);
		String phase = "prepare";
		String transaction = "not_started";
		JavaContract.Value result = null;
		Throwable failure = null;
		String errorCode = null;
		Session session = null;
		boolean independent = request.sessionId().isEmpty();
		ghidra.program.model.listing.Program executionProgram = null;
		Object executionConsumer = new Object();
		LockScope executionLock = null;
		boolean sessionStarted = false;
		try {
			executionLock = writeLock();
			ready();
			var program = requireProgram();
			if (!program.addConsumer(executionConsumer))
				throw new SessionRpcException(
				    SessionRpcException.NOT_LOADED, "program closed before Java execution");
			executionProgram = program;
			if (request.timeoutMs() < 0)
				throw new IllegalArgumentException("timeout_ms exceeds supported range");
			if (program.getCurrentTransactionInfo() != null)
				throw new SessionRpcException(
				    SessionRpcException.ACCESS_CONFLICT, "program already has an open transaction");
			session =
			    independent ? new Session(null, state.guiBindingGeneration()) : find(request.sessionId());
			session.begin();
			sessionStarted = true;
			var nativeArgs = new LinkedHashMap<String, Object>();
			request.arguments().forEach((key, value) -> nativeArgs.put(key, JavaValues.decode(value)));
			var monitor = new TaskMonitorAdapter() {
				@Override
				public boolean isCancelled() {
					return super.isCancelled() || closed.get() || state.isClosing()
					    || RequestCancellation.isCancelled()
					    || (request.timeoutMs() > 0
					        && System.nanoTime() - started
					            >= TimeUnit.MILLISECONDS.toNanos(request.timeoutMs()));
				}
				@Override
				public void checkCancelled() throws CancelledException {
					if (isCancelled())
						throw new CancelledException();
				}
			};
			GuiContext snapshot = gui;
			boolean attached = snapshot != null && snapshot.program() == program;
			var runState = new GhidraState(attached ? snapshot.tool() : null,
			    attached && snapshot.tool() != null ? snapshot.tool().getProject()
			                                        : sessionRuntime.projectForJava(),
			    program, attached ? snapshot.location() : null, attached ? copy(snapshot.selection()) : null,
			    attached ? copy(snapshot.highlight()) : null);
			var context =
			    new JavaExecution.Context(runState, monitor, nativeArgs, session.values, writer, errors);
			int tx =
			    program.startTransaction("libghidra Java " + (request.preview() ? "preview" : "execution"));
			boolean commit = false;
			GhidraScript script = null;
			try (var binding = JavaExecution.bind(context); var output = JavaOutput.bind(out, err)) {
				monitor.checkCancelled();
				if (request.snippet() != null) {
					phase = "execute";
					session.interpreter().execute(request.snippet(), diagnostics);
				} else {
					phase = "compile";
					try (var loader = JavaSourceCompiler.compile(request, diagnostics, errors)) {
						monitor.checkCancelled();
						phase = "execute";
						script = JavaSourceCompiler.instantiate(loader, request.entryClass());
						script.set(runState, new ScriptControls(writer, errors, false, monitor));
						script.setScriptArgs(request.scriptArgs().toArray(String[] ::new));
						boolean runSuccess = false;
						try {
							var method = GhidraScript.class.getDeclaredMethod("run");
							method.setAccessible(true);
							method.invoke(script);
							runSuccess = true;
						} finally {
							script.cleanup(runSuccess);
						}
					}
				}
				phase = "result";
				if (context.hasResult)
					result = JavaValues.encode(context.result);
				monitor.checkCancelled();
				commit = !request.preview();
				phase = "complete";
			} catch (Throwable error) {
				failure = unwrap(error);
				if (error instanceof JavaInterpreter.CompilationFailure)
					phase = "compile";
				errorCode = monitor.isCancelled() || failure instanceof CancelledException
				    ? SessionRpcException.CANCELLED
				    : error instanceof JavaInterpreter.CompilationFailure
				    ? SessionRpcException.PARSE_ERROR
				    : SessionRpcException.EXECUTION_ERROR;
			} finally {
				try {
					if (script != null)
						script.end(commit && failure == null);
				} catch (Throwable error) {
					failure = unwrap(error);
					errorCode = SessionRpcException.EXECUTION_ERROR;
					commit = false;
					phase = "transaction";
				}
				try {
					boolean wantedCommit = commit && failure == null;
					boolean committed = program.endTransaction(tx, wantedCommit);
					transaction = committed ? "committed" : "rolled_back";
					if (wantedCommit && !committed) {
						failure = new IllegalStateException("a nested transaction aborted Java execution");
						errorCode = SessionRpcException.EXECUTION_ERROR;
						phase = "transaction";
					}
				} catch (Throwable error) {
					failure = unwrap(error);
					errorCode = SessionRpcException.INTERNAL_ERROR;
					phase = "transaction";
				}
				state.invalidateDecompiler();
			}
		} catch (Throwable error) {
			failure = unwrap(error);
			errorCode = failure instanceof SessionRpcException rpc ? rpc.code()
			    : failure instanceof IllegalArgumentException      ? SessionRpcException.INVALID_ARGUMENT
			                                                       : SessionRpcException.INTERNAL_ERROR;
		} finally {
			writer.flush();
			errors.flush();
			try {
				if (sessionStarted) {
					session.end();
					if (independent)
						session.invalidate();
				}
			} catch (Throwable error) {
				failure = unwrap(error);
				errorCode = SessionRpcException.INTERNAL_ERROR;
				phase = "cleanup";
			} finally {
				// Session teardown must finish before another request acquires the program.
				if (executionLock != null)
					executionLock.close();
				// Keep the database alive through transaction teardown even if its GUI tab closes.
				// Release outside the host lock: database-close notifications may use Swing.
				if (executionProgram != null)
					executionProgram.release(executionConsumer);
			}
		}
		JavaContract.ExceptionInfo exception = null;
		if (failure != null) {
			var trace = new StringWriter();
			failure.printStackTrace(new PrintWriter(trace));
			String type = failure instanceof jdk.jshell.EvalException eval ? eval.getExceptionClassName()
			                                                               : failure.getClass().getName();
			exception = new JavaContract.ExceptionInfo(type,
			    failure.getMessage() != null ? failure.getMessage() : failure.toString(), trace.toString());
		}
		var report = new JavaContract.Report(result, out.text(), err.text(), List.copyOf(diagnostics),
		    exception, phase, transaction, TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started),
		    out.truncated(), err.truncated());
		if (failure != null)
			throw new SessionRpcException(errorCode, exception.message(), report);
		return report;
	}
	private static ProgramSelection copy(ProgramSelection selection) {
		return selection != null ? new ProgramSelection(selection) : null;
	}
	private static Throwable unwrap(Throwable error) {
		while (
		    (error instanceof InvocationTargetException || error instanceof JavaInterpreter.EvaluationFailure)
		    && error.getCause() != null)
			error = error.getCause();
		return error;
	}
	private static final class Session {
		final JavaContract.SessionInfo info;
		final long generation;
		final Map<String, Object> values = new LinkedHashMap<>();
		JavaInterpreter interpreter;
		boolean busy;
		boolean invalid;
		Session(JavaContract.SessionInfo info, long generation) {
			this.info = info;
			this.generation = generation;
		}
		synchronized void begin() {
			if (invalid)
				throw new SessionRpcException(SessionRpcException.NOT_FOUND, "Java session was invalidated");
			if (busy)
				throw new SessionRpcException(SessionRpcException.ACCESS_CONFLICT, "Java session is busy");
			busy = true;
		}
		JavaInterpreter interpreter() {
			if (interpreter == null)
				interpreter = new JavaInterpreter();
			return interpreter;
		}
		synchronized void end() {
			busy = false;
			if (invalid)
				reset();
		}
		synchronized void invalidate() {
			invalid = true;
			if (!busy)
				reset();
		}
		synchronized void reset() {
			if (interpreter != null) {
				interpreter.close();
				interpreter = null;
			}
			values.clear();
		}
	}
}
