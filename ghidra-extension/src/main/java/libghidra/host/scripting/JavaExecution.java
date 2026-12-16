// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.scripting;

import ghidra.app.script.GhidraState;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.util.task.TaskMonitor;
import java.io.PrintWriter;
import java.util.Map;

/** Request-local bridge shared by snippets and freshly compiled GhidraScript classes. */
public final class JavaExecution {
	private static final ThreadLocal<Context> CURRENT = new ThreadLocal<>();
	private JavaExecution() {}
	public static final class Context {
		public final GhidraState state;
		public final TaskMonitor monitor;
		public final FlatProgramAPI api;
		public final Map<String, Object> arguments;
		public final Map<String, Object> session;
		public final PrintWriter out;
		public final PrintWriter err;
		public Object result;
		public boolean hasResult;
		public Context(GhidraState state, TaskMonitor monitor, Map<String, Object> arguments,
		    Map<String, Object> session, PrintWriter out, PrintWriter err) {
			this.state = state;
			this.monitor = monitor;
			this.arguments = arguments;
			this.session = session;
			this.out = out;
			this.err = err;
			api = new FlatProgramAPI(state.getCurrentProgram(), monitor);
		}
	}
	public static Context context() {
		Context context = CURRENT.get();
		if (context == null)
			throw new IllegalStateException("no Java execution on this thread");
		return context;
	}
	public static Map<String, Object> arguments() {
		return context().arguments;
	}
	public static Map<String, Object> session() {
		return context().session;
	}
	public static void result(Object value) {
		context().result = value;
		context().hasResult = true;
	}
	public static void print(Object value) {
		context().out.print(value);
		context().out.flush();
	}
	public static void println(Object value) {
		context().out.println(value);
	}
	public static void println() {
		context().out.println();
	}
	public static void printerr(Object value) {
		context().err.println(value);
	}
	/** Host runner scope. Calling code runs on the same thread as the RPC. */
	public static Scope bind(Context context) {
		Context previous = CURRENT.get();
		CURRENT.set(context);
		return () -> {
			if (previous == null)
				CURRENT.remove();
			else
				CURRENT.set(previous);
		};
	}
	public interface Scope extends AutoCloseable {
		@Override void close();
	}
}
