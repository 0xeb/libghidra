// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.scripting;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import jdk.jshell.JShell;
import jdk.jshell.Snippet;
import jdk.jshell.execution.DirectExecutionControl;
import jdk.jshell.spi.ExecutionControl;
import jdk.jshell.spi.ExecutionControlProvider;
import jdk.jshell.spi.ExecutionEnv;
import libghidra.host.contract.JavaContract;

/** Same-thread JShell, preserving the host's lock and request-local cancellation. */
public final class JavaInterpreter implements AutoCloseable {
	private final JavaClassLoader loader = new JavaClassLoader(JavaExecution.class.getClassLoader());
	private final JShell shell;
	public JavaInterpreter() {
		shell =
		    JShell.builder()
		        .executionEngine(
		            new ExecutionControlProvider() {
			            public String name() {
				            return "libghidra-direct";
			            }
			            public ExecutionControl generate(ExecutionEnv env, Map<String, String> parameters) {
				            return new DirectExecutionControl(loader);
			            }
		            },
		            Map.of())
		        .build();
		shell.addToClasspath(JavaClasspath.current());
		evaluate("import static libghidra.host.scripting.JavaExecution.*; import java.util.*;",
		    new java.util.ArrayList<>(), false);
	}
	public void execute(String source, List<JavaContract.Diagnostic> diagnostics) {
		evaluate("""
            ghidra.program.model.listing.Program currentProgram = context().state.getCurrentProgram();
            ghidra.program.model.address.Address currentAddress = context().state.getCurrentAddress();
            ghidra.program.util.ProgramSelection currentSelection = context().state.getCurrentSelection();
            ghidra.program.util.ProgramSelection currentHighlight = context().state.getCurrentHighlight();
            ghidra.framework.plugintool.PluginTool tool = context().state.getTool();
            ghidra.util.task.TaskMonitor monitor = context().monitor;
            ghidra.program.flatapi.FlatProgramAPI api = context().api;
            java.util.Map<String,Object> args = arguments();
            java.util.Map<String,Object> session = session();
            """, diagnostics, false);
		evaluate(source, diagnostics, true);
	}
	private void evaluate(String source, List<JavaContract.Diagnostic> diagnostics, boolean user) {
		String remaining = source;
		int offset = 0;
		while (!remaining.isBlank()) {
			checkCancelled();
			var completion = shell.sourceCodeAnalysis().analyzeCompletion(remaining);
			String part = completion.source();
			if (!completion.completeness().isComplete() || part == null || part.isBlank()) {
				diagnostics.add(new JavaContract.Diagnostic("snippet.java", "error", "incomplete Java input",
				    line(source, offset), column(source, offset)));
				throw new CompilationFailure("incomplete Java input");
			}
			var events = shell.eval(part);
			if (events.isEmpty())
				throw new EvaluationFailure(
				    new IllegalStateException("Java interpreter produced no execution event"));
			for (var event : events) {
				if (event.causeSnippet() != null)
					continue;
				final int start = offset;
				shell.diagnostics(event.snippet()).forEach(d -> {
					int position = start + (int) Math.max(0, d.getPosition());
					diagnostics.add(
					    new JavaContract.Diagnostic("snippet.java", d.isError() ? "error" : "warning",
					        d.getMessage(Locale.ROOT), line(source, position), column(source, position)));
				});
				if (event.exception() != null) {
					checkCancelled();
					throw new EvaluationFailure(event.exception());
				}
				if (event.status() != Snippet.Status.VALID)
					throw new CompilationFailure("Java snippet was rejected: " + event.status());
				if (user && event.value() != null)
					JavaExecution.println(event.value());
			}
			checkCancelled();
			String next = completion.remaining();
			offset += remaining.length() - next.length();
			remaining = next;
		}
	}
	private static long line(String source, int position) {
		return 1
		    + source.substring(0, Math.min(position, source.length())).chars().filter(c -> c == '\n').count();
	}
	private static long column(String source, int position) {
		position = Math.min(position, source.length());
		return position - source.lastIndexOf('\n', position - 1);
	}
	private static void checkCancelled() {
		try {
			JavaExecution.context().monitor.checkCancelled();
		} catch (ghidra.util.exception.CancelledException error) {
			throw new EvaluationFailure(error);
		}
	}
	public static final class CompilationFailure extends RuntimeException {
		public CompilationFailure(String message) {
			super(message);
		}
	}
	public static final class EvaluationFailure extends RuntimeException {
		public EvaluationFailure(Throwable cause) {
			super(cause);
		}
	}
	@Override
	public void close() {
		shell.close();
		try {
			loader.close();
		} catch (java.io.IOException error) {
			throw new IllegalStateException(error);
		}
	}
}
