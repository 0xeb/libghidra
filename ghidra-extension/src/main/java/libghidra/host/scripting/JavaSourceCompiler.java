// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.scripting;

import ghidra.app.script.GhidraScript;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.net.URI;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import javax.tools.*;
import libghidra.host.contract.JavaContract;

/** JDK compiler backed entirely by memory; compiled classes are never installed. */
public final class JavaSourceCompiler {
	private JavaSourceCompiler() {}
	public static JavaClassLoader compile(JavaContract.Request request,
	    List<JavaContract.Diagnostic> diagnostics, PrintWriter errors) throws IOException {
		JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
		if (compiler == null)
			throw new IllegalStateException("the host requires a JDK compiler");
		var collector = new DiagnosticCollector<JavaFileObject>();
		var loader = new JavaClassLoader(JavaExecution.class.getClassLoader());
		try (var standard = compiler.getStandardFileManager(
		         collector, Locale.ROOT, java.nio.charset.StandardCharsets.UTF_8)) {
			var manager = new ForwardingJavaFileManager<StandardJavaFileManager>(standard) {
				@Override
				public JavaFileObject getJavaFileForOutput(
				    Location location, String name, JavaFileObject.Kind kind, FileObject sibling) {
					return new SimpleJavaFileObject(
					    URI.create("memory:///" + name.replace('.', '/') + kind.extension), kind) {
						public OutputStream openOutputStream() {
							return new ByteArrayOutputStream() {
								public void close() throws IOException {
									loader.add(name, toByteArray());
									super.close();
								}
							};
						}
					};
				}
			};
			var sources = new ArrayList<JavaFileObject>();
			var names = new HashSet<String>();
			for (var file : request.files()) {
				String name = file.name();
				if (name == null || !name.endsWith(".java") || name.startsWith("/") || name.contains("\\")
				    || java.util.Arrays.asList(name.split("/", -1)).contains("..") || !names.add(name))
					throw new IllegalArgumentException("invalid or duplicate Java source name: " + name);
				URI uri;
				try {
					uri = new URI("memory", null, "/" + name, null);
				} catch (java.net.URISyntaxException error) {
					throw new IllegalArgumentException("invalid Java source name", error);
				}
				sources.add(new SimpleJavaFileObject(uri, JavaFileObject.Kind.SOURCE) {
					public CharSequence getCharContent(boolean ignoreErrors) {
						return file.source();
					}
				});
			}
			if (sources.isEmpty() || request.entryClass() == null || request.entryClass().isBlank())
				throw new IllegalArgumentException("script entry class and source files are required");
			boolean success =
			    compiler
			        .getTask(errors, manager, collector,
			            List.of("-classpath", JavaClasspath.current(), "-proc:none", "-encoding", "UTF-8"),
			            null, sources)
			        .call();
			for (var d : collector.getDiagnostics()) {
				diagnostics.add(new JavaContract.Diagnostic(
				    d.getSource() != null ? d.getSource().toUri().getPath().substring(1) : "",
				    d.getKind().name().toLowerCase(Locale.ROOT), d.getMessage(Locale.ROOT), d.getLineNumber(),
				    d.getColumnNumber()));
			}
			if (!success)
				throw new JavaInterpreter.CompilationFailure("Java source compilation failed");
			return loader;
		} catch (Throwable error) {
			loader.close();
			throw error;
		}
	}
	public static GhidraScript instantiate(JavaClassLoader loader, String entryClass)
	    throws ReflectiveOperationException {
		Class<?> type = loader.loadClass(entryClass);
		if (!GhidraScript.class.isAssignableFrom(type))
			throw new IllegalArgumentException("Java entry class must extend GhidraScript");
		return (GhidraScript) type.getConstructor().newInstance();
	}
}
