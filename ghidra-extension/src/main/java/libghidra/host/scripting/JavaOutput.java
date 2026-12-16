// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.scripting;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;

/** Bounded request output; other threads retain their original host streams. */
public final class JavaOutput extends OutputStream {
	private static final int LIMIT = 1024 * 1024;
	private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
	private boolean truncated;
	@Override
	public synchronized void write(int b) {
		if (bytes.size() < LIMIT)
			bytes.write(b);
		else
			truncated = true;
	}
	@Override
	public synchronized void write(byte[] b, int offset, int count) {
		int available = Math.min(count, LIMIT - bytes.size());
		bytes.write(b, offset, available);
		if (available < count)
			truncated = true;
	}
	public synchronized String text() {
		return bytes.toString(StandardCharsets.UTF_8);
	}
	public synchronized boolean truncated() {
		return truncated;
	}
	private static final ThreadLocal<JavaOutput[]> ROUTE = new ThreadLocal<>();
	private static PrintStream originalOut;
	private static PrintStream originalErr;
	private static int users;
	private static PrintStream routedOut;
	private static PrintStream routedErr;
	public static synchronized void acquireRouting() {
		if (users++ != 0)
			return;
		originalOut = System.out;
		originalErr = System.err;
		routedOut = route(originalOut, 0);
		routedErr = route(originalErr, 1);
		System.setOut(routedOut);
		System.setErr(routedErr);
	}
	public static synchronized void releaseRouting() {
		if (--users != 0)
			return;
		if (System.out == routedOut)
			System.setOut(originalOut);
		if (System.err == routedErr)
			System.setErr(originalErr);
	}
	private static PrintStream route(PrintStream fallback, int index) {
		return new PrintStream(new OutputStream() {
			public void write(int b) {
				var route = ROUTE.get();
				if (route == null)
					fallback.write(b);
				else
					route[index].write(b);
			}
			public void write(byte[] b, int off, int len) {
				var route = ROUTE.get();
				if (route == null)
					fallback.write(b, off, len);
				else
					route[index].write(b, off, len);
			}
			public void flush() {
				fallback.flush();
			}
		}, true, StandardCharsets.UTF_8) {
			@Override
			public void close() {
				flush();
			}
		};
	}
	public static JavaExecution.Scope bind(JavaOutput out, JavaOutput err) {
		var previous = ROUTE.get();
		ROUTE.set(new JavaOutput[] {out, err});
		return () -> {
			if (previous == null)
				ROUTE.remove();
			else
				ROUTE.set(previous);
		};
	}
}
