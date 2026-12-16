// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.scripting;
import java.io.File;
import java.net.URLClassLoader;
import java.util.LinkedHashSet;

public final class JavaClasspath {
	private JavaClasspath() {}
	public static String current() {
		var paths = new LinkedHashSet<String>();
		for (String path : System.getProperty("java.class.path", "")
		         .split(java.util.regex.Pattern.quote(File.pathSeparator)))
			if (!path.isEmpty())
				paths.add(path);
		for (ClassLoader loader = JavaExecution.class.getClassLoader(); loader != null;
		    loader = loader.getParent()) {
			if (loader instanceof URLClassLoader urls)
				for (var url : urls.getURLs()) {
					try {
						if (url.getProtocol().equals("file"))
							paths.add(new File(url.toURI()).getPath());
					} catch (Exception error) {
						throw new IllegalStateException("invalid host classpath", error);
					}
				}
		}
		for (Class<?> type : new Class<?>[] {JavaExecution.class, ghidra.app.script.GhidraScript.class}) {
			try {
				paths.add(
				    new File(type.getProtectionDomain().getCodeSource().getLocation().toURI()).getPath());
			} catch (Exception error) {
				throw new IllegalStateException("cannot locate Java host classes", error);
			}
		}
		return String.join(File.pathSeparator, paths);
	}
}
