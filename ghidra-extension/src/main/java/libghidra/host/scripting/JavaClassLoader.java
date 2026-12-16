// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.scripting;

import java.io.File;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.HashMap;
import java.util.Map;
import jdk.jshell.execution.LoaderDelegate;
import jdk.jshell.spi.ExecutionControl;

/** Per-interpreter/per-compilation bytecode namespace, parented by the live host. */
public final class JavaClassLoader extends URLClassLoader implements LoaderDelegate {
	private final Map<String, byte[]> bytecode = new HashMap<>();
	public JavaClassLoader(ClassLoader parent) {
		super(new URL[0], parent);
	}
	public void add(String name, byte[] bytes) {
		bytecode.put(name, bytes);
	}
	@Override
	protected synchronized Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
		Class<?> found = findLoadedClass(name);
		if (found == null)
			found = bytecode.containsKey(name) ? findClass(name) : super.loadClass(name, false);
		if (resolve)
			resolveClass(found);
		return found;
	}
	@Override
	public synchronized Class<?> findClass(String name) throws ClassNotFoundException {
		Class<?> loaded = findLoadedClass(name);
		if (loaded != null)
			return loaded;
		byte[] bytes = bytecode.get(name);
		return bytes != null ? defineClass(name, bytes, 0, bytes.length) : super.findClass(name);
	}
	@Override
	public void load(ExecutionControl.ClassBytecodes[] classes)
	    throws ExecutionControl.ClassInstallException {
		boolean[] installed = new boolean[classes.length];
		for (var item : classes) add(item.name(), item.bytecodes());
		try {
			for (int i = 0; i < classes.length; i++) {
				loadClass(classes[i].name()).getDeclaredMethods();
				installed[i] = true;
			}
		} catch (Throwable error) {
			throw new ExecutionControl.ClassInstallException(error.toString(), installed);
		}
	}
	@Override
	public void classesRedefined(ExecutionControl.ClassBytecodes[] classes) {
		for (var item : classes) add(item.name(), item.bytecodes());
	}
	@Override
	public void addToClasspath(String path) throws ExecutionControl.InternalException {
		try {
			for (String item : path.split(java.util.regex.Pattern.quote(File.pathSeparator)))
				if (!item.isEmpty())
					addURL(new File(item).toURI().toURL());
		} catch (Exception error) {
			throw new ExecutionControl.InternalException(error.toString());
		}
	}
	@Override
	public void close() throws java.io.IOException {
		super.close();
	}
}
