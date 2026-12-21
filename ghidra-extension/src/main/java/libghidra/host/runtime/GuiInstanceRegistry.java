// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.runtime;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Locale;

import ghidra.framework.model.DomainFile;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;

/**
 * Per-PID loopback discovery record for live Ghidra GUI LibGhidraHost instances.
 * Never persists auth tokens to disk; external tools verify PID liveness and
 * probe HealthService/GetStatus before steering an instance.
 */
public final class GuiInstanceRegistry {
	private final Path instanceDir;
	private Path currentFile;
	private Thread shutdownHook;

	public GuiInstanceRegistry() {
		this(defaultInstancesDir());
	}

	public GuiInstanceRegistry(Path instanceDir) {
		this.instanceDir = instanceDir;
	}

	public static Path defaultInstancesDir() {
		String override = System.getProperty("libghidra.instances.dir", "");
		if (!override.isBlank()) {
			return Path.of(override);
		}
		String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
		if (os.contains("win")) {
			String localAppData = System.getenv("LOCALAPPDATA");
			if (localAppData != null && !localAppData.isBlank()) {
				return Path.of(localAppData, "libghidra", "instances");
			}
			return Path.of(System.getProperty("user.home", "."), "AppData", "Local", "libghidra", "instances");
		}
		String xdgRuntime = System.getenv("XDG_RUNTIME_DIR");
		if (xdgRuntime != null && !xdgRuntime.isBlank()) {
			return Path.of(xdgRuntime, "libghidra", "instances");
		}
		String xdgCache = System.getenv("XDG_CACHE_HOME");
		if (xdgCache != null && !xdgCache.isBlank()) {
			return Path.of(xdgCache, "libghidra", "instances");
		}
		return Path.of(System.getProperty("user.home", "."), ".cache", "libghidra", "instances");
	}

	public synchronized void publish(
			String bind,
			int port,
			boolean authRequired,
			PluginTool tool,
			Program program) {
		if (port <= 0) return;
		long pid = ProcessHandle.current().pid();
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

		String programPath = "";
		String programName = "";
		String sha256 = "";
		if (program != null) {
			programName = safe(program.getName());
			sha256 = safe(program.getExecutableSHA256());
			try {
				DomainFile df = program.getDomainFile();
				if (df != null) {
					programPath = safe(df.getPathname());
				}
			}
			catch (Throwable ignored) {}
		}

		String json = "{\n"
			+ "  \"pid\": " + pid + ",\n"
			+ "  \"bind\": \"" + escapeJson(safe(bind)) + "\",\n"
			+ "  \"port\": " + port + ",\n"
			+ "  \"auth_required\": " + authRequired + ",\n"
			+ "  \"project_path\": \"" + escapeJson(projectPath) + "\",\n"
			+ "  \"project_name\": \"" + escapeJson(projectName) + "\",\n"
			+ "  \"program_path\": \"" + escapeJson(programPath) + "\",\n"
			+ "  \"program_name\": \"" + escapeJson(programName) + "\",\n"
			+ "  \"sha256\": \"" + escapeJson(sha256) + "\",\n"
			+ "  \"started_unix_ms\": " + System.currentTimeMillis() + "\n"
			+ "}\n";

		try {
			Files.createDirectories(instanceDir);
			restrictPosixPermissions(instanceDir, "rwx------");
			Path target = instanceDir.resolve("gui-" + pid + "-" + port + ".json");
			Path tmp = instanceDir.resolve(".gui-" + pid + "-" + port + ".tmp");
			Files.writeString(tmp, json, StandardCharsets.UTF_8);
			restrictPosixPermissions(tmp, "rw-------");
			try {
				Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
			}
			catch (IOException ignored) {
				Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
			}
			if (currentFile != null && !currentFile.equals(target)) {
				Files.deleteIfExists(currentFile);
			}
			currentFile = target;
			ensureShutdownHook();
		}
		catch (Throwable e) {
			Msg.warn(this, "libghidra GUI instance registry write failed: " + e.getMessage());
		}
	}

	public synchronized void clear() {
		if (currentFile != null) {
			try {
				Files.deleteIfExists(currentFile);
			}
			catch (IOException ignored) {}
			currentFile = null;
		}
	}

	private void ensureShutdownHook() {
		if (shutdownHook != null) return;
		shutdownHook = new Thread(this::clear, "libghidra-instance-registry-cleanup");
		try {
			Runtime.getRuntime().addShutdownHook(shutdownHook);
		}
		catch (IllegalStateException ignored) {}
	}

	private static void restrictPosixPermissions(Path path, String perms) {
		try {
			Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(perms));
		}
		catch (UnsupportedOperationException | IOException ignored) {
			// Non-POSIX filesystem (Windows).
		}
	}

	private static String safe(String s) {
		return s == null ? "" : s;
	}

	private static String escapeJson(String s) {
		StringBuilder sb = new StringBuilder(s.length() + 8);
		for (int i = 0; i < s.length(); ++i) {
			char c = s.charAt(i);
			switch (c) {
				case '\\' -> sb.append("\\\\");
				case '"' -> sb.append("\\\"");
				case '\b' -> sb.append("\\b");
				case '\f' -> sb.append("\\f");
				case '\n' -> sb.append("\\n");
				case '\r' -> sb.append("\\r");
				case '\t' -> sb.append("\\t");
				default -> {
					if (c < 0x20) {
						sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
					}
					else {
						sb.append(c);
					}
				}
			}
		}
		return sb.toString();
	}
}
