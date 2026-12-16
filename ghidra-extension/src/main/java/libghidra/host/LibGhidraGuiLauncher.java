// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
package libghidra.host;

import ghidra.GhidraApplicationLayout;
import ghidra.GhidraLaunchable;
import ghidra.GhidraRun;
import ghidra.app.services.ProgramManager;
import ghidra.framework.main.AppInfo;
import ghidra.framework.model.Project;
import ghidra.framework.model.DomainFile;
import ghidra.framework.project.tool.GhidraToolTemplate;
import ghidra.app.CorePluginPackage;
import org.jdom2.Element;
import ghidra.framework.plugintool.PluginTool;
import java.awt.GraphicsEnvironment;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.swing.SwingUtilities;

/** Distribution entry point for an independently owned GUI and its initial RPC host. */
public final class LibGhidraGuiLauncher implements GhidraLaunchable {
    private final AtomicBoolean cancelled = new AtomicBoolean();
    private volatile LibGhidraHostPlugin plugin;
    private Path directory;
    private String launchId;
    private volatile String phase = "configuration";
    private long deadline;

    @Override
    public void launch(GhidraApplicationLayout layout, String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("Expected a launch Properties file");
        Path config = Path.of(args[0]).toAbsolutePath();
        directory = config.getParent();
        Properties options = new Properties();
        try (Reader reader = Files.newBufferedReader(config, StandardCharsets.UTF_8)) {
            options.load(reader);
        }
        launchId = required(options, "launch_id");
        System.out.println("LIBGHIDRA_GUI_START launch_id=" + launchId + " pid=" + ProcessHandle.current().pid());
        long timeout = Long.parseLong(required(options, "timeout_ms"));
        deadline = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(timeout);
        Thread watcher = new Thread(this::watchStartup, "libghidra-gui-startup-cancel");
        watcher.setDaemon(true);
        watcher.start();
        try {
            if (GraphicsEnvironment.isHeadless()) throw new IOException("No GUI display is available");
            Path project = Path.of(required(options, "project_file")).toRealPath();
            phase = "GUI initialization / project open";
            new GhidraRun().launch(layout, new String[] { project.toString() });
            Thread worker = new Thread(() -> {
                try { openProgramAndStart(options, project); }
                catch (Throwable error) { fail(error); }
            }, "libghidra-gui-startup");
            worker.setDaemon(true);
            worker.start();
        }
        catch (Throwable error) { fail(error); }
    }

    private static String required(Properties options, String name) {
        String value = options.getProperty(name);
        if (value == null || value.isEmpty()) throw new IllegalArgumentException("Missing " + name);
        return value;
    }

    private boolean isCancelled() {
        return cancelled.get() || Files.exists(directory.resolve("cancel")) || System.nanoTime() >= deadline;
    }

    private void checkCancelled() throws IOException {
        if (isCancelled()) throw new IOException("Automatic startup cancelled or timed out");
    }

    private void watchStartup() {
        try {
            while (true) {
                // A successful caller may already have exited when this daemon
                // next runs. Acknowledge before applying the local timeout.
                boolean explicitCancel = cancelled.get() || Files.exists(directory.resolve("cancel"));
                if (!explicitCancel && Files.exists(directory.resolve("ack"))) return;
                if (explicitCancel || System.nanoTime() >= deadline) {
                    cancelled.set(true);
                    LibGhidraHostPlugin host = plugin;
                    if (host != null) host.cancelAutomaticStartup();
                    return;
                }
                Thread.sleep(50);
            }
        }
        catch (InterruptedException error) { Thread.currentThread().interrupt(); }
    }

    private void openProgramAndStart(Properties options, Path projectFile) throws Exception {
        String path = required(options, "program_path");
        while (plugin == null) {
            checkCancelled();
            SwingUtilities.invokeAndWait(() -> {
                if (isCancelled()) return;
                Project project = AppInfo.getActiveProject();
                if (project == null || project.isClosed()) return;
                try {
                    if (!Files.isSameFile(projectFile, Path.of(project.getProjectLocator().getLocation(), project.getProjectLocator().getName() + ".gpr"))) return;
                    if (AppInfo.getFrontEndTool().getProject() != project) return;
                    phase = "program open";
                    var file = project.getProjectData().getFile(path);
                    if (file == null) throw new IllegalArgumentException("Program not found: " + path);
                    PluginTool tool = openProgramTool(project, file);
                    if (tool == null) throw new IllegalStateException("No program tool could open " + path);
                    checkCancelled();
                    ProgramManager manager = tool.getService(ProgramManager.class);
                    if (manager == null || manager.getCurrentProgram() == null ||
                            !manager.getCurrentProgram().getDomainFile().equals(file)) {
                        throw new IllegalStateException("Requested program is not active in its tool");
                    }
                    phase = "plugin activation";
                    plugin = activatePlugin(tool);
                }
                catch (Exception error) { throw new IllegalStateException(error.getMessage(), error); }
            });
            if (plugin == null) Thread.sleep(50);
        }
        checkCancelled();
        phase = "server bind";
        String url = plugin.startAutomaticServer(options.getProperty("bind", "127.0.0.1"),
            Integer.parseInt(options.getProperty("port", "0")), options.getProperty("auth_token", ""),
            this::isCancelled);
        phase = "program readiness";
        var revision = plugin.launchRevision();
        if (revision.programId() == 0 || !path.equals(revision.programPath())) {
            throw new IllegalStateException("Active program changed during automatic startup");
        }
        checkCancelled();
        Properties result = new Properties();
        result.setProperty("state", "ready");
        result.setProperty("url", url);
        result.setProperty("program_id", Long.toUnsignedString(revision.programId()));
        result.setProperty("program_path", revision.programPath());
        publish(result);
    }

    private static PluginTool openProgramTool(Project project, DomainFile file) throws Exception {
        // Reuse the actual restored program tool if it already has this program.
        for (PluginTool running : project.getToolServices().getRunningTools()) {
            ProgramManager manager = running.getService(ProgramManager.class);
            if (manager != null && manager.getCurrentProgram() != null &&
                    file.equals(manager.getCurrentProgram().getDomainFile())) return running;
        }
        var original = project.getToolServices().getDefaultToolTemplate(file);
        if (original == null) throw new IOException("No default program tool for " + file.getPathname());
        // Prepare a transient copy before construction. Ghidra schedules its new-
        // extension prompt while showing a tool; adding the plugin after runTool
        // returns is too late for a fresh configuration. The user's saved template
        // stays untouched, and a newly constructed tool keeps its normal clean state.
        Element xml = original.getToolElement().clone();
        Element core = xml.getChildren("PACKAGE").stream()
            .filter(e -> CorePluginPackage.NAME.equals(e.getAttributeValue("NAME"))).findFirst().orElse(null);
        if (core == null) { core = new Element("PACKAGE").setAttribute("NAME", CorePluginPackage.NAME); xml.addContent(core); }
        String className = LibGhidraHostPlugin.class.getName();
        core.getChildren().removeIf(e -> className.equals(e.getAttributeValue("CLASS")));
        core.addContent(new Element("INCLUDE").setAttribute("CLASS", className));
        var template = new GhidraToolTemplate(original.getIconURL(), xml, original.getSupportedDataTypes());
        PluginTool tool = project.getToolManager().getActiveWorkspace().runTool(template);
        if (tool == null || !tool.acceptDomainFiles(new DomainFile[] { file }))
            throw new IOException("Program tool could not open " + file.getPathname());
        return tool;
    }

    // Must be called on Swing; adding a plugin must not change saved-tool intent.
    static LibGhidraHostPlugin activatePlugin(PluginTool tool) throws Exception {
        boolean dirty = tool.hasConfigChanged();
        try {
            boolean present = tool.getManagedPlugins().stream().anyMatch(p -> p instanceof LibGhidraHostPlugin);
            if (!present) tool.addPlugin(LibGhidraHostPlugin.class.getName());
            return (LibGhidraHostPlugin) tool.getManagedPlugins().stream()
                .filter(p -> p instanceof LibGhidraHostPlugin).findFirst().orElseThrow();
        }
        finally { tool.setConfigChanged(dirty); }
    }

    private void fail(Throwable error) {
        cancelled.set(true);
        LibGhidraHostPlugin host = plugin;
        if (host != null) host.cancelAutomaticStartup();
        error.printStackTrace();
        Properties result = new Properties();
        result.setProperty("state", "failed");
        result.setProperty("phase", phase);
        Throwable cause = error;
        while (cause.getCause() != null) cause = cause.getCause();
        result.setProperty("message", cause.toString());
        try { publish(result); }
        catch (IOException failure) { failure.printStackTrace(); }
    }

    private void publish(Properties properties) throws IOException {
        properties.setProperty("launch_id", launchId);
        Path temporary = directory.resolve("result.tmp");
        try (Writer writer = Files.newBufferedWriter(temporary, StandardCharsets.UTF_8)) {
            properties.store(writer, "LibGhidra GUI launch");
        }
        Files.move(temporary, directory.resolve("result.properties"),
            StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }
}
