// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.runtime;

import java.util.ArrayList;
import java.util.List;

import ghidra.framework.data.DomainObjectAdapterDB;
import ghidra.program.database.ProgramDB;
import libghidra.host.LibGhidraVersion;
import libghidra.host.contract.HealthContract;

public final class HealthRuntime extends RuntimeSupport implements HealthOperations {

	/** Discovery policy only; mutation RPC permission/admission is independent. */
	public enum FunctionAnnotationPublication { FACTS_ONLY, GUARDED_NO_RETURN }
	private final FunctionAnnotationPublication annotationPublication;

	public HealthRuntime(HostState state) {
		this(state, FunctionAnnotationPublication.FACTS_ONLY);
	}

	public HealthRuntime(HostState state, FunctionAnnotationPublication publication) {
		super(state);
		annotationPublication = java.util.Objects.requireNonNull(publication);
	}

	@Override
	public HealthContract.HealthStatusResponse getHealthStatus(
			HealthContract.HealthStatusRequest request) {
		List<String> warnings = new ArrayList<>();
		boolean closing = state.isClosing();
		boolean hasProgram = currentProgram() != null;
		boolean ok = !closing;
		if (closing) {
			warnings.add("host is closing or switching programs");
		}
		else if (state.isAnalysisRunning()) {
			warnings.add("an analysis job owns the program; program RPCs return analysis_running");
		}
		else if (!hasProgram) {
			warnings.add("no active program bound; project/session RPCs remain available");
		}
		else {
			warnings.add("shared state: clients on this endpoint share the active program");
		}
		return new HealthContract.HealthStatusResponse(
			ok,
			"libghidra-host",
			LibGhidraVersion.VERSION,
			hostMode(),
			modificationNumber(),
			warnings);
	}

	@Override
	public HealthContract.CapabilityResponse getCapabilities(
			HealthContract.CapabilityRequest request) {
		// General binding metadata stays lock-free. Scalar facts qualification
		// separately uses bounded read locking and can report a busy profile.
		{
			List<HealthContract.Capability> capabilities = new ArrayList<>();
			var annotations = FunctionAnnotationCapabilities.inspect(state);
			capabilities.add(annotations.getFirst());
			if (annotationPublication == FunctionAnnotationPublication.GUARDED_NO_RETURN) {
				capabilities.add(annotations.getLast());
			}
			var program = currentProgram();
			boolean ready = program != null;
			String programState = ready ? "ready" : "degraded";
			String databaseState = !ready ? "degraded" :
				program instanceof DomainObjectAdapterDB ? "ready" : "unsupported";
			capabilities.add(new HealthContract.Capability(
				"health.status",
				"ready",
				"Service liveness and native modification number"));
			capabilities.add(new HealthContract.Capability(
				"session.revision.read_lock.v1",
				databaseState,
				"GetRevision uses bounded ProgramDB read locking and binding revalidation; normal writers only, not an atomic multi-read snapshot"));
			capabilities.add(new HealthContract.Capability(
				"host.shared_state",
				"ready",
				"All clients on this endpoint share one bound program"));
			capabilities.add(new HealthContract.Capability(
				"program.open",
				"ready",
				ready
					? "Returns metadata for the shared active program"
					: "Can open a project program on managed headless hosts"));
			capabilities.add(new HealthContract.Capability(
				"program.save",
				programState,
				"Persists current program when save is available"));
			capabilities.add(new HealthContract.Capability(
				"program.discard",
				programState,
				"Rewinds undo stack for the current active program"));
			capabilities.add(new HealthContract.Capability(
				"memory.read_bytes",
				programState,
				"Reads raw bytes from mapped program memory"));
			capabilities.add(new HealthContract.Capability(
				"memory.write_bytes",
				programState,
				"Writes raw bytes via transaction"));
			for (String feature : List.of("functions.annotations.v1", "session.program_metadata.v1",
				"memory.address_spaces.v1", "memory.block_lookup.v1")) {
				capabilities.add(new HealthContract.Capability(feature, programState,
					"Native metadata with explicit field presence; source/revision scoped"));
			}
			capabilities.add(new HealthContract.Capability(
				"functions.list",
				programState,
				"Enumerates functions in a requested address range"));
			capabilities.add(new HealthContract.Capability(
				"functions.get",
				programState,
				"Looks up a function by address"));
			capabilities.add(new HealthContract.Capability("functions.rename.entry_set.v1",
				!ready ? "degraded" : program.getClass() == ProgramDB.class ? "ready" : "unsupported",
				"Standard ProgramDB guarded setName preserves default-space function entry keys from expected to receipt effect context; requires independent success and fresh current==effect, not filtered membership or arbitrary revision continuity"));
			capabilities.add(new HealthContract.Capability("functions.rename.receipt.v1", databaseState,
				"Guarded rename returns exact after-write effect context and subject facts; independent completion required, not latest state"));
			capabilities.add(new HealthContract.Capability(
				"functions.rename.conditional",
				databaseState,
				"Conditional rename requires GetRevision binding_id and modification_number; idle database program"));
			capabilities.add(new HealthContract.Capability(
				"functions.rename",
				programState,
				"Renames the function containing a target address"));
			capabilities.add(new HealthContract.Capability(
				"symbols.list",
				programState,
				"Enumerates symbols in a requested address range"));
			capabilities.add(new HealthContract.Capability(
				"symbols.get",
				programState,
				"Looks up the primary symbol at an address"));
			capabilities.add(new HealthContract.Capability(
				"symbols.rename",
				programState,
				"Renames the primary symbol at a target address"));
			capabilities.add(new HealthContract.Capability(
				"symbols.delete",
				programState,
				"Deletes symbols at a target address (optionally filtered by name)"));
			capabilities.add(new HealthContract.Capability(
				"xrefs.list",
				programState,
				"Enumerates references by source-address range"));
			capabilities.add(new HealthContract.Capability(
				"types.list",
				programState,
				"Enumerates data types from the active program data type manager"));
			capabilities.add(new HealthContract.Capability(
				"types.get",
				programState,
				"Looks up a data type by path or name"));
			capabilities.add(new HealthContract.Capability(
				"signatures.get",
				programState,
				"Returns function signature metadata at an address"));
			capabilities.add(new HealthContract.Capability(
				"signatures.list",
				programState,
				"Enumerates function signatures in an address range"));
			capabilities.add(new HealthContract.Capability(
				"types.signature.set",
				programState,
				"Updates a function signature by prototype text"));
			capabilities.add(new HealthContract.Capability(
				"types.param.rename",
				programState,
				"Renames a function parameter by ordinal"));
			capabilities.add(new HealthContract.Capability(
				"types.param.set_type",
				programState,
				"Updates a function parameter data type by ordinal"));
			capabilities.add(new HealthContract.Capability(
				"types.local.rename",
				programState,
				"Renames a function local or parameter using local_id"));
			capabilities.add(new HealthContract.Capability(
				"types.local.set_type",
				programState,
				"Updates a function local or parameter type using local_id"));
			capabilities.add(new HealthContract.Capability(
				"types.data.apply",
				programState,
				"Applies a data type to a data item at an address"));
			capabilities.add(new HealthContract.Capability(
				"types.authoring",
				programState,
				"Creates, deletes, and renames struct, union, enum, and typedef types"));
			capabilities.add(new HealthContract.Capability(
				"types.aliases",
				programState,
				"Creates, deletes, and retargets aliases"));
			capabilities.add(new HealthContract.Capability(
				"types.enum_members",
				programState,
				"Adds, renames, updates, and deletes enum members"));
			capabilities.add(new HealthContract.Capability(
				"types.members",
				programState,
				"Adds, renames, retypes, and deletes composite members"));
			capabilities.add(new HealthContract.Capability(
				"decompiler.function",
				programState,
				"Returns pseudocode for the function containing a target address"));
			capabilities.add(new HealthContract.Capability(
				"decompiler.functions",
				programState,
				"Enumerates pseudocode for functions in an address range"));
			capabilities.add(new HealthContract.Capability(
				"listing.instructions",
				programState,
				"Instruction lookup and listing by address range"));
			capabilities.add(new HealthContract.Capability(
				"listing.comments",
				programState,
				"Comment read, set, and delete surfaces"));
			capabilities.add(new HealthContract.Capability(
				"listing.data.rename",
				programState,
				"Renames or creates a label for a data item address"));
			capabilities.add(new HealthContract.Capability(
				"listing.data.delete",
				programState,
				"Deletes an existing data item by clearing its code units"));
			capabilities.add(new HealthContract.Capability(
				"listing.bookmarks",
				programState,
				"Lists, adds, and deletes bookmarks in address ranges"));
			capabilities.add(new HealthContract.Capability(
				"listing.breakpoints",
				programState,
				"Bookmark-backed live breakpoint CRUD and edit surfaces"));
			capabilities.add(new HealthContract.Capability(
				"program.options",
				programState,
				"Lists every program option category; Analyzers options are settable"));
			capabilities.add(new HealthContract.Capability(
				"program.transactions",
				programState,
				"Undo/redo history and the open transaction of the active program"));
			capabilities.add(new HealthContract.Capability(
				"analysis.jobs",
				"gui".equals(hostMode()) ? "unsupported" : programState,
				"Background auto-analysis jobs: start (changed/all), poll, cancel"));
			capabilities.add(new HealthContract.Capability("java.execute",
				JavaRuntime.available() ? programState : "unsupported",
				"In-process Java snippets and GhidraScript source, typed results, commit or preview"));
			capabilities.add(new HealthContract.Capability("java.sessions",
				JavaRuntime.available() ? programState : "unsupported",
				"Persistent Java variables and shared objects, invalidated on program changes"));
			String uiState = "gui".equalsIgnoreCase(hostMode()) ? "ready" : "unsupported";
			capabilities.add(new HealthContract.Capability("ui.context.v1",
				uiState,
				"Live Ghidra GUI context snapshot (focused view, open panes, cursor, selection, highlight)"));
			capabilities.add(new HealthContract.Capability("ui.navigate.v1",
				"gui".equalsIgnoreCase(hostMode()) ? programState : "unsupported",
				"Steers the live Ghidra GUI to a target address, function, symbol, or type and view"));
			return new HealthContract.CapabilityResponse(capabilities);
		}
	}
}
