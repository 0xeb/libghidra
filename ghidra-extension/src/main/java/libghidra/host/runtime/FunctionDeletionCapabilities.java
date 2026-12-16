// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
package libghidra.host.runtime;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Lock;
import ghidra.framework.Application;
import ghidra.program.database.ProgramDB;
import libghidra.host.contract.HealthContract;

/** Bounded metadata qualification. Not advertised until the complete product gates pass. */
final class FunctionDeletionCapabilities {
	static final String ID = "functions.delete.single.shared.v1";
	private FunctionDeletionCapabilities() {}
	static HealthContract.Capability inspect(HostState state) {
		return inspect(state, Application.getApplicationVersion(), () -> {});
	}
	static HealthContract.Capability inspect(HostState state, String version, Runnable afterMetadata) {
		Object generation = state.programBindingGeneration();
		var loaded = state.getCurrentProgram();
		if (loaded == null) return result("degraded", "no active program");
		if (!"12.2".equals(version) || loaded.getClass() != ProgramDB.class)
			return result("unsupported", "unreviewed engine or program implementation");
		ProgramDB program = (ProgramDB) loaded;
		Lock lock = program.getLock().readLock();
		try {
			RequestCancellation.throwIfCancelled();
			if (!lock.tryLock(50, TimeUnit.MILLISECONDS))
				return result("degraded", "program profile qualification is busy");
		} catch (InterruptedException error) {
			Thread.currentThread().interrupt();
			throw new SessionRpcException(SessionRpcException.CANCELLED, "interrupted during deletion profile qualification");
		}
		try (LockScope ignored = LockScope.adopt(lock)) {
			RequestCancellation.throwIfCancelled();
			if (program.isClosed() || program.getDBHandle().isClosed() || state.isClosing() ||
				generation != state.programBindingGeneration()) return result("degraded", "program binding is changing");
			new FunctionDeletionPreflight(program); // Fixed-size schemas/indexes; no target, array or catalog scan.
			afterMetadata.run();
			if (generation != state.programBindingGeneration() || state.isClosing())
				return result("degraded", "program binding changed during profile qualification");
			return result("ready", FunctionDeletionPreflight.PROFILE + "; per-call context/target/preflight checks required");
		} catch (FunctionDeletionPreflight.Rejection error) {
			return result("unsupported", error.getMessage());
		}
	}
	private static HealthContract.Capability result(String status, String note) {
		return new HealthContract.Capability(ID, status, note);
	}
}
