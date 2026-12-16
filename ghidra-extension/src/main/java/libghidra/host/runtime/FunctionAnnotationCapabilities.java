// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
package libghidra.host.runtime;

import java.util.List;
import java.util.concurrent.TimeUnit;
import ghidra.framework.Application;
import ghidra.program.database.ProgramDB;
import libghidra.host.contract.FunctionAnnotationContract;
import libghidra.host.contract.HealthContract.Capability;

/** Fixed metadata qualification; host publication policy does not authorize mutations. */
final class FunctionAnnotationCapabilities {
	private FunctionAnnotationCapabilities() {}
	static Capability inspectFacts(HostState state) {
		return inspect(state).getFirst();
	}
	static List<Capability> inspect(HostState state) {
		Object generation=state.programBindingGeneration();
		var loaded=state.getCurrentProgram();
		if(loaded==null)return both("degraded","no active program");
		if(!"12.2".equals(Application.getApplicationVersion()) || loaded.getClass()!=ProgramDB.class)
			return both("unsupported","unreviewed engine or program implementation");
		ProgramDB p=(ProgramDB)loaded;
		// Discovery qualifies the profile, never transaction idleness or a write reservation.
		var lock=p.getLock().readLock();
		try {
			RequestCancellation.throwIfCancelled();
			if(!lock.tryLock(50,TimeUnit.MILLISECONDS)) {
				RequestCancellation.throwIfCancelled();
				return both("degraded","program profile busy");
			}
		} catch(InterruptedException error) {
			Thread.currentThread().interrupt();
			throw new SessionRpcException(SessionRpcException.CANCELLED,"interrupted during function profile qualification");
		}
		try(LockScope ignored=LockScope.adopt(lock)) {
			RequestCancellation.throwIfCancelled();
			if(state.isClosing() || generation!=state.programBindingGeneration() || p.isClosed() || p.getDBHandle().isClosed())
				return both("degraded","program binding changing");
			new FunctionAnnotationAdmission(p); // Schemas/index metadata only, no target or function acquisition.
			boolean writable=p.isChangeable();
			if(state.isClosing() || generation!=state.programBindingGeneration())return both("degraded","program binding changed");
			RequestCancellation.throwIfCancelled();
			return List.of(new Capability(FunctionAnnotationContract.FACTS_CAPABILITY,"ready",FunctionAnnotationContract.FACTS_PROFILE),
				new Capability(FunctionAnnotationContract.WRITE_CAPABILITY,!writable?"unsupported":"ready",
					!writable?"program is read-only":FunctionAnnotationContract.WRITE_PROFILE+"; per-call admission required"));
		} catch(FunctionAnnotationMutation.Failure failure) {
			if(SessionRpcException.NOT_SUPPORTED.equals(failure.code))return both("unsupported",failure.getMessage());
			if(SessionRpcException.ACCESS_CONFLICT.equals(failure.code))return both("degraded",failure.getMessage());
			throw new SessionRpcException(failure.code,failure.getMessage());
		}
	}
	private static List<Capability> both(String status,String note) {
		return List.of(new Capability(FunctionAnnotationContract.FACTS_CAPABILITY,status,note),
			new Capability(FunctionAnnotationContract.WRITE_CAPABILITY,status,note));
	}
}
