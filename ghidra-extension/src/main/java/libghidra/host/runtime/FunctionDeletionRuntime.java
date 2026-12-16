// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
package libghidra.host.runtime;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Lock;
import ghidra.framework.model.TransactionInfo;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import libghidra.host.contract.FunctionsContract.*;
import libghidra.host.contract.SessionContract;

/** One guarded definition, ordinary shared transactions; no rollback compensation. */
final class FunctionDeletionRuntime extends RuntimeSupport {
	interface Hooks {
		default void beforeLock() throws Exception {}
		default void afterLockWait() throws Exception {}
		default void preflightCheckpoint() {}
		default void beforeGate() throws Exception {}
		default void afterPromotion() throws Exception {}
		default void afterRemoval() throws Exception {}
		default void afterCapture() throws Exception {}
		default void beforeEnd() throws Exception {}
		default void afterEnd() throws Exception {}
	}
	private final Hooks hooks;
	FunctionDeletionRuntime(HostState state) { this(state, new Hooks() {}); }
	FunctionDeletionRuntime(HostState state, Hooks hooks) { super(state); this.hooks = hooks; }
	private static final class Attempt {
		String profile;
		SessionContract.ExpectedProgramContext validated, observed;
		FunctionDeletionSubject subject;
		boolean mutationStarted;
		boolean executionFailed;
		TargetObservation observation = TargetObservation.UNOBSERVED;
		Long observedId;
		SharedCompletion completion = SharedCompletion.NOT_STARTED;
		DeletionReason reason = DeletionReason.UNKNOWN;
		FunctionDeletionPreflight preflight;
		FunctionDeletionReport report(DeletionOutcome outcome) {
			return new FunctionDeletionReport(profile, validated, subject, mutationStarted,
				observation, observed, observedId, completion, outcome, reason,
				preflight == null ? null : preflight.evidence(),
				mutationStarted && RequestCancellation.isCancelled() ? DeletionCancellation.DEFERRED :
					reason == DeletionReason.CANCELLED ? DeletionCancellation.HONORED_BEFORE_MUTATION :
					DeletionCancellation.UNOBSERVED);
		}
	}
	FunctionDeletionReport delete(DeleteFunctionDefinitionRequest request) {
		Attempt attempt = new Attempt();
		try {
			validateRequest(request);
			try (LockScope hostLock = writeLock()) {
				var loaded = requireProgram();
				if (loaded.getClass() != ProgramDB.class)
					throw new FunctionDeletionPreflight.Rejection(DeletionReason.PROFILE_UNSUPPORTED,
						"single deletion requires the reviewed standard ProgramDB");
				ProgramDB program = (ProgramDB) loaded;
				if (program.getSynchronizedDomainObjects() != null)
					throw new FunctionDeletionPreflight.Rejection(DeletionReason.PROFILE_UNSUPPORTED,
						"synchronized domain-object transactions are outside the deletion profile");
				if (program.isClosed() || program.getDBHandle().isClosed()) throw new SessionRpcException(
					SessionRpcException.ACCESS_CONFLICT, "program database is closing");
				if (!program.isChangeable()) throw new SessionRpcException(
					SessionRpcException.ACCESS_CONFLICT, "program is not changeable");
				if (program.getCurrentTransactionInfo() != null) {
					attempt.reason = DeletionReason.BUSY;
					throw new SessionRpcException(SessionRpcException.ACCESS_CONFLICT,
						"single deletion requires no known active transaction");
				}
				synchronized (state.programBindingMutex()) {
					state.checkExpectedContext(program, request.expectedContext());
				}
				checkCancelled();
				int entry = program.startTransaction("libghidra delete single function definition");
				attempt.completion = SharedCompletion.UNKNOWN;
				TransactionInfo group = program.getCurrentTransactionInfo();
				Exception failure = null;
				try {
					if (group == null) throw SessionRpcException.internalError("missing matching transaction group");
					hooks.beforeLock();
					try (LockScope dbLock = programWriteLock(program)) {
						synchronized (state.programBindingMutex()) {
							state.checkExpectedContext(program, request.expectedContext());
							if (program.isClosed() || program.getDBHandle().isClosed())
								throw new SessionRpcException(SessionRpcException.ACCESS_CONFLICT, "program database is closing");
							attempt.validated = new SessionContract.ExpectedProgramContext(
								request.expectedContext().bindingId(), program.getModificationNumber());
							attempt.preflight = new FunctionDeletionPreflight(program, hooks::preflightCheckpoint);
							attempt.profile = FunctionDeletionPreflight.PROFILE;
							Address address = exactAddress(program, request.target());
							Long preparedId = attempt.preflight.prepareTarget(address);
							if (preparedId == null) {
								attempt.reason = DeletionReason.MISSING_TARGET;
								throw SessionRpcException.notFound("no definition at the exact qualified entry");
							}
							Function function = program.getFunctionManager().getFunctionAt(address);
							if (function == null) {
								attempt.reason = DeletionReason.MISSING_TARGET;
								throw SessionRpcException.notFound("no definition at the exact qualified entry");
							}
							long id = function.getID();
							if (preparedId.longValue() != id)
								throw SessionRpcException.internalError("inconsistent native function identity");
							attempt.subject = new FunctionDeletionSubject(new QualifiedFunctionEntry(
								address.getAddressSpace().getName(), address.getOffset()), id);
							attempt.observation = TargetObservation.PRESENT;
							attempt.observed = attempt.validated;
							attempt.observedId = id;
							if (request.expectedSymbolId() != null && request.expectedSymbolId().longValue() != id) {
								attempt.reason = DeletionReason.EXPECTED_ID_MISMATCH;
								throw new SessionRpcException(SessionRpcException.ACCESS_CONFLICT, "function ID guard mismatch");
							}
							attempt.preflight.check(function);
							hooks.beforeGate();
							checkCancelled();
							attempt.mutationStarted = true;
							attempt.observation = TargetObservation.UNOBSERVED;
							attempt.observed = null; attempt.observedId = null;
							// Cancellation cannot unwind mutation or shared transaction cleanup after this gate.
							function.promoteLocalUserLabelsToGlobal();
							hooks.afterPromotion();
							if (!program.getFunctionManager().removeFunction(address))
								throw SessionRpcException.internalError("native removal did not complete");
							hooks.afterRemoval();
							Function remaining = program.getFunctionManager().getFunctionAt(address);
							attempt.observation = remaining == null ? TargetObservation.ABSENT : TargetObservation.PRESENT;
							attempt.observedId = remaining == null ? null : remaining.getID();
							attempt.observed = new SessionContract.ExpectedProgramContext(
								attempt.validated.bindingId(), program.getModificationNumber());
							hooks.afterCapture();
						}
					}
				} catch (Exception error) { failure = error; }
				finally {
					try { hooks.beforeEnd(); }
					catch (Exception error) { if (failure == null) failure = error; else failure.addSuppressed(error); }
					try {
						program.endTransaction(entry, true);
						hooks.afterEnd();
						// Public read-only synchronization with the standard transaction manager.
						// Its returned mutable status and our end's boolean are not completion proof.
						program.isLocked();
						if (program.isClosed() || program.getDBHandle().isClosed())
							throw SessionRpcException.internalError("database closed during shared completion");
						attempt.completion = completion(program, group);
					} catch (Exception error) {
						attempt.completion = SharedCompletion.UNKNOWN;
						if (failure == null) failure = error; else failure.addSuppressed(error);
					}
				}
				if (failure != null) { attempt.executionFailed = true; throw failure; }
				if (attempt.completion != SharedCompletion.FINALIZED) {
					throw new SessionRpcException(SessionRpcException.ACCESS_CONFLICT, "shared transaction completion unconfirmed");
				}
				if (attempt.observation != TargetObservation.ABSENT) {
					attempt.executionFailed = true;
					throw SessionRpcException.internalError("definition absence was not observed");
				}
				return attempt.report(DeletionOutcome.REMOVED);
			}
		} catch (Exception error) {
			SessionRpcException mapped;
			if (error instanceof FunctionDeletionPreflight.Rejection rejection) {
				attempt.reason = rejection.reason;
				mapped = new SessionRpcException(SessionRpcException.NOT_SUPPORTED, rejection.getMessage());
			} else {
				mapped = SessionRpcException.from("delete single function definition", error);
				if (SessionRpcException.CANCELLED.equals(mapped.code()) && !attempt.mutationStarted)
					attempt.reason = DeletionReason.CANCELLED;
				else if (attempt.reason == DeletionReason.UNKNOWN)
					attempt.reason = attempt.mutationStarted ?
						(attempt.executionFailed ? DeletionReason.NATIVE_FAILURE : DeletionReason.UNKNOWN) :
						SessionRpcException.ACCESS_CONFLICT.equals(mapped.code()) ? DeletionReason.CONTEXT_MISMATCH :
						SessionRpcException.INVALID_ARGUMENT.equals(mapped.code()) ? DeletionReason.INVALID_REQUEST :
						DeletionReason.UNKNOWN;
			}
			DeletionOutcome outcome = !attempt.mutationStarted ?
				(attempt.reason == DeletionReason.CANCELLED ? DeletionOutcome.CANCELLED_BEFORE_MUTATION :
				 DeletionOutcome.REJECTED_BEFORE_MUTATION) :
				attempt.reason == DeletionReason.NATIVE_FAILURE ? DeletionOutcome.PARTIAL_OR_UNKNOWN :
				attempt.completion != SharedCompletion.FINALIZED ? DeletionOutcome.UNCONFIRMED :
				DeletionOutcome.PARTIAL_OR_UNKNOWN;
			throw new SessionRpcException(mapped.code(), mapped.getMessage(), attempt.report(outcome));
		}
	}
	private static SharedCompletion completion(ProgramDB program, TransactionInfo group) {
		if (group == null) return SharedCompletion.UNKNOWN;
		var status = group.getStatus();
		if (status == TransactionInfo.Status.COMMITTED && group.hasCommittedDBTransaction() &&
			program.getCurrentTransactionInfo() != group) return SharedCompletion.FINALIZED;
		if (program.getCurrentTransactionInfo() == group &&
			(status == TransactionInfo.Status.NOT_DONE || status == TransactionInfo.Status.NOT_DONE_BUT_ABORTED))
			return SharedCompletion.PENDING;
		// ABORTED is set before rollback. A concurrent finalizer can fail and clear the
		// current pointer; no positive rollback-completed marker exists here. Stay UNKNOWN.
		return SharedCompletion.UNKNOWN;
	}
	private LockScope programWriteLock(ProgramDB program) throws Exception {
		Lock lock = program.getLock().writeLock();
		try {
		while (!lock.tryLock(25, TimeUnit.MILLISECONDS)) {
			hooks.afterLockWait();
			checkCancelled();
			if (state.isClosing()) throw new SessionRpcException(
				SessionRpcException.ACCESS_CONFLICT, "program binding is changing");
		}
		return LockScope.adopt(lock);
		} catch (InterruptedException error) {
			Thread.currentThread().interrupt();
			throw new SessionRpcException(SessionRpcException.CANCELLED, "interrupted before mutation");
		}
	}
	private static void validateRequest(DeleteFunctionDefinitionRequest request) {
		if (request == null || request.expectedContext() == null ||
			!boundedText(request.expectedContext().bindingId(), 1024) || request.expectedContext().modificationNumber() == null ||
			request.target() == null || !boundedText(request.target().addressSpaceName(), 256) ||
			request.target().entryAddress() == null || request.preflightProfileId() == null ||
			request.preflightProfileId().length() > 128)
			throw SessionRpcException.invalidArgument("required context, qualified entry or profile is invalid");
		if (!FunctionDeletionPreflight.PROFILE.equals(request.preflightProfileId()))
			throw new FunctionDeletionPreflight.Rejection(DeletionReason.PROFILE_UNSUPPORTED, "unknown deletion preflight profile");
	}
	private static boolean boundedText(String text, int bytes) {
		return text != null && !text.isBlank() && text.length() <= bytes &&
			text.getBytes(java.nio.charset.StandardCharsets.UTF_8).length <= bytes;
	}
	private static Address exactAddress(ProgramDB program, QualifiedFunctionEntry target) {
		var space = program.getAddressFactory().getAddressSpace(target.addressSpaceName());
		if (space == null) throw SessionRpcException.invalidArgument("unknown address space");
		if (!space.isMemorySpace() || space.getAddressableUnitSize() != 1 || space.getSize() != 64)
			throw new FunctionDeletionPreflight.Rejection(DeletionReason.PROFILE_UNSUPPORTED, "target space outside deletion profile");
		Address address = space.getAddress(target.entryAddress());
		if (!address.isMemoryAddress() || address.getOffset() != target.entryAddress())
			throw SessionRpcException.invalidArgument("invalid exact memory entry");
		if (!program.getMemory().contains(address)) throw SessionRpcException.unmappedAddress(address.getOffset());
		return address;
	}
}
