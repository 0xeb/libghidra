// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.runtime;

import java.util.UUID;
import java.util.concurrent.TimeUnit;

import libghidra.host.contract.SessionContract;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

import ghidra.app.decompiler.DecompInterface;
import ghidra.framework.data.DomainObjectAdapterDB;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

public final class HostState {

	private final ReentrantReadWriteLock stateLock = new ReentrantReadWriteLock(false);
	private Runnable javaSessionInvalidator = () -> {};
	void setJavaSessionInvalidator(Runnable invalidator) { javaSessionInvalidator = invalidator; }
	public void invalidateJavaSessions() { javaSessionInvalidator.run(); }
	void invalidateDecompiler() { disposeWarmDecompiler(); }
	private record ProgramBinding(Program program, String path, String id) {
		ProgramBinding(Program program, String path) {
			this(program, path, UUID.randomUUID().toString());
		}
	}
	private volatile ProgramBinding binding = new ProgramBinding(null, "");
	private volatile String hostMode;
	private volatile boolean closing;

	// Ghidra's DecompInterface is documented persistent (new -> setOptions -> openProgram
	// once -> decompileFunction many -> dispose once). Hold ONE per open program instead
	// of building/disposing one per RPC. Guarded by its OWN lock, not the RW lock:
	// decompiler-backed reads run under the READ lock (multiple concurrent readers), and a
	// single DecompInterface is not thread-safe, so access must be serialized here. Owned
	// by HostState and disposed on program-switch.
	private final ReentrantLock decompilerLock = new ReentrantLock();
	private DecompInterface warmDecompiler;    // guarded by decompilerLock
	private Program warmDecompilerProgram;     // guarded by decompilerLock

	// An analysis job owns the program exclusively: its worker thread holds the write lock
	// for the whole run, and every OTHER thread's readLock()/writeLock() fails fast with
	// analysis_running instead of queueing behind it for minutes. Health/revision/job/cancel
	// RPCs avoid this host lock; revision capture uses a bounded program read lock.
	private static final long LOCK_POLL_MILLIS = 25L;
	private static final long ANALYSIS_STOP_TIMEOUT_MILLIS = 30_000L;
	private final AtomicReference<Thread> analysisThread = new AtomicReference<>();
	private volatile long analysisJobId;
	private volatile TaskMonitor analysisMonitor;

	public HostState(String initialHostMode) {
		hostMode = normalizeHostMode(initialHostMode);
	}

	public LockScope readLock() {
		return acquireGated(stateLock.readLock());
	}

	public LockScope writeLock() {
		return acquireGated(stateLock.writeLock());
	}

	// Poll rather than block so a caller already waiting when a job claims the program (or
	// when the host starts closing) is released with a clean error instead of stalling.
	private LockScope acquireGated(Lock lock) {
		throwIfClosing();
		throwIfAnalysisBlocks();
		try {
			RequestCancellation.throwIfCancelled();
			while (!lock.tryLock(LOCK_POLL_MILLIS, TimeUnit.MILLISECONDS)) {
				RequestCancellation.throwIfCancelled();
				throwIfClosing();
				throwIfAnalysisBlocks();
			}
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new SessionRpcException(SessionRpcException.CANCELLED, "interrupted while waiting for the host lock");
		}
		LockScope scope = LockScope.adopt(lock);
		if (closing) {
			scope.close();
			throw hostClosingException();
		}
		if (analysisBlocksCurrentThread()) {
			scope.close();
			throw analysisRunningException();
		}
		return scope;
	}

	/**
	 * Claim the program for an analysis job run by {@code worker}. Returns false when another
	 * job already owns it. The worker must then take {@link #analysisWriteLock()} and call
	 * {@link #releaseAnalysis(Thread)} when done.
	 */
	boolean claimAnalysis(Thread worker, long jobId, TaskMonitor monitor) {
		if (!analysisThread.compareAndSet(null, worker)) {
			return false;
		}
		analysisJobId = jobId;
		analysisMonitor = monitor;
		return true;
	}

	/** The job worker's exclusive lock. Waits for in-flight readers; new callers fail fast. */
	LockScope analysisWriteLock() {
		return new LockScope(stateLock.writeLock());
	}

	void releaseAnalysis(Thread worker) {
		if (analysisThread.compareAndSet(worker, null)) {
			analysisMonitor = null;
			analysisJobId = 0L;
		}
	}

	public boolean isAnalysisRunning() {
		return analysisThread.get() != null;
	}

	/** Cancel the running job ({@code jobId} 0 matches any); true if one was signalled. */
	boolean cancelAnalysis(long jobId) {
		TaskMonitor monitor = analysisMonitor;
		if (analysisThread.get() == null || monitor == null) {
			return false;
		}
		if (jobId != 0L && jobId != analysisJobId) {
			return false;
		}
		monitor.cancel();
		return true;
	}

	/**
	 * Cancel any running job and wait for its worker to release the program. Called before
	 * shutdown, close and program switches so they never race (or wait minutes behind) a job.
	 */
	public void cancelAnalysisAndWait() {
		Thread worker = analysisThread.get();
		if (worker == null || worker == Thread.currentThread()) {
			return;
		}
		cancelAnalysis(0L);
		try {
			worker.join(ANALYSIS_STOP_TIMEOUT_MILLIS);
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		}
	}

	private final Object guiBindingIntentLock = new Object();
	private final java.util.concurrent.atomic.AtomicLong guiBindingGeneration =
		new java.util.concurrent.atomic.AtomicLong();

	long guiBindingGeneration() { return guiBindingGeneration.get(); }

	/** Record GUI intent immediately, even when an RPC currently owns the program. */
	public long beginGuiProgramChange() {
		synchronized (guiBindingIntentLock) {
			long generation = guiBindingGeneration.incrementAndGet();
			closing = true;
			ProgramBinding previous = binding;
			binding = new ProgramBinding(previous.program(), previous.path());
			invalidateJavaSessions();
			return generation;
		}
	}

	/** A stale deferred activation/deactivation must never overwrite a newer GUI event. */
	public boolean tryGuiProgramBinding(Program program, long timeoutMillis, long generation)
			throws InterruptedException {
		if (guiBindingGeneration.get() != generation) return true;
		if (!stateLock.writeLock().tryLock(Math.max(0L, timeoutMillis), TimeUnit.MILLISECONDS)) return false;
		try {
			// Native decompiler disposal must not hold the GUI intent mutex.
			disposeWarmDecompiler();
			synchronized (guiBindingIntentLock) {
				if (guiBindingGeneration.get() == generation) {
					binding = new ProgramBinding(program,
						program != null ? ManagedProgramSupport.inferProgramPath(program) : "");
					hostMode = "gui";
					closing = false;
				}
			}
			return true;
		} finally { stateLock.writeLock().unlock(); }
	}

	public void bindProgram(Program program, String mode) {
		bindProgram(program, mode, ManagedProgramSupport.inferProgramPath(program));
	}

	public void bindProgram(Program program, String mode, String programPath) {
		cancelAnalysisAndWait();
		stateLock.writeLock().lock();
		try {
			disposeWarmDecompiler();
			synchronized (guiBindingIntentLock) {
				if (binding.program() != program) invalidateJavaSessions();
				binding = new ProgramBinding(program, ManagedProgramSupport.normalizeProgramPath(programPath));
				hostMode = normalizeHostMode(mode);
				closing = false;
			}
		}
		finally {
			stateLock.writeLock().unlock();
		}
	}

	public void unbindProgram(Program program) {
		cancelAnalysisAndWait();
		stateLock.writeLock().lock();
		try {
			unbindProgramLocked(program);
			closing = false;
		}
		finally {
			stateLock.writeLock().unlock();
		}
	}


	public Program getCurrentProgram() {
		return binding.program();
	}

	/** Capture a synchronized revision without taking the host/analysis write lock. */
	public SessionContract.GetRevisionResponse revisionSnapshot() {
		ProgramBinding snapshot = binding;
		Program program = snapshot.program();
		if (program == null) {
			synchronized (guiBindingIntentLock) {
				checkRevisionBinding(snapshot);
				return new SessionContract.GetRevisionResponse(0L, 0L, snapshot.path(), "", 0, 0L, snapshot.id());
			}
		}
		if (!(program instanceof DomainObjectAdapterDB database)) {
			throw new SessionRpcException(SessionRpcException.NOT_SUPPORTED,
				"synchronized revision requires a database program read lock");
		}
		Lock read = database.getLock().readLock();
		try {
			RequestCancellation.throwIfCancelled();
			boolean acquired = read.tryLock(50L, TimeUnit.MILLISECONDS);
			if (!acquired) {
				RequestCancellation.throwIfCancelled();
				throw new SessionRpcException(SessionRpcException.ACCESS_CONFLICT,
					"program revision is busy");
			}
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new SessionRpcException(SessionRpcException.CANCELLED,
				"interrupted while capturing program revision");
		}
		try (LockScope ignored = LockScope.adopt(read)) {
			RequestCancellation.throwIfCancelled();
			synchronized (guiBindingIntentLock) {
				checkRevisionBinding(snapshot);
				DomainFile file = program.getDomainFile();
				return new SessionContract.GetRevisionResponse(program.getUniqueProgramID(),
					program.getModificationNumber(), snapshot.path(), file != null ? file.getFileID() : "",
					file != null ? file.getVersion() : 0,
					file != null ? file.getLastModifiedTime() : 0L, snapshot.id());
			}
		}
	}

	private void checkRevisionBinding(ProgramBinding expected) {
		if (closing || binding != expected) {
			throw new SessionRpcException(SessionRpcException.ACCESS_CONFLICT,
				"program binding changed during revision capture");
		}
	}

	Object programBindingMutex() { return guiBindingIntentLock; }
	// Capability observations may recheck the immutable volatile binding generation
	// without waiting for GUI binding serialization. This is not mutation authority.
	Object programBindingGeneration() { return binding; }

	/** Caller holds the host write lock and, for final validation, the program write lock. */
	void checkExpectedContext(Program program, SessionContract.ExpectedProgramContext expected) {
		if (expected.bindingId() == null || expected.bindingId().isBlank() ||
			expected.modificationNumber() == null) {
			throw SessionRpcException.invalidArgument("expected context requires binding_id and modification_number");
		}
		ProgramBinding current = binding;
		if (closing || current.program() != program || !current.id().equals(expected.bindingId()) ||
			program.getModificationNumber() != expected.modificationNumber()) {
			throw new SessionRpcException(SessionRpcException.ACCESS_CONFLICT, "program context changed");
		}
	}

	public String getHostMode() {
		return hostMode;
	}

	public String getCurrentProgramPath() {
		return binding.path();
	}

	public long getProgramId() {
		Program program = binding.program();
		return program != null ? program.getUniqueProgramID() : 0L;
	}

	public long getModificationNumber() {
		Program program = binding.program();
		return program != null ? program.getModificationNumber() : 0L;
	}

	/**
	 * Lease the single persistent decompiler for {@code program}, opening it lazily and
	 * re-opening it if the program changed. The returned lease holds the decompiler lock
	 * until closed (use try-with-resources); {@link DecompilerLease#get()} is null if none
	 * could be opened. The caller must NOT dispose the interface — HostState owns it.
	 */
	public DecompilerLease leaseDecompiler(Program program) {
		decompilerLock.lock();
		try {
			if (warmDecompiler == null || warmDecompilerProgram != program) {
				disposeWarmDecompilerLocked();
				if (program != null) {
					warmDecompiler = DecompilerSupport.createDecompiler(program);
					warmDecompilerProgram = warmDecompiler != null ? program : null;
				}
			}
			return new DecompilerLease(decompilerLock, warmDecompiler);
		}
		catch (RuntimeException e) {
			decompilerLock.unlock();
			throw e;
		}
	}

	// Caller must hold decompilerLock.
	private void disposeWarmDecompilerLocked() {
		if (warmDecompiler != null) {
			warmDecompiler.dispose();
			warmDecompiler = null;
			warmDecompilerProgram = null;
		}
	}

	private void disposeWarmDecompiler() {
		decompilerLock.lock();
		try {
			disposeWarmDecompilerLocked();
		}
		finally {
			decompilerLock.unlock();
		}
	}

	public String getFileId() {
		DomainFile file = currentDomainFile();
		if (file == null) {
			return "";
		}
		String id = file.getFileID();
		return id != null ? id : "";
	}

	public int getFileVersion() {
		DomainFile file = currentDomainFile();
		return file != null ? file.getVersion() : 0;
	}

	public long getFileLastModifiedTime() {
		DomainFile file = currentDomainFile();
		return file != null ? file.getLastModifiedTime() : 0L;
	}

	public boolean isClosing() {
		return closing;
	}

	private void unbindProgramLocked(Program program) {
		if (binding.program() == null || binding.program() != program) {
			return;
		}
		disposeWarmDecompiler();
		synchronized (guiBindingIntentLock) {
			invalidateJavaSessions();
			binding = new ProgramBinding(null, "");
		}
	}

	private DomainFile currentDomainFile() {
		Program program = binding.program();
		if (program != null) {
			return program.getDomainFile();
		}
		return null;
	}

	private void throwIfClosing() {
		if (closing) {
			throw hostClosingException();
		}
	}

	private boolean analysisBlocksCurrentThread() {
		Thread worker = analysisThread.get();
		return worker != null && worker != Thread.currentThread();
	}

	private void throwIfAnalysisBlocks() {
		if (analysisBlocksCurrentThread()) {
			throw analysisRunningException();
		}
	}

	private SessionRpcException analysisRunningException() {
		return new SessionRpcException(
			SessionRpcException.ANALYSIS_RUNNING,
			"analysis job " + analysisJobId +
				" owns the program; poll ListAnalysisJobs until it finishes, or CancelAnalysis");
	}

	private static SessionRpcException hostClosingException() {
		return new SessionRpcException(
			SessionRpcException.ACCESS_CONFLICT,
			"libghidra host is closing or switching programs; retry after the UI settles");
	}

	private static String normalizeHostMode(String mode) {
		if (mode == null || mode.isBlank()) {
			return "unknown";
		}
		return mode.trim().toLowerCase();
	}
}
