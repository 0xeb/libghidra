// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
package libghidra.host.runtime;

import java.nio.charset.StandardCharsets;
import java.util.Objects;
import libghidra.host.contract.FunctionAnnotationContract.*;
import libghidra.host.contract.FunctionAnnotationContract;
import libghidra.host.contract.FunctionsContract.QualifiedFunctionEntry;
import libghidra.host.contract.SessionContract.ExpectedProgramContext;

/** State machine shared by the native adapter and host-free fault tests. */
final class FunctionAnnotationMutation {
	interface Work<T> { T run() throws Exception; }
	record Initial(Snapshot snapshot, NoReturnReport noOp) {}
	record Snapshot(ExpectedProgramContext context, Subject subject, Boolean noReturn) {}
	interface Access {
		void preliminary() throws Exception;
		<T> T locked(boolean write, Work<T> work) throws Exception;
		Snapshot observe(boolean afterMutation) throws Exception;
		void checkpoint();
		default void beforeDecision(boolean changed) throws Exception {}
		default void afterEntryStarted() throws Exception {}
		default void afterCapture() throws Exception {}
		boolean cancelled();
		int start() throws Exception;
		Object group() throws Exception;
		void set(boolean desired) throws Exception;
		Completion end(int entry, Object group) throws Exception;
	}
	static final class Failure extends RuntimeException {
		final String code;
		final Reason reason;
		Failure(String code, Reason reason, String message) { super(message); this.code=code; this.reason=reason; }
	}
	static Failure fail(String code, Reason reason, String message) { return new Failure(code, reason, message); }
	static boolean text(String value, int limit) {
		return value!=null && !value.isBlank() && value.length()<=limit &&
			value.getBytes(StandardCharsets.UTF_8).length<=limit;
	}
	static String diagnostic(String value) {
		if(value==null)return "function operation failed";
		int end=0,bytes=0;
		while(end<value.length()) {
			int cp=value.codePointAt(end);
			int size=cp<=0x7f?1:cp<=0x7ff?2:cp<=0xffff?3:4;
			if(bytes+size>2048)break;
			bytes+=size;end+=Character.charCount(cp);
		}
		return value.substring(0,end);
	}
	static void identity(ExpectedProgramContext e, QualifiedFunctionEntry target, String profile, String expectedProfile) {
		if(e==null || !text(e.bindingId(),1024) || e.modificationNumber()==null || target==null ||
			!text(target.addressSpaceName(),256) || target.entryAddress()==null || !text(profile,128))
			throw fail(SessionRpcException.INVALID_ARGUMENT,Reason.INVALID_REQUEST,"required context, qualified entry or profile missing");
		if(!expectedProfile.equals(profile)) throw fail(SessionRpcException.NOT_SUPPORTED,Reason.PROFILE_UNSUPPORTED,"unsupported function profile");
	}
	private static final class Attempt {
		String profile;
		ExpectedProgramContext validated;
		Subject subject;
		Boolean before;
		boolean started, decided, failed;
		Snapshot observed;
		Postcondition post=Postcondition.UNOBSERVED;
		Completion completion=Completion.NOT_ENTERED;
		Reason reason=Reason.UNKNOWN;
		Checks checks=new Checks(Coverage.UNKNOWN,Coverage.UNKNOWN,Coverage.UNKNOWN,Coverage.UNKNOWN);
		NoReturnReport report(Outcome outcome, Access access) {
			Cancellation cancel=reason==Reason.CANCELLED ? Cancellation.HONORED_BEFORE_DECISION :
				decided ? (access.cancelled()?Cancellation.DEFERRED_AFTER_DECISION:Cancellation.NOT_OBSERVED_AT_DECISION) : Cancellation.UNKNOWN;
			return new NoReturnReport(profile,validated,subject,subject,before,started,
				observed==null?Observation.UNOBSERVED:observed.subject()==null?Observation.ABSENT:Observation.PRESENT,
				observed==null?null:observed.context(),observed==null||observed.subject()==null?null:observed.subject().symbolId(),
				observed==null?null:observed.noReturn(),post,checks,completion,outcome,reason,cancel,Analysis.NOT_AWAITED);
		}
	}
	static NoReturnReport execute(NoReturnRequest q, Access access) {
		Attempt a=new Attempt();
		try {
			if(q==null) throw fail(SessionRpcException.INVALID_ARGUMENT,Reason.INVALID_REQUEST,"request required");
			identity(q.expectedContext(),q.target(),q.profileId(),FunctionAnnotationContract.WRITE_PROFILE);
			if(q.desiredNoReturn()==null) throw fail(SessionRpcException.INVALID_ARGUMENT,Reason.INVALID_REQUEST,"desired annotation presence required");
			access.preliminary();
			Initial initial=access.locked(false,()-> {
				Snapshot baseline=access.observe(false);
				validateSnapshot(q,baseline);
				a.profile=q.profileId(); a.validated=baseline.context(); a.subject=baseline.subject(); a.before=baseline.noReturn();
				a.checks=new Checks(Coverage.COMPLETE,Coverage.COMPLETE,Coverage.COMPLETE,Coverage.UNKNOWN);
				if(q.expectedNoReturn()!=null && !q.expectedNoReturn().equals(a.before))
					throw fail(SessionRpcException.ACCESS_CONFLICT,Reason.EXPECTED_VALUE_MISMATCH,"prior annotation guard mismatch");
				if(a.before.equals(q.desiredNoReturn()))access.beforeDecision(false);
				access.checkpoint();
				if(a.before.equals(q.desiredNoReturn())) {
					a.decided=true; a.observed=baseline; a.post=Postcondition.SATISFIED;
					a.checks=new Checks(Coverage.COMPLETE,Coverage.COMPLETE,Coverage.COMPLETE,Coverage.COMPLETE);
					return new Initial(baseline,a.report(Outcome.UNCHANGED_OBSERVED,access));
				}
				return new Initial(baseline,null);
			});
			if(initial.noOp()!=null) return initial.noOp();
			Snapshot baseline=initial.snapshot();
			access.checkpoint();
			a.completion=Completion.UNKNOWN;
			int entry=access.start(); // Outside DB exclusion. A throwing start cannot prove NOT_ENTERED.
			Object group=null;
			Exception failure=null;
			try {
				group=access.group();
				if(group==null) throw fail(SessionRpcException.INTERNAL_ERROR,Reason.INCONSISTENT_STATE,"missing own transaction group");
				access.afterEntryStarted();
				access.locked(true,()-> {
					Snapshot again=access.observe(false);
					validateSnapshot(q,again);
					if(!baseline.equals(again)) throw fail(SessionRpcException.ACCESS_CONFLICT,Reason.INCONSISTENT_STATE,"subject or annotation changed during admission");
					access.beforeDecision(true);
					access.checkpoint();
					a.decided=true; a.started=true;
					access.set(q.desiredNoReturn());
					a.observed=access.observe(true);
					a.post=Objects.equals(a.subject,a.observed.subject()) && Objects.equals(q.desiredNoReturn(),a.observed.noReturn())
						?Postcondition.SATISFIED:Postcondition.MISMATCHED;
					a.checks=new Checks(Coverage.COMPLETE,Coverage.COMPLETE,Coverage.COMPLETE,Coverage.COMPLETE);
					access.afterCapture();
					if(a.post!=Postcondition.SATISFIED) throw fail(SessionRpcException.INTERNAL_ERROR,Reason.POSTCONDITION_FAILED,"exact annotation postcondition failed");
					return null;
				});
			} catch(Exception error) { failure=error; }
			finally {
				try { a.completion=access.end(entry,group); }
				catch(Exception error) { a.completion=Completion.UNKNOWN; if(failure==null)failure=error; else failure.addSuppressed(error); }
			}
			if(failure!=null) { a.failed=true; throw failure; }
			if(a.completion!=Completion.FINALIZED_SHARED)
				throw fail(SessionRpcException.ACCESS_CONFLICT,Reason.COMPLETION_UNCONFIRMED,"shared completion unconfirmed");
			return a.report(Outcome.CHANGED_FINALIZED,access);
		} catch(Exception error) {
			SessionRpcException mapped;
			if(error instanceof Failure f) { a.reason=f.reason; mapped=new SessionRpcException(f.code,f.getMessage()); }
			else {
				mapped=SessionRpcException.from("set function NoReturn",error);
				a.reason=SessionRpcException.CANCELLED.equals(mapped.code()) && !a.decided ? Reason.CANCELLED :
					SessionRpcException.ACCESS_CONFLICT.equals(mapped.code()) && !a.started ? Reason.CONTEXT_MISMATCH : Reason.NATIVE_FAILURE;
			}
			// Any execution/cleanup error after the decision stays partial, even if value/checkpoint looks favorable.
			Outcome outcome=!a.started ? (a.reason==Reason.CANCELLED?Outcome.CANCELLED_BEFORE_DECISION:Outcome.REJECTED_BEFORE_MUTATION) :
				!a.failed && a.reason==Reason.COMPLETION_UNCONFIRMED?Outcome.UNCONFIRMED:Outcome.PARTIAL_OR_UNKNOWN;
			throw new SessionRpcException(mapped.code(),diagnostic(mapped.getMessage()),a.report(outcome,access));
		}
	}
	private static void validateSnapshot(NoReturnRequest q, Snapshot s) {
		if(s==null || !q.expectedContext().equals(s.context()))
			throw fail(SessionRpcException.ACCESS_CONFLICT,Reason.CONTEXT_MISMATCH,"original context mismatch");
		if(s.subject()==null) throw fail(SessionRpcException.NOT_FOUND,Reason.MISSING_EXACT_TARGET,"no exact function definition");
		if(!q.target().equals(s.subject().entry()) || s.subject().symbolId()==null || s.noReturn()==null)
			throw fail(SessionRpcException.INTERNAL_ERROR,Reason.INCONSISTENT_STATE,"incomplete exact function observation");
		if(q.expectedSymbolId()!=null && !q.expectedSymbolId().equals(s.subject().symbolId()))
			throw fail(SessionRpcException.ACCESS_CONFLICT,Reason.ID_MISMATCH,"function ID guard mismatch");
	}
}
