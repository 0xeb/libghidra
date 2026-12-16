// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
package libghidra.host.runtime;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Lock;
import ghidra.framework.model.TransactionInfo;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import libghidra.host.contract.FunctionAnnotationContract.*;
import libghidra.host.contract.FunctionAnnotationContract;
import libghidra.host.contract.FunctionsContract.QualifiedFunctionEntry;
import libghidra.host.contract.SessionContract.ExpectedProgramContext;
import static libghidra.host.runtime.FunctionAnnotationMutation.fail;

/** Native p1 adapter. Capabilities remain unadvertised pending native/wire proof. */
final class FunctionAnnotationRuntime extends RuntimeSupport {
	enum Phase { DB_LOCK_WAIT, FUNCTION_ACQUIRE, PRE_NOOP_DECISION, PRE_MUTATION_DECISION,
        PRE_START, START_CALL, AFTER_ENTRY, SET_CALL, AFTER_SET, AFTER_CAPTURE, PRE_END, END_CALL, AFTER_END, PRE_BARRIER, AFTER_BARRIER }
    interface Observer {
        Observer NONE = phase -> {};
        void at(Phase phase) throws Exception;
    }
    @FunctionalInterface interface EndAction { void run() throws Exception; }
    static void finishOwnEntry(Observer observer,EndAction end)throws Exception {
        Throwable failure=null;
        for(Phase phase:new Phase[]{Phase.PRE_END,Phase.END_CALL}) {
            try {observer.at(phase);}catch(Throwable error){if(failure==null)failure=error;else failure.addSuppressed(error);}
        }
        try {end.run();}catch(Throwable error){if(failure==null)failure=error;else failure.addSuppressed(error);}
        if(failure instanceof Exception error)throw error;
        if(failure instanceof Error error)throw error;
        if(failure!=null)throw new IllegalStateException(failure);
    }
    private final Observer observer;
    FunctionAnnotationRuntime(HostState state) { this(state,Observer.NONE); }
    FunctionAnnotationRuntime(HostState state,Observer observer) { super(state); this.observer=java.util.Objects.requireNonNull(observer); }
	NoReturnReport set(NoReturnRequest q) {
		try {
			if(q==null)throw fail(SessionRpcException.INVALID_ARGUMENT,Reason.INVALID_REQUEST,"request required");
			FunctionAnnotationMutation.identity(q.expectedContext(),q.target(),q.profileId(),FunctionAnnotationContract.WRITE_PROFILE);
			if(q.desiredNoReturn()==null)throw fail(SessionRpcException.INVALID_ARGUMENT,Reason.INVALID_REQUEST,"desired boolean presence required");
			try(LockScope host=writeLock()) {
				ProgramDB p=program();
				return FunctionAnnotationMutation.execute(q,new NativeAccess(p,q));
			}
		} catch(Exception error) {
			if(error instanceof SessionRpcException known && known.details() instanceof NoReturnReport)throw known;
			var mapped=error instanceof FunctionAnnotationMutation.Failure f?new SessionRpcException(f.code,f.getMessage()):SessionRpcException.from("set function NoReturn",error);
			Reason reason=error instanceof FunctionAnnotationMutation.Failure f?f.reason:
				preEffectReason(mapped);
			boolean cancelled=reason==Reason.CANCELLED;
			throw new SessionRpcException(mapped.code(),FunctionAnnotationMutation.diagnostic(mapped.getMessage()),new NoReturnReport(null,null,null,null,null,false,
				Observation.UNOBSERVED,null,null,null,Postcondition.UNOBSERVED,
				new Checks(Coverage.UNKNOWN,Coverage.UNKNOWN,Coverage.UNKNOWN,Coverage.UNKNOWN),Completion.NOT_ENTERED,
				cancelled?Outcome.CANCELLED_BEFORE_DECISION:Outcome.REJECTED_BEFORE_MUTATION,reason,
				cancelled?Cancellation.HONORED_BEFORE_DECISION:Cancellation.UNKNOWN,Analysis.NOT_AWAITED));
		}
	}
	private ProgramDB program() {
		var loaded=requireProgram();
		if(loaded.getClass()!=ProgramDB.class)
			throw fail(SessionRpcException.NOT_SUPPORTED,Reason.PROFILE_UNSUPPORTED,"standard ProgramDB required");
		return (ProgramDB)loaded;
	}
	private LockScope dbLock(ProgramDB p,boolean writer) throws Exception {
		Lock lock=writer?p.getLock().writeLock():p.getLock().readLock();
		try {
			while(!lock.tryLock(25,TimeUnit.MILLISECONDS)) {
				observer.at(Phase.DB_LOCK_WAIT);
				checkCancelled();
				if(state.isClosing())throw fail(SessionRpcException.ACCESS_CONFLICT,Reason.BUSY,"binding closing");
			}
			return LockScope.adopt(lock);
		} catch(InterruptedException error) {
			Thread.currentThread().interrupt();
			throw new SessionRpcException(SessionRpcException.CANCELLED,"interrupted acquiring function lock");
		}
	}
	private Address address(ProgramDB p,QualifiedFunctionEntry target) {
		var space=p.getAddressFactory().getAddressSpace(target.addressSpaceName());
		if(space==null)throw fail(SessionRpcException.INVALID_ARGUMENT,Reason.INVALID_REQUEST,"unknown exact address space");
		if(!space.isMemorySpace() || space.getSize()!=64 || space.getAddressableUnitSize()!=1)
			throw fail(SessionRpcException.NOT_SUPPORTED,Reason.PROFILE_UNSUPPORTED,"space outside scalar profile");
		Address address=validateResolvedAddress(space,space.getAddress(target.entryAddress()),target.entryAddress());
		if(!p.getMemory().contains(address))throw fail(SessionRpcException.UNMAPPED_ADDRESS,Reason.UNMAPPED_TARGET,"unmapped exact target");
		return address;
	}
	// The factory supplied this exact space reference. Overlay resolution may
	// otherwise return a base address outside its regions, despite equal offsets.
	static Address validateResolvedAddress(AddressSpace space,Address address,long offset) {
		if(address.getAddressSpace()!=space) {
			if(space.isOverlaySpace())
				throw fail(SessionRpcException.UNMAPPED_ADDRESS,Reason.UNMAPPED_TARGET,"unmapped requested overlay entry");
			throw fail(SessionRpcException.INTERNAL_ERROR,Reason.NATIVE_FAILURE,"resolved entry space changed");
		}
		if(!address.isMemoryAddress() || address.getOffset()!=offset)
			throw fail(SessionRpcException.INVALID_ARGUMENT,Reason.INVALID_REQUEST,"invalid qualified entry");
		return address;
	}
	private final class NativeAccess implements FunctionAnnotationMutation.Access {
		final ProgramDB p;
		final NoReturnRequest q;
		final Object generation;
		Function current;
		NativeAccess(ProgramDB p,NoReturnRequest q) { this.p=p; this.q=q; generation=state.programBindingGeneration(); }
		public void preliminary() {
			if(p.getSynchronizedDomainObjects()!=null)throw fail(SessionRpcException.NOT_SUPPORTED,Reason.PROFILE_UNSUPPORTED,"synchronized transactions unsupported");
			if(p.isClosed() || p.getDBHandle().isClosed() || !p.isChangeable())throw fail(SessionRpcException.ACCESS_CONFLICT,Reason.BUSY,"program not changeable/open");
			if(p.getCurrentTransactionInfo()!=null)throw fail(SessionRpcException.ACCESS_CONFLICT,Reason.BUSY,"known active transaction");
		}
		public <T>T locked(boolean writer,FunctionAnnotationMutation.Work<T> work)throws Exception {
			try(LockScope db=dbLock(p,writer)) { synchronized(state.programBindingMutex()) { return work.run(); } }
		}
		public FunctionAnnotationMutation.Snapshot observe(boolean after)throws Exception {
			if(p.isClosed() || p.getDBHandle().isClosed() || state.isClosing() || generation!=state.programBindingGeneration())
				throw fail(SessionRpcException.ACCESS_CONFLICT,Reason.CONTEXT_MISMATCH,"binding changed");
			if(!after && !p.isChangeable())throw fail(SessionRpcException.ACCESS_CONFLICT,Reason.BUSY,"program no longer changeable");
			if(!after)state.checkExpectedContext(p,q.expectedContext());
			var admission=new FunctionAnnotationAdmission(p);
			Address addr=address(p,q.target());
			Long id=admission.prepare(addr,true);
			ExpectedProgramContext context=new ExpectedProgramContext(q.expectedContext().bindingId(),p.getModificationNumber());
			if(id==null){ current=null; return new FunctionAnnotationMutation.Snapshot(context,null,null); }
			if(!after && q.expectedSymbolId()!=null && !q.expectedSymbolId().equals(id))
				throw fail(SessionRpcException.ACCESS_CONFLICT,Reason.ID_MISMATCH,"function ID guard mismatch before acquisition");
			observer.at(Phase.FUNCTION_ACQUIRE);
			current=p.getFunctionManager().getFunctionAt(addr);
			if(current==null || current.getID()!=id || !current.getEntryPoint().equals(addr))
				throw fail(SessionRpcException.INTERNAL_ERROR,Reason.INCONSISTENT_STATE,"native identity disagrees with admitted record");
			boolean value=admission.noReturn(id,current);
			if(p.isClosed() || p.getDBHandle().isClosed())throw fail(SessionRpcException.INTERNAL_ERROR,Reason.NATIVE_FAILURE,"database closed during annotation read");
			return new FunctionAnnotationMutation.Snapshot(context,new Subject(q.target(),id),value);
		}
		public void checkpoint(){checkCancelled();}
		public boolean cancelled(){return RequestCancellation.isCancelled();}
		public void beforeDecision(boolean changed)throws Exception {observer.at(changed?Phase.PRE_MUTATION_DECISION:Phase.PRE_NOOP_DECISION);}
        public void afterEntryStarted()throws Exception {observer.at(Phase.AFTER_ENTRY);}
        public void afterCapture()throws Exception {observer.at(Phase.AFTER_CAPTURE);}
        public int start()throws Exception {observer.at(Phase.PRE_START);observer.at(Phase.START_CALL);return p.startTransaction("libghidra set function NoReturn");}
		public Object group(){return p.getCurrentTransactionInfo();}
		public void set(boolean desired)throws Exception {observer.at(Phase.SET_CALL);current.setNoReturn(desired);observer.at(Phase.AFTER_SET);}
        public Completion end(int entry,Object token)throws Exception {
            Exception failure=null;
            Completion completion=Completion.UNKNOWN;
            try {
                finishOwnEntry(observer,()->p.endTransaction(entry,true)); // Observer faults cannot skip own cleanup.
                observer.at(Phase.AFTER_END);
                observer.at(Phase.PRE_BARRIER);
                p.isLocked(); // Outside DB/binding exclusion.
                observer.at(Phase.AFTER_BARRIER);
                if(!p.isClosed()&&!p.getDBHandle().isClosed()&&token instanceof TransactionInfo group) {
                    var status=group.getStatus();var current=p.getCurrentTransactionInfo();
                    if(status==TransactionInfo.Status.COMMITTED&&group.hasCommittedDBTransaction()&&current!=group)completion=Completion.FINALIZED_SHARED;
                    else if(current==group&&(status==TransactionInfo.Status.NOT_DONE||status==TransactionInfo.Status.NOT_DONE_BUT_ABORTED))completion=Completion.PENDING_SHARED;
                }
            }catch(Exception error){if(failure==null)failure=error;else failure.addSuppressed(error);}
            if(failure!=null)throw failure;
            return completion;
        }
	}
	FactsReport facts(FactsRequest q) {
		String profile=null;
		ExpectedProgramContext context=null;
		Subject subject=null;
		var groups=new ArrayList<GroupFacts>();
		try {
			if(q==null)throw fail(SessionRpcException.INVALID_ARGUMENT,Reason.INVALID_REQUEST,"facts request required");
			FunctionAnnotationMutation.identity(q.expectedContext(),q.target(),q.profileId(),FunctionAnnotationContract.FACTS_PROFILE);
			validateGroups(q);
			try(LockScope host=readLock()) {
				ProgramDB p=program();
				try(LockScope db=dbLock(p,false)) { synchronized(state.programBindingMutex()) {
					checkCancelled(); state.checkExpectedContext(p,q.expectedContext());
					if(p.isClosed() || p.getDBHandle().isClosed())throw fail(SessionRpcException.ACCESS_CONFLICT,Reason.BUSY,"database closing");
					var admission=new FunctionAnnotationAdmission(p);
					profile=FunctionAnnotationContract.FACTS_PROFILE;
					Address addr=address(p,q.target());
					Long id=admission.prepare(addr,false);
					if(id==null)throw fail(SessionRpcException.NOT_FOUND,Reason.MISSING_EXACT_TARGET,"no exact function definition");
					if(q.expectedSymbolId()!=null && !q.expectedSymbolId().equals(id))
						throw fail(SessionRpcException.ACCESS_CONFLICT,Reason.ID_MISMATCH,"function ID guard mismatch");
					observer.at(Phase.FUNCTION_ACQUIRE);
					Function f=p.getFunctionManager().getFunctionAt(addr);
					if(f==null || f.getID()!=id || !f.getEntryPoint().equals(addr))
						throw fail(SessionRpcException.INTERNAL_ERROR,Reason.INCONSISTENT_STATE,"native identity disagreement");
					context=new ExpectedProgramContext(q.expectedContext().bindingId(),p.getModificationNumber());
					subject=new Subject(q.target(),id);
					boolean unavailable=false;
					for(Group group:Group.values()) {
						if(group==Group.UNKNOWN)continue;
						checkCancelled();
						boolean requested=q.groups().contains(group);
						Coverage coverage=!requested?Coverage.NOT_REQUESTED:
							(group==Group.ANNOTATIONS||group==Group.ABI_SCALARS)?Coverage.COMPLETE:Coverage.UNAVAILABLE_PROFILE;
						Annotations annotation=coverage==Coverage.COMPLETE&&group==Group.ANNOTATIONS?new Annotations(admission.noReturn(id,f)):null;
						AbiScalars abi=null;
						if(coverage==Coverage.COMPLETE&&group==Group.ABI_SCALARS) {
							int purge=f.getStackPurgeSize(); boolean valid=f.isStackPurgeSizeValid();
							String cc=f.getCallingConventionName(),source=f.getSignatureSource().name();
							if(!FunctionAnnotationMutation.text(cc,256)||!FunctionAnnotationMutation.text(source,64))
								throw fail(SessionRpcException.NOT_SUPPORTED,Reason.LIMIT_EXCEEDED,"native scalar text limit");
							abi=new AbiScalars(purge,valid,valid?PurgeState.KNOWN:purge==Function.UNKNOWN_STACK_DEPTH_CHANGE?PurgeState.UNKNOWN:PurgeState.INVALID,
								f.hasCustomVariableStorage(),f.hasVarArgs(),cc,source);
							admission.verifyAbi(id,abi);
						}
						groups.add(new GroupFacts(group,coverage,annotation,abi));
						if(coverage==Coverage.UNAVAILABLE_PROFILE && q.requiredGroups().contains(group))unavailable=true;
					}
					state.checkExpectedContext(p,q.expectedContext());
					if(p.isClosed() || p.getDBHandle().isClosed())throw fail(SessionRpcException.INTERNAL_ERROR,Reason.NATIVE_FAILURE,"database closed during scalar read");
					if(unavailable)throw fail(SessionRpcException.NOT_SUPPORTED,Reason.COVERAGE_UNAVAILABLE,"required facts group unavailable");
					return new FactsReport(profile,context,subject,subject,context,java.util.List.copyOf(groups),Reason.UNKNOWN);
				} }
			}
		} catch(Exception error) {
			SessionRpcException mapped=error instanceof FunctionAnnotationMutation.Failure f?new SessionRpcException(f.code,f.getMessage()):SessionRpcException.from("get function facts",error);
			Reason reason=error instanceof FunctionAnnotationMutation.Failure f?f.reason:preEffectReason(mapped);
			throw new SessionRpcException(mapped.code(),FunctionAnnotationMutation.diagnostic(mapped.getMessage()),new FactsReport(profile,context,subject,subject,context,java.util.List.copyOf(groups),reason));
		}
	}
	private static Reason preEffectReason(SessionRpcException error) {
		return switch(error.code()) {
			case SessionRpcException.CANCELLED -> Reason.CANCELLED;
			case SessionRpcException.ACCESS_CONFLICT -> Reason.CONTEXT_MISMATCH;
			case SessionRpcException.ANALYSIS_RUNNING -> Reason.BUSY;
			case SessionRpcException.INVALID_ARGUMENT -> Reason.INVALID_REQUEST;
			case SessionRpcException.NOT_SUPPORTED -> Reason.PROFILE_UNSUPPORTED;
			case SessionRpcException.NOT_FOUND -> Reason.MISSING_EXACT_TARGET;
			case SessionRpcException.NOT_LOADED -> Reason.UNKNOWN;
			default -> Reason.NATIVE_FAILURE;
		};
	}
	static void validateGroups(FactsRequest q) {
		if(q.groups()==null || q.requiredGroups()==null || q.groups().isEmpty() || q.groups().size()>4 || q.requiredGroups().size()>4 ||
			q.groups().stream().anyMatch(java.util.Objects::isNull) || q.requiredGroups().stream().anyMatch(java.util.Objects::isNull) || q.groups().contains(Group.UNKNOWN) ||
			new HashSet<>(q.groups()).size()!=q.groups().size() || new HashSet<>(q.requiredGroups()).size()!=q.requiredGroups().size() ||
			!q.groups().containsAll(q.requiredGroups()))
			throw fail(SessionRpcException.INVALID_ARGUMENT,Reason.INVALID_REQUEST,"distinct known facts groups/required subset required");
	}
}
