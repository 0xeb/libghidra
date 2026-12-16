// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
package libghidra.host.rpc;

import libghidra.host.contract.FunctionAnnotationContract.*;
import libghidra.host.contract.FunctionsContract.QualifiedFunctionEntry;
import libghidra.host.contract.SessionContract.ExpectedProgramContext;
import libghidra.host.runtime.SessionRpcException;

/** Presence-preserving annotation wire conversion; response bounds never truncate facts. */
final class FunctionAnnotationRpcCodec {
	private FunctionAnnotationRpcCodec() {}
	private static ExpectedProgramContext context(libghidra.ExpectedProgramContext p) {
		return new ExpectedProgramContext(p.getBindingId(),p.hasModificationNumber()?p.getModificationNumber():null);
	}
	private static QualifiedFunctionEntry entry(libghidra.QualifiedFunctionEntry p) {
		return new QualifiedFunctionEntry(p.getAddressSpaceName(),p.hasEntryAddress()?p.getEntryAddress():null);
	}
	static NoReturnRequest request(libghidra.SetFunctionNoReturnRequest p) {
		return new NoReturnRequest(p.hasExpectedContext()?context(p.getExpectedContext()):null,
			p.hasTarget()?entry(p.getTarget()):null,p.hasExpectedSymbolId()?p.getExpectedSymbolId():null,
			p.getProfileId(),p.hasDesiredNoReturn()?p.getDesiredNoReturn():null,p.hasExpectedNoReturn()?p.getExpectedNoReturn():null);
	}
	private static Group group(int value) {
		if(value<0||value>=Group.values().length)throw SessionRpcException.invalidArgument("unknown critical facts group");
		return Group.values()[value];
	}
	static FactsRequest request(libghidra.GetFunctionFactsRequest p) {
		return new FactsRequest(p.hasExpectedContext()?context(p.getExpectedContext()):null,
			p.hasTarget()?entry(p.getTarget()):null,p.hasExpectedSymbolId()?p.getExpectedSymbolId():null,p.getProfileId(),
			p.getGroupsValueList().stream().map(FunctionAnnotationRpcCodec::group).toList(),
			p.getRequiredGroupsValueList().stream().map(FunctionAnnotationRpcCodec::group).toList());
	}
	private static libghidra.ExpectedProgramContext context(ExpectedProgramContext p) {
		var b=libghidra.ExpectedProgramContext.newBuilder().setBindingId(p.bindingId());
		if(p.modificationNumber()!=null)b.setModificationNumber(p.modificationNumber());
		return b.build();
	}
	private static libghidra.FunctionAnnotationSubject subject(Subject p) {
		var b=libghidra.FunctionAnnotationSubject.newBuilder();
		if(p.entry()!=null) {
			var e=libghidra.QualifiedFunctionEntry.newBuilder().setAddressSpaceName(p.entry().addressSpaceName());
			if(p.entry().entryAddress()!=null)e.setEntryAddress(p.entry().entryAddress());
			b.setEntry(e);
		}
		if(p.symbolId()!=null)b.setSymbolId(p.symbolId());
		return b.build();
	}
	static libghidra.NoReturnMutationReport report(NoReturnReport p) {
		var b=libghidra.NoReturnMutationReport.newBuilder().setObservationValue(p.observation().ordinal())
			.setPostconditionValue(p.postcondition().ordinal()).setCompletionValue(p.completion().ordinal())
			.setOutcomeValue(p.outcome().ordinal()).setReasonValue(p.reason().ordinal())
			.setCancellationValue(p.cancellation().ordinal()).setAnalysisValue(p.analysis().ordinal());
		if(p.profileId()!=null)b.setProfileId(p.profileId());
		if(p.validatedContext()!=null)b.setValidatedContext(context(p.validatedContext()));
		if(p.subject()!=null)b.setSubject(subject(p.subject()));
		if(p.effectiveOwner()!=null)b.setEffectiveOwner(subject(p.effectiveOwner()));
		if(p.beforeNoReturn()!=null)b.setBeforeNoReturn(p.beforeNoReturn());
		if(p.mutationStarted()!=null)b.setMutationStarted(p.mutationStarted());
		if(p.observedContext()!=null)b.setObservedContext(context(p.observedContext()));
		if(p.observedFunctionId()!=null)b.setObservedFunctionId(p.observedFunctionId());
		if(p.observedNoReturn()!=null)b.setObservedNoReturn(p.observedNoReturn());
		if(p.checks()!=null)b.setChecks(libghidra.NoReturnChecks.newBuilder()
			.setIdentityProfileValue(p.checks().identityProfile().ordinal()).setDependencyAdmissionValue(p.checks().dependencyAdmission().ordinal())
			.setPriorAnnotationValue(p.checks().priorAnnotation().ordinal()).setPostconditionValue(p.checks().postcondition().ordinal()));
		var out=b.build();
		if(out.getSerializedSize()>16384)throw SessionRpcException.internalError("annotation report exceeds qualified bound; outcome uncertain");
		return out;
	}
	static libghidra.FunctionFactsReport report(FactsReport p) {
		var b=libghidra.FunctionFactsReport.newBuilder().setReasonValue(p.reason().ordinal());
		if(p.profileId()!=null)b.setProfileId(p.profileId());
		if(p.validatedContext()!=null)b.setValidatedContext(context(p.validatedContext()));
		if(p.subject()!=null)b.setSubject(subject(p.subject()));
		if(p.effectiveOwner()!=null)b.setEffectiveOwner(subject(p.effectiveOwner()));
		if(p.observedContext()!=null)b.setObservedContext(context(p.observedContext()));
		for(var item:p.groups()) {
			var g=libghidra.FunctionGroupFacts.newBuilder().setGroupValue(item.group().ordinal()).setCoverageValue(item.coverage().ordinal());
			if(item.annotations()!=null && item.annotations().noReturn()!=null)
				g.setAnnotations(libghidra.FunctionAnnotationFacts.newBuilder().setNoReturn(item.annotations().noReturn()));
			if(item.abiScalars()!=null) {
				var a=item.abiScalars(); var v=libghidra.FunctionAbiScalars.newBuilder();
				if(a.rawStackPurge()!=null)v.setRawStackPurge(a.rawStackPurge());
				if(a.nativeIsValid()!=null)v.setNativeIsValid(a.nativeIsValid());
				if(a.purgeState()!=null)v.setPurgeStateValue(a.purgeState().ordinal());
				if(a.customVariableStorage()!=null)v.setCustomVariableStorage(a.customVariableStorage());
				if(a.varArgs()!=null)v.setVarArgs(a.varArgs());
				if(a.callingConventionName()!=null)v.setCallingConventionName(a.callingConventionName());
				if(a.signatureSource()!=null)v.setSignatureSource(a.signatureSource());
				g.setAbiScalars(v);
			}
			b.addGroups(g);
		}
		var out=b.build();
		if(out.getSerializedSize()>16384)throw SessionRpcException.internalError("facts report exceeds qualified bound");
		return out;
	}
	static void requireSuccess(NoReturnReport p,NoReturnRequest q) {
		boolean base=p!=null && q!=null && q.desiredNoReturn()!=null &&
			q.profileId().equals(p.profileId()) && q.expectedContext().equals(p.validatedContext()) &&
			p.subject()!=null && p.subject().equals(p.effectiveOwner()) && p.subject().symbolId()!=null &&
			q.target().equals(p.subject().entry()) && (q.expectedSymbolId()==null||q.expectedSymbolId().equals(p.subject().symbolId())) &&
			p.beforeNoReturn()!=null && (q.expectedNoReturn()==null||q.expectedNoReturn().equals(p.beforeNoReturn())) &&
			p.observation()==Observation.PRESENT && p.subject().symbolId().equals(p.observedFunctionId()) &&
			q.desiredNoReturn().equals(p.observedNoReturn()) && p.postcondition()==Postcondition.SATISFIED &&
			p.observedContext()!=null && p.observedContext().modificationNumber()!=null &&
			p.validatedContext().bindingId().equals(p.observedContext().bindingId()) && p.reason()==Reason.UNKNOWN &&
			p.analysis()==Analysis.NOT_AWAITED && (p.cancellation()==Cancellation.NOT_OBSERVED_AT_DECISION||p.cancellation()==Cancellation.DEFERRED_AFTER_DECISION) &&
			new Checks(Coverage.COMPLETE,Coverage.COMPLETE,Coverage.COMPLETE,Coverage.COMPLETE).equals(p.checks());
		boolean unchanged=base && p.outcome()==Outcome.UNCHANGED_OBSERVED && Boolean.FALSE.equals(p.mutationStarted()) &&
			p.completion()==Completion.NOT_ENTERED && p.validatedContext().equals(p.observedContext()) && q.desiredNoReturn().equals(p.beforeNoReturn());
		boolean changed=base && p.outcome()==Outcome.CHANGED_FINALIZED && Boolean.TRUE.equals(p.mutationStarted()) &&
			p.completion()==Completion.FINALIZED_SHARED && !q.desiredNoReturn().equals(p.beforeNoReturn());
		if(!unchanged&&!changed)throw new SessionRpcException(SessionRpcException.INTERNAL_ERROR,"invalid originating NoReturn receipt",p);
	}
	private static boolean validAbi(AbiScalars a) {
		boolean valid=a.rawStackPurge()<=0xffffff;
		PurgeState state=valid?PurgeState.KNOWN:a.rawStackPurge()==Integer.MAX_VALUE?PurgeState.UNKNOWN:PurgeState.INVALID;
		return a.nativeIsValid()==valid && a.purgeState()==state && !a.callingConventionName().isBlank() &&
			a.callingConventionName().getBytes(java.nio.charset.StandardCharsets.UTF_8).length<=256 && !a.signatureSource().isBlank() &&
			a.signatureSource().getBytes(java.nio.charset.StandardCharsets.UTF_8).length<=64;
	}
	static void requireSuccess(FactsReport p,FactsRequest q) {
		boolean valid=p!=null && q.profileId().equals(p.profileId()) && q.expectedContext().equals(p.validatedContext()) &&
			p.validatedContext().equals(p.observedContext()) && p.subject()!=null && p.subject().symbolId()!=null &&
			p.subject().equals(p.effectiveOwner()) && q.target().equals(p.subject().entry()) &&
			(q.expectedSymbolId()==null||q.expectedSymbolId().equals(p.subject().symbolId())) && p.reason()==Reason.UNKNOWN && p.groups().size()==4;
		if(valid) {
			var seen=new java.util.HashSet<Group>();
			for(var g:p.groups()) {
				Coverage expected=!q.groups().contains(g.group())?Coverage.NOT_REQUESTED:
					(g.group()==Group.ANNOTATIONS||g.group()==Group.ABI_SCALARS)?Coverage.COMPLETE:Coverage.UNAVAILABLE_PROFILE;
				valid &= g.group()!=Group.UNKNOWN && seen.add(g.group()) && g.coverage()==expected &&
					(!q.requiredGroups().contains(g.group())||g.coverage()==Coverage.COMPLETE);
				if(g.coverage()==Coverage.COMPLETE)valid &= g.group()==Group.ANNOTATIONS?
					g.annotations()!=null&&g.annotations().noReturn()!=null&&g.abiScalars()==null:
					g.abiScalars()!=null&&g.annotations()==null&&g.abiScalars().rawStackPurge()!=null&&g.abiScalars().nativeIsValid()!=null&&
					g.abiScalars().purgeState()!=null&&g.abiScalars().customVariableStorage()!=null&&g.abiScalars().varArgs()!=null&&
					g.abiScalars().callingConventionName()!=null&&g.abiScalars().signatureSource()!=null&&validAbi(g.abiScalars());
				else valid &= g.annotations()==null&&g.abiScalars()==null;
			}
		}
		if(!valid)throw new SessionRpcException(SessionRpcException.INTERNAL_ERROR,"invalid qualified scalar-facts report",p);
	}
}
