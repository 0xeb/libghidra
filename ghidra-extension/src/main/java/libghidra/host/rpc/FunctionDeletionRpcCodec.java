// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
package libghidra.host.rpc;

import libghidra.host.contract.FunctionsContract.*;
import libghidra.host.contract.SessionContract;
import libghidra.host.runtime.SessionRpcException;

final class FunctionDeletionRpcCodec {
	private FunctionDeletionRpcCodec() {}
	static SessionContract.ExpectedProgramContext context(libghidra.ExpectedProgramContext context) {
		return new SessionContract.ExpectedProgramContext(context.getBindingId(),
			context.hasModificationNumber() ? context.getModificationNumber() : null);
	}
	static DeleteFunctionDefinitionRequest request(libghidra.DeleteFunctionDefinitionRequest request) {
		return new DeleteFunctionDefinitionRequest(request.hasExpectedContext() ? context(request.getExpectedContext()) : null,
			request.hasTarget() ? new QualifiedFunctionEntry(request.getTarget().getAddressSpaceName(),
				request.getTarget().hasEntryAddress() ? request.getTarget().getEntryAddress() : null) : null,
			request.hasExpectedSymbolId() ? request.getExpectedSymbolId() : null, request.getPreflightProfileId());
	}
	private static libghidra.ExpectedProgramContext context(SessionContract.ExpectedProgramContext context) {
		var out=libghidra.ExpectedProgramContext.newBuilder().setBindingId(context.bindingId());
		if(context.modificationNumber()!=null) out.setModificationNumber(context.modificationNumber());
		return out.build();
	}
	private static libghidra.QualifiedFunctionEntry entry(QualifiedFunctionEntry entry) {
		var out=libghidra.QualifiedFunctionEntry.newBuilder().setAddressSpaceName(entry.addressSpaceName());
		if(entry.entryAddress()!=null) out.setEntryAddress(entry.entryAddress());
		return out.build();
	}
	static libghidra.FunctionDeletionReport report(FunctionDeletionReport report) {
		var out=libghidra.FunctionDeletionReport.newBuilder()
			.setTargetObservation(libghidra.FunctionDeletionObservation.valueOf("FUNCTION_DELETION_OBSERVATION_"+report.targetObservation().name()))
			.setSharedCompletion(libghidra.FunctionDeletionCompletion.valueOf("FUNCTION_DELETION_COMPLETION_"+report.sharedCompletion().name()))
			.setOutcome(libghidra.FunctionDeletionOutcome.valueOf("FUNCTION_DELETION_OUTCOME_"+report.outcome().name()))
			.setReason(libghidra.FunctionDeletionReason.valueOf("FUNCTION_DELETION_REASON_"+report.reason().name()));
		if(report.profileId()!=null) out.setProfileId(report.profileId());
		if(report.validatedContext()!=null) out.setValidatedContext(context(report.validatedContext()));
		if(report.originalSubject()!=null) {
			var subject=libghidra.FunctionDeletionSubject.newBuilder();
			if(report.originalSubject().entry()!=null) subject.setEntry(entry(report.originalSubject().entry()));
			if(report.originalSubject().symbolId()!=null) subject.setSymbolId(report.originalSubject().symbolId());
			out.setOriginalSubject(subject);
		}
		if(report.mutationStarted()!=null) out.setMutationStarted(report.mutationStarted());
		if(report.observedContext()!=null) out.setObservedContext(context(report.observedContext()));
		if(report.observedFunctionId()!=null) out.setObservedFunctionId(report.observedFunctionId());
		if(report.cancellation()!=null && report.cancellation()!=DeletionCancellation.UNOBSERVED)
			out.setCancellation(libghidra.FunctionDeletionCancellation.valueOf("FUNCTION_DELETION_CANCELLATION_"+report.cancellation().name()));
		if(report.preflight()!=null) {
			var facts=report.preflight(); var p=libghidra.FunctionDeletionPreflight.newBuilder();
			if(facts.childrenExamined()!=null) p.setChildrenExamined(facts.childrenExamined());
			if(facts.referencesCounted()!=null) p.setReferencesCounted(facts.referencesCounted());
			if(facts.bodyRecordsExamined()!=null) p.setBodyRecordsExamined(facts.bodyRecordsExamined());
			if(facts.tagMappingsExamined()!=null) p.setTagMappingsExamined(facts.tagMappingsExamined());
			if(facts.addressSymbolsExamined()!=null) p.setAddressSymbolsExamined(facts.addressSymbolsExamined());
			if(facts.incomingThunkPresent()!=null) p.setIncomingThunkPresent(facts.incomingThunkPresent());
			out.setPreflight(p);
		}
		return out.build();
	}
	static void requireSuccess(FunctionDeletionReport report, DeleteFunctionDefinitionRequest request) {
		boolean valid=report!=null && report.outcome()==DeletionOutcome.REMOVED && Boolean.TRUE.equals(report.mutationStarted()) &&
			report.reason()==DeletionReason.UNKNOWN && report.sharedCompletion()==SharedCompletion.FINALIZED &&
			report.targetObservation()==TargetObservation.ABSENT && report.observedFunctionId()==null &&
			report.profileId()!=null && report.profileId().equals(request.preflightProfileId()) &&
			report.validatedContext()!=null && report.validatedContext().equals(request.expectedContext()) &&
			report.observedContext()!=null && report.observedContext().modificationNumber()!=null &&
			report.observedContext().bindingId().equals(report.validatedContext().bindingId()) &&
			report.originalSubject()!=null && report.originalSubject().symbolId()!=null &&
			request.target().equals(report.originalSubject().entry()) &&
			(request.expectedSymbolId()==null || request.expectedSymbolId().equals(report.originalSubject().symbolId())) &&
			report.cancellation()!=DeletionCancellation.HONORED_BEFORE_MUTATION;
		if(!valid) throw new SessionRpcException(SessionRpcException.INTERNAL_ERROR,
			"deletion did not produce a valid historical receipt", report);
	}
}
