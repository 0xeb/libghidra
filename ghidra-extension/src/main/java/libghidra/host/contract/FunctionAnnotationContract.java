// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
package libghidra.host.contract;

import java.util.List;
import libghidra.host.contract.FunctionsContract.QualifiedFunctionEntry;
import libghidra.host.contract.SessionContract.ExpectedProgramContext;

/** Qualified scalar observations and shared-transaction annotation outcomes. */
public final class FunctionAnnotationContract {
	private FunctionAnnotationContract() {}
	public static final String FACTS_PROFILE = "programdb.function.scalar.p1";
	public static final String WRITE_PROFILE = "programdb.function.no_return.shared.p1";
	public static final String FACTS_CAPABILITY = "functions.facts.scalar.v1";
	public static final String WRITE_CAPABILITY = "functions.no_return.guarded.shared.v1";
	public enum Group { UNKNOWN, ANNOTATIONS, ABI_SCALARS, FRAME_EXTENTS, SIGNATURE_STORAGE }
	public enum Coverage { UNKNOWN, NOT_REQUESTED, COMPLETE, UNAVAILABLE_PROFILE }
	public enum PurgeState { UNKNOWN, KNOWN, INVALID }
	public enum Observation { UNOBSERVED, PRESENT, ABSENT }
	public enum Postcondition { UNOBSERVED, SATISFIED, MISMATCHED }
	public enum Completion { UNKNOWN, NOT_ENTERED, PENDING_SHARED, FINALIZED_SHARED }
	public enum Outcome {
		UNKNOWN, UNCHANGED_OBSERVED, CHANGED_FINALIZED, REJECTED_BEFORE_MUTATION,
		CANCELLED_BEFORE_DECISION, UNCONFIRMED, PARTIAL_OR_UNKNOWN
	}
	public enum Reason {
		UNKNOWN, INVALID_REQUEST, PROFILE_UNSUPPORTED, UNMAPPED_TARGET, MISSING_EXACT_TARGET,
		CONTEXT_MISMATCH, ID_MISMATCH, EXPECTED_VALUE_MISMATCH, OUTGOING_THUNK,
		INCOMING_DEPENDENCY, COVERAGE_UNAVAILABLE, LIMIT_EXCEEDED, BUSY,
		INCONSISTENT_STATE, CANCELLED, NATIVE_FAILURE, POSTCONDITION_FAILED,
		COMPLETION_UNCONFIRMED
	}
	public enum Cancellation {
		UNKNOWN, NOT_OBSERVED_AT_DECISION, HONORED_BEFORE_DECISION, DEFERRED_AFTER_DECISION
	}
	public enum Analysis { UNKNOWN, NOT_AWAITED }
	public record Subject(QualifiedFunctionEntry entry, Long symbolId) {}
	public record FactsRequest(ExpectedProgramContext expectedContext, QualifiedFunctionEntry target,
		Long expectedSymbolId, String profileId, List<Group> groups, List<Group> requiredGroups) {}
	public record NoReturnRequest(ExpectedProgramContext expectedContext, QualifiedFunctionEntry target,
		Long expectedSymbolId, String profileId, Boolean desiredNoReturn, Boolean expectedNoReturn) {}
	public record Annotations(Boolean noReturn) {}
	public record AbiScalars(Integer rawStackPurge, Boolean nativeIsValid, PurgeState purgeState,
		Boolean customVariableStorage, Boolean varArgs, String callingConventionName, String signatureSource) {}
	public record GroupFacts(Group group, Coverage coverage, Annotations annotations, AbiScalars abiScalars) {}
	public record FactsReport(String profileId, ExpectedProgramContext validatedContext, Subject subject,
		Subject effectiveOwner, ExpectedProgramContext observedContext, List<GroupFacts> groups, Reason reason) {}
	public record Checks(Coverage identityProfile, Coverage dependencyAdmission,
		Coverage priorAnnotation, Coverage postcondition) {}
	/** Optional fields are absent until observed. No compensation, save or exclusive-owner claim. */
	public record NoReturnReport(String profileId, ExpectedProgramContext validatedContext, Subject subject,
		Subject effectiveOwner, Boolean beforeNoReturn, Boolean mutationStarted, Observation observation,
		ExpectedProgramContext observedContext, Long observedFunctionId, Boolean observedNoReturn,
		Postcondition postcondition, Checks checks, Completion completion, Outcome outcome, Reason reason,
		Cancellation cancellation, Analysis analysis) {}
}
