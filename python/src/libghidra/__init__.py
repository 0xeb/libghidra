# Copyright (c) 2024-2026 Elias Bachaalany
# SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#
# This file is licensed under the Human-Origin Source License v1.0.
# See LICENSE.

"""libghidra Python client — typed RPC bindings for Ghidra."""

from ._version import __version__

from .client import ClientOptions, GhidraClient
from .errors import ErrorCode, GhidraError, RpcErrorDetails
from .models import (
    DeleteFunctionDefinitionRequest, QualifiedFunctionEntry, FunctionDeletionSubject,
    FunctionDeletionReport, FunctionDeletionPreflight, FunctionDeletionObservation,
    FunctionDeletionCompletion, FunctionDeletionOutcome, FunctionDeletionReason,
    FunctionDeletionCancellation,
)
from .headless import HeadlessClient, HeadlessProjectOptions, launch_headless_project

# Core type aliases (parity with C++ ghidra:: facade)
Client = GhidraClient
ConnectOptions = ClientOptions
from .models import (
    AddressSpaceDescriptor,
    FunctionMutationReceipt,
    ExpectedProgramContext,
    CommentKind,
    DecompileLocalKind,
    DecompileTokenKind,
    PcodeMaturity,
    ShutdownPolicy,
    # Short aliases for commonly-used record types
    FunctionRecord as Function,
    SymbolRecord as Symbol,
    DecompilationRecord as Decompilation,
    DecompileLocalRecord as DecompileLocal,
    DecompileTokenRecord as DecompileToken,
    VarnodeRecord as Varnode,
    PcodeOpRecord as PcodeOp,
    PcodeRecord as Pcode,
    InstructionRecord as Instruction,
    InstructionOperandRecord as InstructionOperand,
    XrefRecord as Xref,
    TypeRecord as Type,
    CommentRecord as Comment,
    MemoryBlockRecord as MemoryBlock,
    BasicBlockRecord as BasicBlock,
    CFGEdgeRecord as CFGEdge,
    DataItemRecord as DataItem,
    BookmarkRecord as Bookmark,
    BreakpointRecord as Breakpoint,
    ParameterRecord as Parameter,
    FunctionSignatureRecord as Signature,
    FunctionTagRecord as FunctionTag,
    FunctionTagMappingRecord as FunctionTagMapping,
    DefinedStringRecord as DefinedString,
    TypeMemberRecord as TypeMember,
    TypeEnumRecord as TypeEnum,
    TypeEnumMemberRecord as TypeEnumMember,
    TypeAliasRecord as TypeAlias,
    TypeUnionRecord as TypeUnion,
    SwitchTableRecord as SwitchTable,
    SwitchCaseRecord as SwitchCase,
    DominatorRecord as Dominator,
    PostDominatorRecord as PostDominator,
    LoopRecord as Loop,
    FunctionFrameRecord as FunctionFrame,
    StackVariableRecord as StackVariable,
    PerfBenchmarkRecord as PerfBenchmark,
    ProgramOptionRecord as ProgramOption,
    TransactionRecord as Transaction,
    AnalysisJobRecord as AnalysisJob,
    AnalyzerPatternMatch,
    SetProgramOptionResponse,
    CloseProgramResponse,
    ClearPerfBenchmarksResponse,
    CloseProjectResponse,
    DiscardProgramResponse,
    ImportProgramRequest,
    ImportProgramResponse,
    ListProjectFilesRequest,
    ListProjectFilesResponse,
    LoaderArg,
    OpenProgramRequest,
    OpenProgramResponse,
    OpenProjectRequest,
    OpenProjectResponse,
    ProjectFile,
    RevisionResponse,
    SaveProgramResponse,
    ShutdownResponse,
)

from .models import (
    FunctionFactsGroup, FunctionFactsCoverage, FunctionPurgeState, NoReturnObservation, NoReturnPostcondition, NoReturnCompletion, NoReturnOutcome, FunctionAnnotationReason, NoReturnCancellation, FunctionAnnotationAnalysis, GetFunctionFactsRequest, SetFunctionNoReturnRequest, FunctionAnnotationSubject, FunctionAnnotationFacts, FunctionAbiScalars, FunctionGroupFacts, FunctionFactsReport, NoReturnChecks, NoReturnMutationReport
)
from .models import (
    CloseJavaSessionResponse,
    JavaDiagnostic,
    JavaException,
    JavaExecutionReport,
    JavaExecutionRequest,
    JavaScriptSource,
    JavaSessionInfo,
    JavaSnippet,
    JavaSourceFile,
    JavaTransactionMode,
    JavaValue,
    JavaValueKind,
    NavigateUiRequest,
    NavigateUiResponse,
    UiBlockRef,
    UiCodeContext,
    UiContextResponse,
    UiDecompilerContext,
    UiFunctionRef,
    UiProgramContext,
    UiRange,
    UiViewInfo,
)


def connect(url: str = "http://127.0.0.1:18080") -> GhidraClient:
    """Create a client for a libghidra host at the given URL.

    >>> import libghidra as ghidra
    >>> client = ghidra.connect("http://127.0.0.1:18080")
    """
    return GhidraClient(ClientOptions(base_url=url))


# Local client (always importable; fails at init if _native extension not built)
from .local import LocalClient, LocalClientOptions


def local(arch: str = "", state_path: str = "", pool_size: int = 1) -> LocalClient:
    """Create an offline LocalClient backed by the Ghidra decompiler engine.

    Requires the native extension (_native). Build with:
        python scripts/build-python-native.py --ghidra-source <path>

    >>> import libghidra as ghidra
    >>> client = ghidra.local(arch="x86:LE:64:default")
    >>> client.open_program("binary.exe")
    """
    return LocalClient(LocalClientOptions(default_arch=arch, state_path=state_path, pool_size=pool_size))


__all__ = [
    # Metadata
    "__version__",
    # Factory
    "connect",
    "local",
    "launch_headless_project",
    # Client + options
    "Client",
    "ConnectOptions",
    "ClientOptions",
    "GhidraClient",
    # Local (optional)
    "LocalClient",
    "LocalClientOptions",
    # Headless
    "HeadlessClient",
    "HeadlessProjectOptions",
    # Errors
    "ErrorCode",
    "GhidraError",
    # Enums
    "CommentKind",
    "DecompileLocalKind",
    "PcodeMaturity",
    "ShutdownPolicy",
    # Short record aliases
    "Function",
    "Symbol",
    "Decompilation",
    "DecompileLocal",
    "DecompileToken",
    "Varnode",
    "PcodeOp",
    "Pcode",
    "Instruction",
    "InstructionOperand",
    "Xref",
    "Type",
    "Comment",
    "MemoryBlock",
    "BasicBlock",
    "CFGEdge",
    "DataItem",
    "Bookmark",
    "Breakpoint",
    "Parameter",
    "Signature",
    "FunctionTag",
    "FunctionTagMapping",
    "DefinedString",
    "TypeMember",
    "TypeEnum",
    "TypeEnumMember",
    "TypeAlias",
    "TypeUnion",
    "SwitchTable",
    "SwitchCase",
    "Dominator",
    "PostDominator",
    "Loop",
    "FunctionFrame",
    "StackVariable",
    "PerfBenchmark",
    "ProgramOption",
    "Transaction",
    "AnalysisJob",
    "AnalyzerPatternMatch",
    "SetProgramOptionResponse",
    "CloseProgramResponse",
    "ClearPerfBenchmarksResponse",
    "CloseProjectResponse",
    "DiscardProgramResponse",
    "ImportProgramRequest",
    "ImportProgramResponse",
    "ListProjectFilesRequest",
    "ListProjectFilesResponse",
    "LoaderArg",
    "DecompileTokenKind",
    "OpenProgramRequest",
    "OpenProgramResponse",
    "OpenProjectRequest",
    "OpenProjectResponse",
    "ProjectFile",
    "RevisionResponse",
    "ExpectedProgramContext", "AddressSpaceDescriptor", "FunctionMutationReceipt",
    "DeleteFunctionDefinitionRequest", "QualifiedFunctionEntry", "FunctionDeletionSubject",
    "FunctionDeletionReport", "FunctionDeletionPreflight", "FunctionDeletionObservation",
    "FunctionDeletionCompletion", "FunctionDeletionOutcome", "FunctionDeletionReason",
    "FunctionDeletionCancellation", "RpcErrorDetails",
    "SaveProgramResponse",
    "ShutdownResponse",
    "FunctionFactsGroup", "FunctionFactsCoverage", "FunctionPurgeState", "NoReturnObservation", "NoReturnPostcondition", "NoReturnCompletion", "NoReturnOutcome", "FunctionAnnotationReason", "NoReturnCancellation", "FunctionAnnotationAnalysis", "GetFunctionFactsRequest", "SetFunctionNoReturnRequest", "FunctionAnnotationSubject", "FunctionAnnotationFacts", "FunctionAbiScalars", "FunctionGroupFacts", "FunctionFactsReport", "NoReturnChecks", "NoReturnMutationReport",
    "UiViewInfo", "UiFunctionRef", "UiBlockRef", "UiDecompilerContext", "UiCodeContext", "UiRange", "UiProgramContext", "UiContextResponse", "NavigateUiRequest", "NavigateUiResponse",
]
