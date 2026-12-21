# Copyright (c) 2024-2026 Elias Bachaalany
# SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#
# This file is licensed under the Human-Origin Source License v1.0.
# See LICENSE.

"""Typed model classes for the libghidra Python client.

All record and response types are plain dataclasses, decoupled from protobuf.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum


# -- Enums -------------------------------------------------------------------


class ShutdownPolicy(IntEnum):
    """Explicit close policy; owning applications choose their default."""

    UNSPECIFIED = 0
    SAVE = 1
    DISCARD = 2
    NONE = 3


class CommentKind(IntEnum):
    UNSPECIFIED = 0
    EOL = 1
    PRE = 2
    POST = 3
    PLATE = 4
    REPEATABLE = 5


class DecompileLocalKind(IntEnum):
    UNSPECIFIED = 0
    PARAM = 1
    LOCAL = 2
    TEMP = 3


class PcodeMaturity(IntEnum):
    """P-code maturity rung: HIGH (refined SSA, getPcodeOps) or RAW
    (per-instruction, non-SSA, getPcode)."""

    HIGH = 0
    RAW = 1


class DecompileTokenKind(IntEnum):
    UNSPECIFIED = 0
    KEYWORD = 1
    COMMENT = 2
    TYPE = 3
    FUNCTION = 4
    VARIABLE = 5
    CONST = 6
    PARAMETER = 7
    GLOBAL = 8
    DEFAULT = 9
    ERROR = 10
    SPECIAL = 11


# -- Records -----------------------------------------------------------------


@dataclass
class Capability:
    id: str = ""
    status: str = ""
    note: str = ""


@dataclass
class HealthStatus:
    ok: bool = False
    service_name: str = ""
    service_version: str = ""
    host_mode: str = ""
    modification_number: int = 0
    warnings: list[str] = field(default_factory=list)


@dataclass
class OpenProjectRequest:
    project_path: str = ""
    project_name: str = ""
    create: bool = False
    read_only: bool = False


@dataclass
class OpenProjectResponse:
    project_path: str = ""
    project_name: str = ""
    created: bool = False


@dataclass
class CloseProjectResponse:
    closed: bool = False


@dataclass
class ProjectFile:
    path: str = ""
    name: str = ""
    folder_path: str = ""
    content_type: str = ""
    domain_object_class: str = ""
    is_folder: bool = False
    is_program: bool = False


@dataclass
class ListProjectFilesRequest:
    include_folders: bool = False
    programs_only: bool = False


@dataclass
class ListProjectFilesResponse:
    files: list[ProjectFile] = field(default_factory=list)


@dataclass
class LoaderArg:
    name: str = ""
    value: str = ""


@dataclass
class ImportProgramRequest:
    source_path: str = ""
    project_folder_path: str = ""
    program_name: str = ""
    overwrite: bool = False
    analyze: bool = False
    language_id: str = ""
    compiler_spec_id: str = ""
    loader_class: str = ""
    loader_args: list[LoaderArg] = field(default_factory=list)
    # Analyzer on/off patterns applied to every loaded program before analysis: a
    # pattern with '*' is a case-insensitive glob over the "Analyzers" toggles,
    # anything else a substring. "on" applies after "off".
    analyzers_off: list[str] = field(default_factory=list)
    analyzers_on: list[str] = field(default_factory=list)


@dataclass
class AnalyzerPatternMatch:
    pattern: str = ""
    enabled: bool = False
    options: list[str] = field(default_factory=list)


@dataclass
class ImportProgramResponse:
    program_paths: list[str] = field(default_factory=list)
    primary_program_path: str = ""
    analyzer_matches: list[AnalyzerPatternMatch] = field(default_factory=list)


@dataclass
class OpenProgramRequest:
    project_path: str = ""
    project_name: str = ""
    program_path: str = ""
    read_only: bool = False
    language_id: str = ""
    compiler_spec_id: str = ""
    format: str = ""
    base_address: int = 0


@dataclass
class AddressSpaceDescriptor:
    """Source/revision-scoped native space; offsets are byte offsets."""
    name: str = ""
    kind: str = ""
    address_size_bits: int = 0
    addressable_unit_size_bytes: int = 0
    min_offset: int = 0
    max_offset: int = 0
    is_overlay: bool = False
    physical_space_name: str | None = None


@dataclass
class OpenProgramResponse:
    program_name: str = ""
    language_id: str = ""
    compiler_spec: str = ""
    image_base: int = 0
    md5: str = ""
    sha256: str = ""
    executable_format: str = ""
    entry_point: int = 0
    has_entry_point: bool = False
    default_address_space: AddressSpaceDescriptor | None = None
    pointer_size_bytes: int | None = None
    language_size_bits: int | None = None
    processor: str | None = None
    endianness: str | None = None


@dataclass
class CloseProgramResponse:
    closed: bool = False


@dataclass
class SaveProgramResponse:
    saved: bool = False


@dataclass
class DiscardProgramResponse:
    discarded: bool = False


@dataclass
class ExpectedProgramContext:
    binding_id: str
    modification_number: int | None


@dataclass
class RevisionResponse:
    program_id: int = 0
    modification_number: int = 0
    program_path: str = ""
    file_id: str = ""
    file_version: int = 0
    file_last_modified_time: int = 0
    binding_id: str = ""


@dataclass
class ShutdownResponse:
    accepted: bool = False


@dataclass
class ReadBytesResponse:
    data: bytes = b""


@dataclass
class WriteBytesResponse:
    bytes_written: int = 0


@dataclass
class BytePatch:
    address: int = 0
    data: bytes = b""


@dataclass
class PatchBytesBatchResponse:
    patch_count: int = 0
    bytes_written: int = 0


@dataclass
class MemoryBlockRecord:
    name: str = ""
    start_address: int = 0
    end_address: int = 0
    size: int = 0
    is_read: bool = False
    is_write: bool = False
    is_execute: bool = False
    is_volatile: bool = False
    is_initialized: bool = False
    source_name: str = ""
    comment: str = ""
    address_space: AddressSpaceDescriptor | None = None


@dataclass
class ListMemoryBlocksResponse:
    blocks: list[MemoryBlockRecord] = field(default_factory=list)


@dataclass
class CreateMemoryBlockSpec:
    """Spec for creating a new memory block (the writable memory map). Mirrors the
    C++/Rust CreateMemoryBlockSpec: a new block is readable+writable,
    non-executable, uninitialized, non-overlay by default."""
    name: str = ""
    start_address: int = 0
    size: int = 0
    is_read: bool = True
    is_write: bool = True
    is_execute: bool = False
    initialized: bool = False
    overlay: bool = False


@dataclass
class CreateMemoryBlockResponse:
    created: bool = False
    block: MemoryBlockRecord | None = None


@dataclass
class RemoveMemoryBlockResponse:
    removed: bool = False


@dataclass
class MoveMemoryBlockResponse:
    moved: bool = False
    block: MemoryBlockRecord | None = None


@dataclass
class SetMemoryBlockAttributesResponse:
    updated: bool = False
    block: MemoryBlockRecord | None = None


@dataclass
class FunctionRecord:
    entry_address: int = 0
    name: str = ""
    start_address: int = 0
    end_address: int = 0
    size: int = 0
    namespace_name: str = ""
    prototype: str = ""
    is_thunk: bool = False
    parameter_count: int = 0
    no_return: bool | None = None
    signature_source: str | None = None
    entry_address_space_name: str | None = None


@dataclass
class GetFunctionResponse:
    function: FunctionRecord | None = None


@dataclass
class ListFunctionsResponse:
    functions: list[FunctionRecord] = field(default_factory=list)


@dataclass
class CreateFunctionResponse:
    created: bool = False
    function: FunctionRecord | None = None


@dataclass
class FunctionMutationReceipt:
    effect_context: ExpectedProgramContext
    subject_symbol_id: int = 0
    entry_address: int = 0
    address_space_name: str = ""


@dataclass
class RenameFunctionResponse:
    renamed: bool = False
    name: str = ""
    receipt: FunctionMutationReceipt | None = None


class FunctionDeletionObservation(IntEnum):
    UNOBSERVED = 0
    PRESENT = 1
    ABSENT = 2


class FunctionDeletionCompletion(IntEnum):
    UNKNOWN = 0
    NOT_STARTED = 1
    FINALIZED = 2
    PENDING = 3
    ROLLED_BACK = 4


class FunctionDeletionOutcome(IntEnum):
    UNKNOWN = 0
    REJECTED_BEFORE_MUTATION = 1
    CANCELLED_BEFORE_MUTATION = 2
    REMOVED = 3
    UNCONFIRMED = 4
    ROLLED_BACK = 5
    PARTIAL_OR_UNKNOWN = 6


class FunctionDeletionReason(IntEnum):
    UNKNOWN = 0
    PROFILE_UNSUPPORTED = 1
    DEPENDENCY_PRESENT = 2
    PREFLIGHT_LIMIT = 3
    CONTEXT_MISMATCH = 4
    EXPECTED_ID_MISMATCH = 5
    NATIVE_FAILURE = 6
    BUSY = 7
    INVALID_REQUEST = 8
    CANCELLED = 9
    MISSING_TARGET = 10


class FunctionDeletionCancellation(IntEnum):
    UNOBSERVED = 0
    HONORED_BEFORE_MUTATION = 1
    DEFERRED = 2


@dataclass
class QualifiedFunctionEntry:
    address_space_name: str
    entry_address: int | None


@dataclass
class DeleteFunctionDefinitionRequest:
    expected_context: ExpectedProgramContext
    target: QualifiedFunctionEntry
    expected_symbol_id: int | None = None
    preflight_profile_id: str = "programdb.delete.single.shared.p1"


@dataclass
class FunctionDeletionSubject:
    entry: QualifiedFunctionEntry
    symbol_id: int


@dataclass
class FunctionDeletionPreflight:
    children_examined: int | None = None
    references_counted: int | None = None
    body_records_examined: int | None = None
    tag_mappings_examined: int | None = None
    address_symbols_examined: int | None = None
    incoming_thunk_present: bool | None = None


@dataclass
class FunctionDeletionReport:
    """Historical source observations; error details never authorize successful cleanup."""

    profile_id: str | None = None
    validated_context: ExpectedProgramContext | None = None
    original_subject: FunctionDeletionSubject | None = None
    mutation_started: bool | None = None
    target_observation: FunctionDeletionObservation = FunctionDeletionObservation.UNOBSERVED
    observed_context: ExpectedProgramContext | None = None
    observed_function_id: int | None = None
    shared_completion: FunctionDeletionCompletion = FunctionDeletionCompletion.UNKNOWN
    outcome: FunctionDeletionOutcome = FunctionDeletionOutcome.UNKNOWN
    reason: FunctionDeletionReason = FunctionDeletionReason.UNKNOWN
    preflight: FunctionDeletionPreflight | None = None
    cancellation: FunctionDeletionCancellation | None = None


@dataclass
class BasicBlockRecord:
    function_entry: int = 0
    start_address: int = 0
    end_address: int = 0
    in_degree: int = 0
    out_degree: int = 0


@dataclass
class ListBasicBlocksResponse:
    blocks: list[BasicBlockRecord] = field(default_factory=list)


@dataclass
class CFGEdgeRecord:
    function_entry: int = 0
    src_block_start: int = 0
    dst_block_start: int = 0
    edge_kind: str = ""


@dataclass
class ListCFGEdgesResponse:
    edges: list[CFGEdgeRecord] = field(default_factory=list)


@dataclass
class SymbolRecord:
    symbol_id: int = 0
    address: int = 0
    name: str = ""
    full_name: str = ""
    type: str = ""
    namespace_name: str = ""
    source: str = ""
    is_primary: bool = False
    is_external: bool = False
    is_dynamic: bool = False
    is_external_entry_point: bool = False
    # External symbols only: the memory address of the pointer the program
    # reaches the symbol through (PE IAT slot, ELF GOT entry); 0 otherwise.
    import_slot_address: int = 0


@dataclass
class GetSymbolResponse:
    symbol: SymbolRecord | None = None


@dataclass
class ListSymbolsResponse:
    symbols: list[SymbolRecord] = field(default_factory=list)


@dataclass
class CreateLabelResponse:
    created: bool = False
    symbol: SymbolRecord | None = None


@dataclass
class RenameSymbolResponse:
    renamed: bool = False
    name: str = ""


@dataclass
class DeleteSymbolResponse:
    deleted: bool = False
    deleted_count: int = 0


@dataclass
class XrefRecord:
    from_address: int = 0
    to_address: int = 0
    operand_index: int = 0
    ref_type: str = ""
    is_primary: bool = False
    source: str = ""
    symbol_id: int = 0
    is_external: bool = False
    is_memory: bool = False
    is_flow: bool = False
    from_function_address: int = 0
    from_function_name: str = ""
    to_function_address: int = 0
    to_function_name: str = ""


@dataclass
class ListXrefsResponse:
    xrefs: list[XrefRecord] = field(default_factory=list)


@dataclass
class TypeRecord:
    type_id: int = 0
    name: str = ""
    path_name: str = ""
    category_path: str = ""
    display_name: str = ""
    kind: str = ""
    length: int = 0
    is_not_yet_defined: bool = False
    source_archive: str = ""
    universal_id: str = ""


@dataclass
class GetTypeResponse:
    type: TypeRecord | None = None


@dataclass
class ListTypesResponse:
    types: list[TypeRecord] = field(default_factory=list)


@dataclass
class TypeAliasRecord:
    type_id: int = 0
    path_name: str = ""
    name: str = ""
    target_type: str = ""
    declaration: str = ""


@dataclass
class ListTypeAliasesResponse:
    aliases: list[TypeAliasRecord] = field(default_factory=list)


@dataclass
class TypeUnionRecord:
    type_id: int = 0
    path_name: str = ""
    name: str = ""
    size: int = 0
    declaration: str = ""


@dataclass
class ListTypeUnionsResponse:
    unions: list[TypeUnionRecord] = field(default_factory=list)


@dataclass
class TypeEnumRecord:
    type_id: int = 0
    path_name: str = ""
    name: str = ""
    width: int = 0
    is_signed: bool = False
    declaration: str = ""


@dataclass
class ListTypeEnumsResponse:
    enums: list[TypeEnumRecord] = field(default_factory=list)


@dataclass
class TypeEnumMemberRecord:
    type_id: int = 0
    type_path_name: str = ""
    type_name: str = ""
    ordinal: int = 0
    name: str = ""
    value: int = 0


@dataclass
class ListTypeEnumMembersResponse:
    members: list[TypeEnumMemberRecord] = field(default_factory=list)


@dataclass
class TypeMemberRecord:
    parent_type_id: int = 0
    parent_type_path_name: str = ""
    parent_type_name: str = ""
    ordinal: int = 0
    name: str = ""
    member_type: str = ""
    offset: int = 0
    size: int = 0


@dataclass
class ListTypeMembersResponse:
    members: list[TypeMemberRecord] = field(default_factory=list)


@dataclass
class ParameterRecord:
    ordinal: int = 0
    name: str = ""
    data_type: str = ""
    formal_data_type: str = ""
    is_auto_parameter: bool = False
    is_forced_indirect: bool = False


@dataclass
class FunctionSignatureRecord:
    function_entry_address: int = 0
    function_name: str = ""
    prototype: str = ""
    return_type: str = ""
    has_var_args: bool = False
    calling_convention: str = ""
    parameters: list[ParameterRecord] = field(default_factory=list)


@dataclass
class GetFunctionSignatureResponse:
    signature: FunctionSignatureRecord | None = None


@dataclass
class ListFunctionSignaturesResponse:
    signatures: list[FunctionSignatureRecord] = field(default_factory=list)


@dataclass
class SetFunctionSignatureResponse:
    updated: bool = False
    function_name: str = ""
    prototype: str = ""


@dataclass
class RenameFunctionParameterResponse:
    updated: bool = False
    name: str = ""


@dataclass
class SetFunctionParameterTypeResponse:
    updated: bool = False
    data_type: str = ""


@dataclass
class RenameFunctionLocalResponse:
    updated: bool = False
    local_id: str = ""
    name: str = ""


@dataclass
class SetFunctionLocalTypeResponse:
    updated: bool = False
    local_id: str = ""
    data_type: str = ""


@dataclass
class ApplyDataTypeResponse:
    updated: bool = False
    data_type: str = ""


@dataclass
class CreateTypeResponse:
    updated: bool = False


@dataclass
class DeleteTypeResponse:
    deleted: bool = False


@dataclass
class RenameTypeResponse:
    updated: bool = False
    name: str = ""


@dataclass
class CreateTypeAliasResponse:
    updated: bool = False


@dataclass
class DeleteTypeAliasResponse:
    deleted: bool = False


@dataclass
class SetTypeAliasTargetResponse:
    updated: bool = False


@dataclass
class CreateTypeEnumResponse:
    updated: bool = False


@dataclass
class DeleteTypeEnumResponse:
    deleted: bool = False


@dataclass
class AddTypeEnumMemberResponse:
    updated: bool = False


@dataclass
class DeleteTypeEnumMemberResponse:
    deleted: bool = False


@dataclass
class RenameTypeEnumMemberResponse:
    updated: bool = False


@dataclass
class SetTypeEnumMemberValueResponse:
    updated: bool = False


@dataclass
class AddTypeMemberResponse:
    updated: bool = False


@dataclass
class DeleteTypeMemberResponse:
    deleted: bool = False


@dataclass
class RenameTypeMemberResponse:
    updated: bool = False


@dataclass
class SetTypeMemberTypeResponse:
    updated: bool = False


@dataclass
class SetTypeMemberCommentResponse:
    updated: bool = False


@dataclass
class SetTypeEnumMemberCommentResponse:
    updated: bool = False


@dataclass
class DecompileLocalRecord:
    local_id: str = ""
    kind: DecompileLocalKind = DecompileLocalKind.UNSPECIFIED
    name: str = ""
    data_type: str = ""
    storage: str = ""
    ordinal: int = -1


@dataclass
class DecompileTokenRecord:
    text: str = ""
    kind: DecompileTokenKind = DecompileTokenKind.UNSPECIFIED
    line_number: int = -1
    column_offset: int = -1
    var_name: str = ""
    var_type: str = ""
    var_storage: str = ""


@dataclass
class DecompilationRecord:
    function_entry_address: int = 0
    function_name: str = ""
    prototype: str = ""
    pseudocode: str = ""
    completed: bool = False
    is_fallback: bool = False
    error_message: str = ""
    locals: list[DecompileLocalRecord] = field(default_factory=list)
    tokens: list[DecompileTokenRecord] = field(default_factory=list)


@dataclass
class GetDecompilationResponse:
    decompilation: DecompilationRecord | None = None


@dataclass
class ListDecompilationsResponse:
    decompilations: list[DecompilationRecord] = field(default_factory=list)


@dataclass
class VarnodeRecord:
    """A single P-code varnode (operand). `kind` is the canonical operand kind:
    reg / imm / mem / result / var."""

    space: str = ""
    offset: int = 0
    size: int = 0
    kind: str = ""


@dataclass
class PcodeOpRecord:
    """A single high P-code (SSA) op. `op` is the canonical P-code mnemonic
    (COPY, INT_ADD, LOAD, CALL, MULTIEQUAL, ...). `has_address` distinguishes a
    real address zero from an op with no source address. `has_output` is False
    when the op defines no varnode, in which case `output` is a default
    VarnodeRecord."""

    seq: int = 0
    op: str = ""
    addr: int = 0
    has_address: bool = False
    has_output: bool = False
    output: VarnodeRecord = field(default_factory=VarnodeRecord)
    inputs: list[VarnodeRecord] = field(default_factory=list)


@dataclass
class PcodeRecord:
    """A function's P-code op stream (the Ghidra leg of the cross-tool low-IR)."""

    function_entry_address: int = 0
    ops: list[PcodeOpRecord] = field(default_factory=list)
    completed: bool = False
    error_message: str = ""
    maturity: PcodeMaturity = PcodeMaturity.HIGH


@dataclass
class GetPcodeResponse:
    pcode: PcodeRecord | None = None


@dataclass
class SwitchCaseRecord:
    value: int = 0
    target_address: int = 0


@dataclass
class SwitchTableRecord:
    function_entry: int = 0
    switch_address: int = 0
    case_count: int = 0
    cases: list[SwitchCaseRecord] = field(default_factory=list)
    default_address: int = 0


@dataclass
class ListSwitchTablesResponse:
    switch_tables: list[SwitchTableRecord] = field(default_factory=list)


@dataclass
class DominatorRecord:
    function_entry: int = 0
    block_address: int = 0
    idom_address: int = 0
    depth: int = 0
    is_entry: bool = False


@dataclass
class ListDominatorsResponse:
    dominators: list[DominatorRecord] = field(default_factory=list)


@dataclass
class PostDominatorRecord:
    function_entry: int = 0
    block_address: int = 0
    ipdom_address: int = 0
    depth: int = 0
    is_exit: bool = False


@dataclass
class ListPostDominatorsResponse:
    post_dominators: list[PostDominatorRecord] = field(default_factory=list)


@dataclass
class LoopRecord:
    function_entry: int = 0
    header_address: int = 0
    back_edge_source: int = 0
    loop_kind: str = ""
    block_count: int = 0
    depth: int = 0


@dataclass
class ListLoopsResponse:
    loops: list[LoopRecord] = field(default_factory=list)


@dataclass
class InstructionRecord:
    address: int = 0
    mnemonic: str = ""
    operand_text: str = ""
    disassembly: str = ""
    length: int = 0


@dataclass
class GetInstructionResponse:
    instruction: InstructionRecord | None = None


@dataclass
class ListInstructionsResponse:
    instructions: list[InstructionRecord] = field(default_factory=list)


@dataclass
class InstructionOperandRecord:
    """One decoded operand of an instruction (the operand leg of the low-IR)."""

    address: int = 0
    operand_index: int = 0
    text: str = ""
    type_name: str = ""
    ref_type: str = ""


@dataclass
class ListInstructionOperandsResponse:
    operands: list[InstructionOperandRecord] = field(default_factory=list)


@dataclass
class CommentRecord:
    address: int = 0
    kind: CommentKind = CommentKind.UNSPECIFIED
    text: str = ""


@dataclass
class GetCommentsResponse:
    comments: list[CommentRecord] = field(default_factory=list)


@dataclass
class SetCommentResponse:
    updated: bool = False


@dataclass
class DeleteCommentResponse:
    deleted: bool = False


@dataclass
class RenameDataItemResponse:
    updated: bool = False
    name: str = ""


@dataclass
class DeleteDataItemResponse:
    deleted: bool = False


@dataclass
class DataItemRecord:
    address: int = 0
    end_address: int = 0
    name: str = ""
    data_type: str = ""
    size: int = 0
    value_repr: str = ""


@dataclass
class ListDataItemsResponse:
    data_items: list[DataItemRecord] = field(default_factory=list)


@dataclass
class BookmarkRecord:
    address: int = 0
    type: str = ""
    category: str = ""
    comment: str = ""


@dataclass
class ListBookmarksResponse:
    bookmarks: list[BookmarkRecord] = field(default_factory=list)


@dataclass
class AddBookmarkResponse:
    updated: bool = False


@dataclass
class DeleteBookmarkResponse:
    deleted: bool = False


@dataclass
class BreakpointRecord:
    address: int = 0
    enabled: bool = False
    kind: str = ""
    size: int = 0
    condition: str = ""
    group: str = ""


@dataclass
class ListBreakpointsResponse:
    breakpoints: list[BreakpointRecord] = field(default_factory=list)


@dataclass
class AddBreakpointResponse:
    updated: bool = False


@dataclass
class SetBreakpointEnabledResponse:
    updated: bool = False


@dataclass
class SetBreakpointKindResponse:
    updated: bool = False


@dataclass
class SetBreakpointSizeResponse:
    updated: bool = False


@dataclass
class SetBreakpointConditionResponse:
    updated: bool = False


@dataclass
class SetBreakpointGroupResponse:
    updated: bool = False


@dataclass
class DeleteBreakpointResponse:
    deleted: bool = False


@dataclass
class DefinedStringRecord:
    address: int = 0
    value: str = ""
    length: int = 0
    data_type: str = ""
    encoding: str = ""


@dataclass
class ListDefinedStringsResponse:
    strings: list[DefinedStringRecord] = field(default_factory=list)


@dataclass
class FunctionTagRecord:
    name: str = ""
    comment: str = ""


@dataclass
class ListFunctionTagsResponse:
    tags: list[FunctionTagRecord] = field(default_factory=list)


@dataclass
class CreateFunctionTagResponse:
    created: bool = False


@dataclass
class DeleteFunctionTagResponse:
    deleted: bool = False


@dataclass
class FunctionTagMappingRecord:
    function_entry: int = 0
    tag_name: str = ""


@dataclass
class ListFunctionTagMappingsResponse:
    mappings: list[FunctionTagMappingRecord] = field(default_factory=list)


@dataclass
class TagFunctionResponse:
    updated: bool = False


@dataclass
class UntagFunctionResponse:
    updated: bool = False


@dataclass
class ParseDeclarationsResponse:
    types_created: int = 0
    type_names: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@dataclass
class StackVariableRecord:
    var_id: str = ""
    name: str = ""
    data_type: str = ""
    stack_offset: int = 0
    size: int = 0
    is_parameter: bool = False
    first_use_offset: int = 0
    source_type: str = ""


@dataclass
class FunctionFrameRecord:
    function_entry: int = 0
    frame_size: int = 0
    local_size: int = 0
    parameter_size: int = 0
    parameter_offset: int = 0
    return_address_offset: int = 0
    grows_negative: bool = False
    stack_pointer_register: str = ""
    stack_variables: list[StackVariableRecord] = field(default_factory=list)


@dataclass
class PerfBenchmarkRecord:
    bench_id: str = ""
    query_family: str = ""
    dataset_profile: str = ""
    cold_ms_p50: float = 0.0
    cold_ms_p95: float = 0.0
    warm_ms_p50: float = 0.0
    warm_ms_p95: float = 0.0
    throughput_qps: float = 0.0
    regression_pct: float = 0.0
    status: str = ""


@dataclass
class ClearPerfBenchmarksResponse:
    cleared: bool = False
    removed_count: int = 0


@dataclass
class ProgramOptionRecord:
    """One entry of the current program's options.

    ``type`` is the Ghidra OptionType in lower case without its ``_TYPE`` suffix
    (boolean, int, long, double, float, string, enum, file, ...). ENUM values are
    constant names, listed in ``allowed_values``. Only scalar and enum options of the
    ``Analyzers`` category are settable.
    """

    category: str = ""
    name: str = ""
    value: str = ""
    type: str = ""
    description: str = ""
    default_value: str = ""
    settable: bool = False
    allowed_values: list[str] = field(default_factory=list)


@dataclass
class SetProgramOptionResponse:
    applied: bool = False
    previous_value: str = ""


@dataclass
class TransactionRecord:
    """kind is "undo" (position 1 = most recent), "redo" or "open" (position 0)."""

    position: int = 0
    name: str = ""
    kind: str = ""
    open_subtransactions: list[str] = field(default_factory=list)


@dataclass
class AnalysisJobRecord:
    """A background auto-analysis job; state is running | done | error | cancelled."""

    job_id: int = 0
    mode: str = ""
    state: str = ""
    started_unix_ms: int = 0
    ended_unix_ms: int = 0
    elapsed_ms: int = 0
    message: str = ""


# Qualified scalar facts and guarded NoReturn annotations.
class FunctionFactsGroup(IntEnum):
    UNKNOWN = 0
    ANNOTATIONS = 1
    ABI_SCALARS = 2
    FRAME_EXTENTS = 3
    SIGNATURE_STORAGE = 4


class FunctionFactsCoverage(IntEnum):
    UNKNOWN = 0
    NOT_REQUESTED = 1
    COMPLETE = 2
    UNAVAILABLE_PROFILE = 3


class FunctionPurgeState(IntEnum):
    UNKNOWN = 0
    KNOWN = 1
    INVALID = 2


class NoReturnObservation(IntEnum):
    UNOBSERVED = 0
    PRESENT = 1
    ABSENT = 2


class NoReturnPostcondition(IntEnum):
    UNOBSERVED = 0
    SATISFIED = 1
    MISMATCHED = 2


class NoReturnCompletion(IntEnum):
    UNKNOWN = 0
    NOT_ENTERED = 1
    PENDING_SHARED = 2
    FINALIZED_SHARED = 3


class NoReturnOutcome(IntEnum):
    UNKNOWN = 0
    UNCHANGED_OBSERVED = 1
    CHANGED_FINALIZED = 2
    REJECTED_BEFORE_MUTATION = 3
    CANCELLED_BEFORE_DECISION = 4
    UNCONFIRMED = 5
    PARTIAL_OR_UNKNOWN = 6


class FunctionAnnotationReason(IntEnum):
    UNKNOWN = 0
    INVALID_REQUEST = 1
    PROFILE_UNSUPPORTED = 2
    UNMAPPED_TARGET = 3
    MISSING_EXACT_TARGET = 4
    CONTEXT_MISMATCH = 5
    ID_MISMATCH = 6
    EXPECTED_VALUE_MISMATCH = 7
    OUTGOING_THUNK = 8
    INCOMING_DEPENDENCY = 9
    COVERAGE_UNAVAILABLE = 10
    LIMIT_EXCEEDED = 11
    BUSY = 12
    INCONSISTENT_STATE = 13
    CANCELLED = 14
    NATIVE_FAILURE = 15
    POSTCONDITION_FAILED = 16
    COMPLETION_UNCONFIRMED = 17


class NoReturnCancellation(IntEnum):
    UNKNOWN = 0
    NOT_OBSERVED_AT_DECISION = 1
    HONORED_BEFORE_DECISION = 2
    DEFERRED_AFTER_DECISION = 3


class FunctionAnnotationAnalysis(IntEnum):
    UNKNOWN = 0
    NOT_AWAITED = 1


@dataclass(frozen=True)
class GetFunctionFactsRequest:
    expected_context: ExpectedProgramContext
    target: QualifiedFunctionEntry
    expected_symbol_id: int | None = None
    profile_id: str = "programdb.function.scalar.p1"
    groups: tuple[FunctionFactsGroup, ...] = ()
    required_groups: tuple[FunctionFactsGroup, ...] = ()

@dataclass(frozen=True)
class SetFunctionNoReturnRequest:
    expected_context: ExpectedProgramContext
    target: QualifiedFunctionEntry
    expected_symbol_id: int | None = None
    profile_id: str = "programdb.function.no_return.shared.p1"
    desired_no_return: bool | None = None
    expected_no_return: bool | None = None

@dataclass(frozen=True)
class FunctionAnnotationSubject:
    entry: QualifiedFunctionEntry | None = None
    symbol_id: int | None = None

@dataclass(frozen=True)
class FunctionAnnotationFacts:
    no_return: bool | None = None

@dataclass(frozen=True)
class FunctionAbiScalars:
    raw_stack_purge: int | None = None
    native_is_valid: bool | None = None
    purge_state: FunctionPurgeState = FunctionPurgeState.UNKNOWN
    custom_variable_storage: bool | None = None
    var_args: bool | None = None
    calling_convention_name: str | None = None
    signature_source: str | None = None

@dataclass(frozen=True)
class FunctionGroupFacts:
    group: FunctionFactsGroup = FunctionFactsGroup.UNKNOWN
    coverage: FunctionFactsCoverage = FunctionFactsCoverage.UNKNOWN
    annotations: FunctionAnnotationFacts | None = None
    abi_scalars: FunctionAbiScalars | None = None

@dataclass(frozen=True)
class FunctionFactsReport:
    profile_id: str | None = None
    validated_context: ExpectedProgramContext | None = None
    subject: FunctionAnnotationSubject | None = None
    effective_owner: FunctionAnnotationSubject | None = None
    observed_context: ExpectedProgramContext | None = None
    groups: tuple[FunctionGroupFacts, ...] = ()
    reason: FunctionAnnotationReason = FunctionAnnotationReason.UNKNOWN

@dataclass(frozen=True)
class NoReturnChecks:
    identity_profile: FunctionFactsCoverage = FunctionFactsCoverage.UNKNOWN
    dependency_admission: FunctionFactsCoverage = FunctionFactsCoverage.UNKNOWN
    prior_annotation: FunctionFactsCoverage = FunctionFactsCoverage.UNKNOWN
    postcondition: FunctionFactsCoverage = FunctionFactsCoverage.UNKNOWN

@dataclass(frozen=True)
class NoReturnMutationReport:
    profile_id: str | None = None
    validated_context: ExpectedProgramContext | None = None
    subject: FunctionAnnotationSubject | None = None
    effective_owner: FunctionAnnotationSubject | None = None
    before_no_return: bool | None = None
    mutation_started: bool | None = None
    observation: NoReturnObservation = NoReturnObservation.UNOBSERVED
    observed_context: ExpectedProgramContext | None = None
    observed_function_id: int | None = None
    observed_no_return: bool | None = None
    postcondition: NoReturnPostcondition = NoReturnPostcondition.UNOBSERVED
    checks: NoReturnChecks | None = None
    completion: NoReturnCompletion = NoReturnCompletion.UNKNOWN
    outcome: NoReturnOutcome = NoReturnOutcome.UNKNOWN
    reason: FunctionAnnotationReason = FunctionAnnotationReason.UNKNOWN
    cancellation: NoReturnCancellation = NoReturnCancellation.UNKNOWN
    analysis: FunctionAnnotationAnalysis = FunctionAnnotationAnalysis.UNKNOWN


# Dynamic Java execution and host JVM sessions.
class JavaValueKind(Enum):
    NULL = "null"
    BOOL = "bool"
    INT = "int"
    UINT = "uint"
    DOUBLE = "double"
    STRING = "string"
    BYTES = "bytes"
    LIST = "list"
    OBJECT = "object"


@dataclass(frozen=True)
class JavaValue:
    """Lossless Java RPC value (retains int64 vs uint64 and explicit null)."""

    kind: JavaValueKind = JavaValueKind.NULL
    value: object = None

    @classmethod
    def null(cls) -> JavaValue:
        return cls(JavaValueKind.NULL, None)

    @classmethod
    def bool_(cls, value: bool) -> JavaValue:
        return cls(JavaValueKind.BOOL, value)

    @classmethod
    def int_(cls, value: int) -> JavaValue:
        return cls(JavaValueKind.INT, value)

    @classmethod
    def uint_(cls, value: int) -> JavaValue:
        return cls(JavaValueKind.UINT, value)

    @classmethod
    def double_(cls, value: float) -> JavaValue:
        return cls(JavaValueKind.DOUBLE, value)

    @classmethod
    def string_(cls, value: str) -> JavaValue:
        return cls(JavaValueKind.STRING, value)

    @classmethod
    def bytes_(cls, value: bytes) -> JavaValue:
        return cls(JavaValueKind.BYTES, value)

    @classmethod
    def list_(cls, values: tuple[JavaValue, ...] | list[JavaValue]) -> JavaValue:
        return cls(JavaValueKind.LIST, tuple(values))

    @classmethod
    def object_(cls, values: dict[str, JavaValue]) -> JavaValue:
        return cls(JavaValueKind.OBJECT, dict(values))


@dataclass(frozen=True)
class JavaSnippet:
    source: str = ""


@dataclass(frozen=True)
class JavaSourceFile:
    name: str = ""
    source: str = ""


@dataclass(frozen=True)
class JavaScriptSource:
    entry_class: str = ""
    files: list[JavaSourceFile] = field(default_factory=list)


class JavaTransactionMode(IntEnum):
    UNSPECIFIED = 0
    COMMIT = 1
    PREVIEW = 2


@dataclass
class JavaExecutionRequest:
    input: JavaSnippet | JavaScriptSource
    session_id: str = ""
    arguments: dict[str, JavaValue] = field(default_factory=dict)
    script_args: list[str] = field(default_factory=list)
    transaction_mode: JavaTransactionMode = JavaTransactionMode.COMMIT
    timeout_ms: int = 0


@dataclass(frozen=True)
class JavaDiagnostic:
    source_name: str = ""
    severity: str = ""
    message: str = ""
    line: int = 0
    column: int = 0


@dataclass(frozen=True)
class JavaException:
    type: str = ""
    message: str = ""
    stack_trace: str = ""


@dataclass
class JavaExecutionReport:
    result: JavaValue | None = None
    stdout_text: str = ""
    stderr_text: str = ""
    diagnostics: list[JavaDiagnostic] = field(default_factory=list)
    exception: JavaException | None = None
    phase: str = ""
    transaction: str = ""
    elapsed_ms: int = 0
    stdout_truncated: bool = False
    stderr_truncated: bool = False


@dataclass(frozen=True)
class JavaSessionInfo:
    session_id: str = ""
    program_id: int = 0
    created_unix_ms: int = 0


@dataclass(frozen=True)
class CloseJavaSessionResponse:
    closed: bool = False


@dataclass
class UiViewInfo:
    name: str = ""
    title: str = ""
    sub_title: str = ""
    owner: str = ""
    category: str = ""
    is_address: bool = False
    is_decompiler: bool = False
    is_chooser_like: bool = False
    visible: bool = False
    is_focused: bool = False


@dataclass
class UiFunctionRef:
    name: str = ""
    start: int = 0
    end: int = 0
    size: int = 0


@dataclass
class UiBlockRef:
    name: str = ""
    start: int = 0
    end: int = 0


@dataclass
class UiDecompilerContext:
    line_number: int = 0
    char_pos: int = 0
    token_text: str = ""
    selected_text: str = ""
    highlighted_text: str = ""
    has_function_entry: bool = False
    function_entry: int = 0


@dataclass
class UiCodeContext:
    has_address: bool = False
    addr: int = 0
    address_space: str = ""
    location_kind: str = ""
    source: str = ""
    function: UiFunctionRef | None = None
    block: UiBlockRef | None = None
    decompiler: UiDecompilerContext | None = None


@dataclass
class UiRange:
    has_range: bool = False
    start: int = 0
    end: int = 0
    range_count: int = 0
    byte_count: int = 0
    preview_lines: list[str] = field(default_factory=list)
    text: str = ""


@dataclass
class UiProgramContext:
    project_path: str = ""
    project_name: str = ""
    program_path: str = ""
    program_name: str = ""
    sha256: str = ""
    has_image_base: bool = False
    image_base: int = 0


@dataclass
class UiContextResponse:
    available: bool = False
    source: str = ""
    timestamp_ms: int = 0
    sequence: int = 0
    error: str = ""
    focused_view: UiViewInfo | None = None
    open_views: list[UiViewInfo] = field(default_factory=list)
    code_context: UiCodeContext = field(default_factory=UiCodeContext)
    selection: UiRange = field(default_factory=UiRange)
    highlight: UiRange = field(default_factory=UiRange)
    program: UiProgramContext | None = None


@dataclass
class NavigateUiRequest:
    target_kind: str = ""
    has_addr: bool = False
    addr: int = 0
    address_space: str = ""
    name: str = ""
    view: str = ""
    bring_to_front: bool = False
    has_selection: bool = False
    selection_start: int = 0
    selection_end: int = 0


@dataclass
class NavigateUiResponse:
    navigated: bool = False
    resolved_view: str = ""
    has_addr: bool = False
    resolved_addr: int = 0
    diagnostic: str = ""


