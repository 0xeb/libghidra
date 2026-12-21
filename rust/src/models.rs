// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

// Enums

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShutdownPolicy {
    #[default]
    Unspecified,
    Save,
    Discard,
    None,
}

#[cfg(test)]
mod shutdown_policy_tests {
    use super::ShutdownPolicy;

    #[test]
    fn default_is_unspecified() {
        assert_eq!(ShutdownPolicy::default(), ShutdownPolicy::Unspecified);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CommentKind {
    #[default]
    Unspecified,
    Eol,
    Pre,
    Post,
    Plate,
    Repeatable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DecompileLocalKind {
    #[default]
    Unspecified,
    Param,
    Local,
    Temp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DecompileTokenKind {
    #[default]
    Unspecified,
    Keyword,
    Comment,
    Type,
    Function,
    Variable,
    Const,
    Parameter,
    Global,
    Default,
    Error,
    Special,
}

// Records

#[derive(Debug, Clone, Default)]
pub struct Capability {
    pub id: String,
    pub status: String,
    pub note: String,
}

#[derive(Debug, Clone, Default)]
pub struct HealthStatus {
    pub ok: bool,
    pub service_name: String,
    pub service_version: String,
    pub host_mode: String,
    pub modification_number: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct OpenProjectRequest {
    pub project_path: String,
    pub project_name: String,
    pub create: bool,
    pub read_only: bool,
}

#[derive(Debug, Clone, Default)]
pub struct OpenProjectResponse {
    pub project_path: String,
    pub project_name: String,
    pub created: bool,
}

#[derive(Debug, Clone, Default)]
pub struct CloseProjectResponse {
    pub closed: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ProjectFile {
    pub path: String,
    pub name: String,
    pub folder_path: String,
    pub content_type: String,
    pub domain_object_class: String,
    pub is_folder: bool,
    pub is_program: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ListProjectFilesRequest {
    pub include_folders: bool,
    pub programs_only: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ListProjectFilesResponse {
    pub files: Vec<ProjectFile>,
}

#[derive(Debug, Clone, Default)]
pub struct LoaderArg {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default)]
pub struct ImportProgramRequest {
    pub source_path: String,
    pub project_folder_path: String,
    pub program_name: String,
    pub overwrite: bool,
    pub analyze: bool,
    pub language_id: String,
    pub compiler_spec_id: String,
    pub loader_class: String,
    pub loader_args: Vec<LoaderArg>,
    /// Analyzer on/off patterns applied to every loaded program before analysis: a
    /// pattern with `*` is a case-insensitive glob over the `Analyzers` toggles,
    /// anything else a substring. "on" applies after "off".
    pub analyzers_off: Vec<String>,
    pub analyzers_on: Vec<String>,
}

/// Which analyzer toggles one import pattern matched, across every loaded program.
#[derive(Debug, Clone, Default)]
pub struct AnalyzerPatternMatch {
    pub pattern: String,
    pub enabled: bool,
    pub options: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ImportProgramResponse {
    pub program_paths: Vec<String>,
    pub primary_program_path: String,
    pub analyzer_matches: Vec<AnalyzerPatternMatch>,
}

#[derive(Debug, Clone, Default)]
pub struct OpenProgramRequest {
    pub project_path: String,
    pub project_name: String,
    pub program_path: String,
    pub read_only: bool,
    pub language_id: String,
    pub compiler_spec_id: String,
    pub format: String,
    pub base_address: u64,
}

#[derive(Debug, Clone, Default)]
pub struct AddressSpaceDescriptor {
    pub name: String,
    pub kind: String,
    pub address_size_bits: u32,
    pub addressable_unit_size_bytes: u32,
    pub min_offset: u64,
    pub max_offset: u64,
    pub is_overlay: bool,
    pub physical_space_name: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct OpenProgramResponse {
    pub program_name: String,
    pub language_id: String,
    pub compiler_spec: String,
    pub image_base: u64,
    pub md5: String,
    pub sha256: String,
    pub executable_format: String,
    pub entry_point: u64,
    pub has_entry_point: bool,
    pub default_address_space: Option<AddressSpaceDescriptor>,
    pub pointer_size_bytes: Option<u32>,
    pub language_size_bits: Option<u32>,
    pub processor: Option<String>,
    pub endianness: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CloseProgramResponse {
    pub closed: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SaveProgramResponse {
    pub saved: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DiscardProgramResponse {
    pub discarded: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExpectedProgramContext {
    pub binding_id: String,
    pub modification_number: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct RevisionResponse {
    pub program_id: u64,
    pub modification_number: u64,
    pub program_path: String,
    pub file_id: String,
    pub file_version: i32,
    pub file_last_modified_time: i64,
    pub binding_id: String,
}

#[derive(Debug, Clone, Default)]
pub struct ShutdownResponse {
    pub accepted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ReadBytesResponse {
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct WriteBytesResponse {
    pub bytes_written: u32,
}

#[derive(Debug, Clone, Default)]
pub struct BytePatch {
    pub address: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct PatchBytesBatchResponse {
    pub patch_count: u32,
    pub bytes_written: u32,
}

#[derive(Debug, Clone, Default)]
pub struct MemoryBlockRecord {
    pub name: String,
    pub start_address: u64,
    pub end_address: u64,
    pub size: u64,
    pub is_read: bool,
    pub is_write: bool,
    pub is_execute: bool,
    pub is_volatile: bool,
    pub is_initialized: bool,
    pub source_name: String,
    pub comment: String,
    pub address_space: Option<AddressSpaceDescriptor>,
}

#[derive(Debug, Clone, Default)]
pub struct MemoryBlockLookup {
    pub contains_address: u64,
    pub address_space: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ListMemoryBlocksResponse {
    pub blocks: Vec<MemoryBlockRecord>,
}

/// Spec for creating a new memory block (the writable memory map). Mirrors the
/// C++ `CreateMemoryBlockSpec`; `Default` yields a readable+writable,
/// non-executable, uninitialized, non-overlay block.
#[derive(Debug, Clone)]
pub struct CreateMemoryBlockSpec {
    pub name: String,
    pub start_address: u64,
    pub size: u64,
    pub is_read: bool,
    pub is_write: bool,
    pub is_execute: bool,
    pub initialized: bool,
    pub overlay: bool,
}

impl Default for CreateMemoryBlockSpec {
    fn default() -> Self {
        Self {
            name: String::new(),
            start_address: 0,
            size: 0,
            is_read: true,
            is_write: true,
            is_execute: false,
            initialized: false,
            overlay: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CreateMemoryBlockResponse {
    pub created: bool,
    pub block: Option<MemoryBlockRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct RemoveMemoryBlockResponse {
    pub removed: bool,
}

#[derive(Debug, Clone, Default)]
pub struct MoveMemoryBlockResponse {
    pub moved: bool,
    pub block: Option<MemoryBlockRecord>,
}

/// Attributes to change on an existing memory block.
///
/// Every field is optional and `None` means "leave alone", so a caller can flip a single
/// permission without restating (and clearing) the others. `end_address` is INCLUSIVE,
/// matching [`MemoryBlockRecord`].
#[derive(Debug, Clone, Default)]
pub struct SetMemoryBlockAttributesSpec {
    pub address: u64,
    pub name: Option<String>,
    pub is_read: Option<bool>,
    pub is_write: Option<bool>,
    pub is_execute: Option<bool>,
    pub end_address: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct SetMemoryBlockAttributesResponse {
    pub updated: bool,
    pub block: Option<MemoryBlockRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct FunctionRecord {
    pub entry_address: u64,
    pub name: String,
    pub start_address: u64,
    pub end_address: u64,
    pub size: u64,
    pub namespace_name: String,
    pub prototype: String,
    pub is_thunk: bool,
    pub parameter_count: u32,
    pub no_return: Option<bool>,
    pub signature_source: Option<String>,
    /// Actual native entry space only. Absence never implies a default space.
    pub entry_address_space_name: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct GetFunctionResponse {
    pub function: Option<FunctionRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct ListFunctionsResponse {
    pub functions: Vec<FunctionRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct FunctionMutationReceipt {
    pub effect_context: ExpectedProgramContext,
    pub subject_symbol_id: u64,
    pub entry_address: u64,
    pub address_space_name: String,
}

#[derive(Debug, Clone, Default)]
pub struct RenameFunctionResponse {
    pub renamed: bool,
    pub name: String,
    pub receipt: Option<FunctionMutationReceipt>,
}

pub const SINGLE_FUNCTION_DELETION_PROFILE: &str = "programdb.delete.single.shared.p1";
pub const SINGLE_FUNCTION_DELETION_CAPABILITY: &str = "functions.delete.single.shared.v1";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QualifiedFunctionEntry {
    pub address_space_name: String,
    pub entry_address: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct DeleteFunctionDefinitionRequest {
    pub expected_context: ExpectedProgramContext,
    pub target: QualifiedFunctionEntry,
    pub expected_symbol_id: Option<u64>,
    pub preflight_profile_id: String,
}

impl Default for DeleteFunctionDefinitionRequest {
    fn default() -> Self {
        Self {
            expected_context: ExpectedProgramContext::default(),
            target: QualifiedFunctionEntry::default(),
            expected_symbol_id: None,
            preflight_profile_id: SINGLE_FUNCTION_DELETION_PROFILE.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FunctionDeletionObservation {
    #[default]
    Unobserved,
    Present,
    Absent,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FunctionDeletionCompletion {
    #[default]
    Unknown,
    NotStarted,
    Finalized,
    Pending,
    RolledBack,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FunctionDeletionOutcome {
    #[default]
    Unknown,
    RejectedBeforeMutation,
    CancelledBeforeMutation,
    Removed,
    Unconfirmed,
    RolledBack,
    PartialOrUnknown,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FunctionDeletionReason {
    #[default]
    Unknown,
    ProfileUnsupported,
    DependencyPresent,
    PreflightLimit,
    ContextMismatch,
    ExpectedIdMismatch,
    NativeFailure,
    Busy,
    InvalidRequest,
    Cancelled,
    MissingTarget,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FunctionDeletionCancellation {
    #[default]
    Unobserved,
    HonoredBeforeMutation,
    Deferred,
}

#[derive(Debug, Clone, Default)]
pub struct FunctionDeletionSubject {
    pub entry: QualifiedFunctionEntry,
    pub symbol_id: u64,
}

#[derive(Debug, Clone, Default)]
pub struct FunctionDeletionPreflight {
    pub children_examined: Option<u32>,
    pub references_counted: Option<u32>,
    pub body_records_examined: Option<u32>,
    pub tag_mappings_examined: Option<u32>,
    pub address_symbols_examined: Option<u32>,
    pub incoming_thunk_present: Option<bool>,
}

/// Historical observations. Favorable error details remain an error, not a successful receipt.
#[derive(Debug, Clone, Default)]
pub struct FunctionDeletionReport {
    pub profile_id: Option<String>,
    pub validated_context: Option<ExpectedProgramContext>,
    pub original_subject: Option<FunctionDeletionSubject>,
    pub mutation_started: Option<bool>,
    pub target_observation: FunctionDeletionObservation,
    pub observed_context: Option<ExpectedProgramContext>,
    pub observed_function_id: Option<u64>,
    pub shared_completion: FunctionDeletionCompletion,
    pub outcome: FunctionDeletionOutcome,
    pub reason: FunctionDeletionReason,
    pub preflight: Option<FunctionDeletionPreflight>,
    pub cancellation: Option<FunctionDeletionCancellation>,
}

#[derive(Debug, Clone, Default)]
pub struct CreateFunctionResponse {
    pub created: bool,
    pub function: Option<FunctionRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct BasicBlockRecord {
    pub function_entry: u64,
    pub start_address: u64,
    pub end_address: u64,
    pub in_degree: u32,
    pub out_degree: u32,
}

#[derive(Debug, Clone, Default)]
pub struct ListBasicBlocksResponse {
    pub blocks: Vec<BasicBlockRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct CFGEdgeRecord {
    pub function_entry: u64,
    pub src_block_start: u64,
    pub dst_block_start: u64,
    pub edge_kind: String,
}

#[derive(Debug, Clone, Default)]
pub struct ListCFGEdgesResponse {
    pub edges: Vec<CFGEdgeRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct SymbolRecord {
    pub symbol_id: u64,
    pub address: u64,
    pub name: String,
    pub full_name: String,
    pub r#type: String,
    pub namespace_name: String,
    pub source: String,
    pub is_primary: bool,
    pub is_external: bool,
    pub is_dynamic: bool,
    pub is_external_entry_point: bool,
    /// External symbols only: the memory address of the pointer the program
    /// reaches the symbol through (PE IAT slot, ELF GOT entry); 0 otherwise.
    pub import_slot_address: u64,
}

#[derive(Debug, Clone, Default)]
pub struct GetSymbolResponse {
    pub symbol: Option<SymbolRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct ListSymbolsResponse {
    pub symbols: Vec<SymbolRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct CreateLabelResponse {
    pub created: bool,
    pub symbol: Option<SymbolRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct RenameSymbolResponse {
    pub renamed: bool,
    pub name: String,
}

#[derive(Debug, Clone, Default)]
pub struct DeleteSymbolResponse {
    pub deleted: bool,
    pub deleted_count: u32,
}

#[derive(Debug, Clone, Default)]
pub struct XrefRecord {
    pub from_address: u64,
    pub to_address: u64,
    pub operand_index: i32,
    pub ref_type: String,
    pub is_primary: bool,
    pub source: String,
    pub symbol_id: i64,
    pub is_external: bool,
    pub is_memory: bool,
    pub is_flow: bool,
    pub from_function_address: u64,
    pub from_function_name: String,
    pub to_function_address: u64,
    pub to_function_name: String,
}

#[derive(Debug, Clone, Default)]
pub struct ListXrefsResponse {
    pub xrefs: Vec<XrefRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct StackVariableRecord {
    pub var_id: String,
    pub name: String,
    pub data_type: String,
    pub stack_offset: i64,
    pub size: u32,
    pub is_parameter: bool,
    pub first_use_offset: i32,
    pub source_type: String,
}

#[derive(Debug, Clone, Default)]
pub struct FunctionFrameRecord {
    pub function_entry: u64,
    pub frame_size: i64,
    pub local_size: i64,
    pub parameter_size: i64,
    pub parameter_offset: i64,
    pub return_address_offset: i64,
    pub grows_negative: bool,
    pub stack_pointer_register: String,
    pub stack_variables: Vec<StackVariableRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct PerfBenchmarkRecord {
    pub bench_id: String,
    pub query_family: String,
    pub dataset_profile: String,
    pub cold_ms_p50: f64,
    pub cold_ms_p95: f64,
    pub warm_ms_p50: f64,
    pub warm_ms_p95: f64,
    pub throughput_qps: f64,
    pub regression_pct: f64,
    pub status: String,
}

#[derive(Debug, Clone, Default)]
pub struct ClearPerfBenchmarksResponse {
    pub cleared: bool,
    pub removed_count: u32,
}

/// One entry of the current program's options. `type_name` is the Ghidra
/// OptionType in lower case without its `_TYPE` suffix (boolean, int, long, double,
/// float, string, enum, file, ...). ENUM values are constant names, listed in
/// `allowed_values`. Only scalar and enum options of `Analyzers` are settable.
#[derive(Debug, Clone, Default)]
pub struct ProgramOptionRecord {
    pub category: String,
    pub name: String,
    pub value: String,
    pub type_name: String,
    pub description: String,
    pub default_value: String,
    pub settable: bool,
    pub allowed_values: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SetProgramOptionResponse {
    pub applied: bool,
    pub previous_value: String,
}

/// `kind` is "undo" (position 1 = most recent), "redo" or "open" (position 0).
#[derive(Debug, Clone, Default)]
pub struct TransactionRecord {
    pub position: u32,
    pub name: String,
    pub kind: String,
    pub open_subtransactions: Vec<String>,
}

/// A background auto-analysis job; `state` is running | done | error | cancelled.
#[derive(Debug, Clone, Default)]
pub struct AnalysisJobRecord {
    pub job_id: u64,
    pub mode: String,
    pub state: String,
    pub started_unix_ms: i64,
    pub ended_unix_ms: i64,
    pub elapsed_ms: u64,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
pub struct TypeRecord {
    pub type_id: u64,
    pub name: String,
    pub path_name: String,
    pub category_path: String,
    pub display_name: String,
    pub kind: String,
    pub length: i32,
    pub is_not_yet_defined: bool,
    pub source_archive: String,
    pub universal_id: String,
}

#[derive(Debug, Clone, Default)]
pub struct GetTypeResponse {
    pub r#type: Option<TypeRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct ListTypesResponse {
    pub types: Vec<TypeRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct TypeAliasRecord {
    pub type_id: u64,
    pub path_name: String,
    pub name: String,
    pub target_type: String,
    pub declaration: String,
}

#[derive(Debug, Clone, Default)]
pub struct ListTypeAliasesResponse {
    pub aliases: Vec<TypeAliasRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct TypeUnionRecord {
    pub type_id: u64,
    pub path_name: String,
    pub name: String,
    pub size: u64,
    pub declaration: String,
}

#[derive(Debug, Clone, Default)]
pub struct ListTypeUnionsResponse {
    pub unions: Vec<TypeUnionRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct TypeEnumRecord {
    pub type_id: u64,
    pub path_name: String,
    pub name: String,
    pub width: u64,
    pub is_signed: bool,
    pub declaration: String,
}

#[derive(Debug, Clone, Default)]
pub struct ListTypeEnumsResponse {
    pub enums: Vec<TypeEnumRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct TypeEnumMemberRecord {
    pub type_id: u64,
    pub type_path_name: String,
    pub type_name: String,
    pub ordinal: u64,
    pub name: String,
    pub value: i64,
}

#[derive(Debug, Clone, Default)]
pub struct ListTypeEnumMembersResponse {
    pub members: Vec<TypeEnumMemberRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct TypeMemberRecord {
    pub parent_type_id: u64,
    pub parent_type_path_name: String,
    pub parent_type_name: String,
    pub ordinal: u64,
    pub name: String,
    pub member_type: String,
    pub offset: i64,
    pub size: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ListTypeMembersResponse {
    pub members: Vec<TypeMemberRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct ParameterRecord {
    pub ordinal: i32,
    pub name: String,
    pub data_type: String,
    pub formal_data_type: String,
    pub is_auto_parameter: bool,
    pub is_forced_indirect: bool,
}

#[derive(Debug, Clone, Default)]
pub struct FunctionSignatureRecord {
    pub function_entry_address: u64,
    pub function_name: String,
    pub prototype: String,
    pub return_type: String,
    pub has_var_args: bool,
    pub calling_convention: String,
    pub parameters: Vec<ParameterRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct GetFunctionSignatureResponse {
    pub signature: Option<FunctionSignatureRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct ListFunctionSignaturesResponse {
    pub signatures: Vec<FunctionSignatureRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct SetFunctionSignatureResponse {
    pub updated: bool,
    pub function_name: String,
    pub prototype: String,
}

#[derive(Debug, Clone, Default)]
pub struct RenameFunctionParameterResponse {
    pub updated: bool,
    pub name: String,
}

#[derive(Debug, Clone, Default)]
pub struct SetFunctionParameterTypeResponse {
    pub updated: bool,
    pub data_type: String,
}

#[derive(Debug, Clone, Default)]
pub struct RenameFunctionLocalResponse {
    pub updated: bool,
    pub local_id: String,
    pub name: String,
}

#[derive(Debug, Clone, Default)]
pub struct SetFunctionLocalTypeResponse {
    pub updated: bool,
    pub local_id: String,
    pub data_type: String,
}

#[derive(Debug, Clone, Default)]
pub struct ApplyDataTypeResponse {
    pub updated: bool,
    pub data_type: String,
}

#[derive(Debug, Clone, Default)]
pub struct CreateTypeResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DeleteTypeResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RenameTypeResponse {
    pub updated: bool,
    pub name: String,
}

#[derive(Debug, Clone, Default)]
pub struct CreateTypeAliasResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DeleteTypeAliasResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SetTypeAliasTargetResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct CreateTypeEnumResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DeleteTypeEnumResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct AddTypeEnumMemberResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DeleteTypeEnumMemberResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RenameTypeEnumMemberResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SetTypeEnumMemberValueResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct AddTypeMemberResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DeleteTypeMemberResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RenameTypeMemberResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SetTypeMemberTypeResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SetTypeMemberCommentResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SetTypeEnumMemberCommentResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DecompileLocalRecord {
    pub local_id: String,
    pub kind: DecompileLocalKind,
    pub name: String,
    pub data_type: String,
    pub storage: String,
    pub ordinal: i32,
}

#[derive(Debug, Clone, Default)]
pub struct DecompileTokenRecord {
    pub text: String,
    pub kind: DecompileTokenKind,
    pub line_number: i32,
    pub column_offset: i32,
    pub var_name: String,
    pub var_type: String,
    pub var_storage: String,
}

#[derive(Debug, Clone, Default)]
pub struct DecompilationRecord {
    pub function_entry_address: u64,
    pub function_name: String,
    pub prototype: String,
    pub pseudocode: String,
    pub completed: bool,
    pub is_fallback: bool,
    pub error_message: String,
    pub locals: Vec<DecompileLocalRecord>,
    pub tokens: Vec<DecompileTokenRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct GetDecompilationResponse {
    pub decompilation: Option<DecompilationRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct ListDecompilationsResponse {
    pub decompilations: Vec<DecompilationRecord>,
}

/// A single P-code varnode (operand). `kind` is the canonical operand kind:
/// `reg` / `imm` / `mem` / `result` / `var`.
#[derive(Debug, Clone, Default)]
pub struct VarnodeRecord {
    pub space: String,
    pub offset: u64,
    pub size: u32,
    pub kind: String,
}

/// A single high P-code (SSA) op. `op` is the canonical P-code mnemonic
/// (COPY, INT_ADD, LOAD, CALL, MULTIEQUAL, ...). `has_address` distinguishes a
/// real address zero from an op with no source address. `has_output` is false
/// when the op defines no varnode (RETURN, STORE, ...), in which case `output`
/// is default.
#[derive(Debug, Clone, Default)]
pub struct PcodeOpRecord {
    pub seq: u64,
    pub op: String,
    pub addr: u64,
    pub has_address: bool,
    pub has_output: bool,
    pub output: VarnodeRecord,
    pub inputs: Vec<VarnodeRecord>,
}

/// P-code maturity rung: `High` (refined SSA, `getPcodeOps`) or `Raw`
/// (per-instruction, non-SSA, `getPcode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PcodeMaturity {
    #[default]
    High,
    Raw,
}

/// A function's P-code op stream (the Ghidra leg of the cross-tool low-IR).
#[derive(Debug, Clone, Default)]
pub struct PcodeRecord {
    pub function_entry_address: u64,
    pub ops: Vec<PcodeOpRecord>,
    pub completed: bool,
    pub error_message: String,
    /// The rung actually produced (echoed by the host).
    pub maturity: PcodeMaturity,
}

#[derive(Debug, Clone, Default)]
pub struct GetPcodeResponse {
    pub pcode: Option<PcodeRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct SwitchCaseRecord {
    pub value: i64,
    pub target_address: u64,
}

#[derive(Debug, Clone, Default)]
pub struct SwitchTableRecord {
    pub function_entry: u64,
    pub switch_address: u64,
    pub case_count: u32,
    pub cases: Vec<SwitchCaseRecord>,
    pub default_address: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ListSwitchTablesResponse {
    pub switch_tables: Vec<SwitchTableRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct DominatorRecord {
    pub function_entry: u64,
    pub block_address: u64,
    pub idom_address: u64,
    pub depth: u32,
    pub is_entry: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ListDominatorsResponse {
    pub dominators: Vec<DominatorRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct PostDominatorRecord {
    pub function_entry: u64,
    pub block_address: u64,
    pub ipdom_address: u64,
    pub depth: u32,
    pub is_exit: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ListPostDominatorsResponse {
    pub post_dominators: Vec<PostDominatorRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct LoopRecord {
    pub function_entry: u64,
    pub header_address: u64,
    pub back_edge_source: u64,
    pub loop_kind: String,
    pub block_count: u32,
    pub depth: u32,
}

#[derive(Debug, Clone, Default)]
pub struct ListLoopsResponse {
    pub loops: Vec<LoopRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct InstructionRecord {
    pub address: u64,
    pub mnemonic: String,
    pub operand_text: String,
    pub disassembly: String,
    pub length: u32,
}

#[derive(Debug, Clone, Default)]
pub struct GetInstructionResponse {
    pub instruction: Option<InstructionRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct ListInstructionsResponse {
    pub instructions: Vec<InstructionRecord>,
}

/// One decoded operand of an instruction (the operand leg of the low-IR).
#[derive(Debug, Clone, Default)]
pub struct InstructionOperandRecord {
    pub address: u64,
    pub operand_index: u32,
    pub text: String,
    pub type_name: String,
    pub ref_type: String,
}

#[derive(Debug, Clone, Default)]
pub struct ListInstructionOperandsResponse {
    pub operands: Vec<InstructionOperandRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct CommentRecord {
    pub address: u64,
    pub kind: CommentKind,
    pub text: String,
}

#[derive(Debug, Clone, Default)]
pub struct GetCommentsResponse {
    pub comments: Vec<CommentRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct SetCommentResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DeleteCommentResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RenameDataItemResponse {
    pub updated: bool,
    pub name: String,
}

#[derive(Debug, Clone, Default)]
pub struct DeleteDataItemResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DataItemRecord {
    pub address: u64,
    pub end_address: u64,
    pub name: String,
    pub data_type: String,
    pub size: u64,
    pub value_repr: String,
}

#[derive(Debug, Clone, Default)]
pub struct ListDataItemsResponse {
    pub data_items: Vec<DataItemRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct BookmarkRecord {
    pub address: u64,
    pub r#type: String,
    pub category: String,
    pub comment: String,
}

#[derive(Debug, Clone, Default)]
pub struct ListBookmarksResponse {
    pub bookmarks: Vec<BookmarkRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct AddBookmarkResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DeleteBookmarkResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct BreakpointRecord {
    pub address: u64,
    pub enabled: bool,
    pub kind: String,
    pub size: u64,
    pub condition: String,
    pub group: String,
}

#[derive(Debug, Clone, Default)]
pub struct ListBreakpointsResponse {
    pub breakpoints: Vec<BreakpointRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct AddBreakpointResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SetBreakpointEnabledResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SetBreakpointKindResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SetBreakpointSizeResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SetBreakpointConditionResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SetBreakpointGroupResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DeleteBreakpointResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DefinedStringRecord {
    pub address: u64,
    pub value: String,
    pub length: u32,
    pub data_type: String,
    pub encoding: String,
}

#[derive(Debug, Clone, Default)]
pub struct ListDefinedStringsResponse {
    pub strings: Vec<DefinedStringRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct FunctionTagRecord {
    pub name: String,
    pub comment: String,
}

#[derive(Debug, Clone, Default)]
pub struct ListFunctionTagsResponse {
    pub tags: Vec<FunctionTagRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct CreateFunctionTagResponse {
    pub created: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DeleteFunctionTagResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct FunctionTagMappingRecord {
    pub function_entry: u64,
    pub tag_name: String,
}

#[derive(Debug, Clone, Default)]
pub struct ListFunctionTagMappingsResponse {
    pub mappings: Vec<FunctionTagMappingRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct TagFunctionResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct UntagFunctionResponse {
    pub updated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ParseDeclarationsResponse {
    pub types_created: i32,
    pub type_names: Vec<String>,
    pub errors: Vec<String>,
}

// Qualified scalar observations and originating annotation outcomes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FunctionFactsGroup {
    #[default]
    Unknown,
    Annotations,
    AbiScalars,
    FrameExtents,
    SignatureStorage,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FunctionFactsCoverage {
    #[default]
    Unknown,
    NotRequested,
    Complete,
    UnavailableProfile,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FunctionPurgeState {
    #[default]
    Unknown,
    Known,
    Invalid,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NoReturnObservation {
    #[default]
    Unobserved,
    Present,
    Absent,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NoReturnPostcondition {
    #[default]
    Unobserved,
    Satisfied,
    Mismatched,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NoReturnCompletion {
    #[default]
    Unknown,
    NotEntered,
    PendingShared,
    FinalizedShared,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NoReturnOutcome {
    #[default]
    Unknown,
    UnchangedObserved,
    ChangedFinalized,
    RejectedBeforeMutation,
    CancelledBeforeDecision,
    Unconfirmed,
    PartialOrUnknown,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FunctionAnnotationReason {
    #[default]
    Unknown,
    InvalidRequest,
    ProfileUnsupported,
    UnmappedTarget,
    MissingExactTarget,
    ContextMismatch,
    IdMismatch,
    ExpectedValueMismatch,
    OutgoingThunk,
    IncomingDependency,
    CoverageUnavailable,
    LimitExceeded,
    Busy,
    InconsistentState,
    Cancelled,
    NativeFailure,
    PostconditionFailed,
    CompletionUnconfirmed,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NoReturnCancellation {
    #[default]
    Unknown,
    NotObservedAtDecision,
    HonoredBeforeDecision,
    DeferredAfterDecision,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FunctionAnnotationAnalysis {
    #[default]
    Unknown,
    NotAwaited,
}
pub const FUNCTION_FACTS_PROFILE: &str = "programdb.function.scalar.p1";
pub const FUNCTION_NO_RETURN_PROFILE: &str = "programdb.function.no_return.shared.p1";
pub const FUNCTION_FACTS_CAPABILITY: &str = "functions.facts.scalar.v1";
pub const FUNCTION_NO_RETURN_CAPABILITY: &str = "functions.no_return.guarded.shared.v1";
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FunctionAnnotationSubject {
    pub entry: Option<QualifiedFunctionEntry>,
    pub symbol_id: Option<u64>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FunctionAnnotationFacts {
    pub no_return: Option<bool>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FunctionAbiScalars {
    pub raw_stack_purge: Option<i32>,
    pub native_is_valid: Option<bool>,
    pub purge_state: FunctionPurgeState,
    pub custom_variable_storage: Option<bool>,
    pub var_args: Option<bool>,
    pub calling_convention_name: Option<String>,
    pub signature_source: Option<String>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FunctionGroupFacts {
    pub group: FunctionFactsGroup,
    pub coverage: FunctionFactsCoverage,
    pub annotations: Option<FunctionAnnotationFacts>,
    pub abi_scalars: Option<FunctionAbiScalars>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FunctionFactsReport {
    pub profile_id: Option<String>,
    pub validated_context: Option<ExpectedProgramContext>,
    pub subject: Option<FunctionAnnotationSubject>,
    pub effective_owner: Option<FunctionAnnotationSubject>,
    pub observed_context: Option<ExpectedProgramContext>,
    pub groups: Vec<FunctionGroupFacts>,
    pub reason: FunctionAnnotationReason,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NoReturnChecks {
    pub identity_profile: FunctionFactsCoverage,
    pub dependency_admission: FunctionFactsCoverage,
    pub prior_annotation: FunctionFactsCoverage,
    pub postcondition: FunctionFactsCoverage,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NoReturnMutationReport {
    pub profile_id: Option<String>,
    pub validated_context: Option<ExpectedProgramContext>,
    pub subject: Option<FunctionAnnotationSubject>,
    pub effective_owner: Option<FunctionAnnotationSubject>,
    pub before_no_return: Option<bool>,
    pub mutation_started: Option<bool>,
    pub observation: NoReturnObservation,
    pub observed_context: Option<ExpectedProgramContext>,
    pub observed_function_id: Option<u64>,
    pub observed_no_return: Option<bool>,
    pub postcondition: NoReturnPostcondition,
    pub checks: Option<NoReturnChecks>,
    pub completion: NoReturnCompletion,
    pub outcome: NoReturnOutcome,
    pub reason: FunctionAnnotationReason,
    pub cancellation: NoReturnCancellation,
    pub analysis: FunctionAnnotationAnalysis,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetFunctionFactsRequest {
    pub expected_context: ExpectedProgramContext,
    pub target: QualifiedFunctionEntry,
    pub expected_symbol_id: Option<u64>,
    pub profile_id: String,
    pub groups: Vec<FunctionFactsGroup>,
    pub required_groups: Vec<FunctionFactsGroup>,
}
impl Default for GetFunctionFactsRequest {
    fn default() -> Self {
        Self {
            expected_context: Default::default(),
            target: Default::default(),
            expected_symbol_id: Default::default(),
            profile_id: FUNCTION_FACTS_PROFILE.into(),
            groups: Default::default(),
            required_groups: Default::default(),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetFunctionNoReturnRequest {
    pub expected_context: ExpectedProgramContext,
    pub target: QualifiedFunctionEntry,
    pub expected_symbol_id: Option<u64>,
    pub profile_id: String,
    pub desired_no_return: Option<bool>,
    pub expected_no_return: Option<bool>,
}
impl Default for SetFunctionNoReturnRequest {
    fn default() -> Self {
        Self {
            expected_context: Default::default(),
            target: Default::default(),
            expected_symbol_id: Default::default(),
            profile_id: FUNCTION_NO_RETURN_PROFILE.into(),
            desired_no_return: Default::default(),
            expected_no_return: Default::default(),
        }
    }
}

// Dynamic Java execution and host JVM sessions.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum JavaValue {
    #[default]
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Double(f64),
    String(String),
    Bytes(Vec<u8>),
    List(Vec<JavaValue>),
    Object(std::collections::BTreeMap<String, JavaValue>),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JavaSnippet {
    pub source: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JavaSourceFile {
    pub name: String,
    pub source: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JavaScriptSource {
    pub entry_class: String,
    pub files: Vec<JavaSourceFile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JavaExecutionInput {
    Snippet(JavaSnippet),
    Script(JavaScriptSource),
}

impl Default for JavaExecutionInput {
    fn default() -> Self {
        Self::Snippet(JavaSnippet::default())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum JavaTransactionMode {
    Unspecified = 0,
    #[default]
    Commit = 1,
    Preview = 2,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct JavaExecutionRequest {
    pub input: JavaExecutionInput,
    pub session_id: String,
    pub arguments: std::collections::BTreeMap<String, JavaValue>,
    pub script_args: Vec<String>,
    pub transaction_mode: JavaTransactionMode,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JavaDiagnostic {
    pub source_name: String,
    pub severity: String,
    pub message: String,
    pub line: i64,
    pub column: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JavaException {
    pub r#type: String,
    pub message: String,
    pub stack_trace: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct JavaExecutionReport {
    pub result: Option<JavaValue>,
    pub stdout_text: String,
    pub stderr_text: String,
    pub diagnostics: Vec<JavaDiagnostic>,
    pub exception: Option<JavaException>,
    pub phase: String,
    pub transaction: String,
    pub elapsed_ms: u64,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JavaSessionInfo {
    pub session_id: String,
    pub program_id: u64,
    pub created_unix_ms: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CloseJavaSessionResponse {
    pub closed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UiViewInfo {
    pub name: String,
    pub title: String,
    pub sub_title: String,
    pub owner: String,
    pub category: String,
    pub is_address: bool,
    pub is_decompiler: bool,
    pub is_chooser_like: bool,
    pub visible: bool,
    pub is_focused: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UiFunctionRef {
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UiBlockRef {
    pub name: String,
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UiDecompilerContext {
    pub line_number: i32,
    pub char_pos: i32,
    pub token_text: String,
    pub selected_text: String,
    pub highlighted_text: String,
    pub has_function_entry: bool,
    pub function_entry: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UiCodeContext {
    pub has_address: bool,
    pub addr: u64,
    pub address_space: String,
    pub location_kind: String,
    pub source: String,
    pub function: Option<UiFunctionRef>,
    pub block: Option<UiBlockRef>,
    pub decompiler: Option<UiDecompilerContext>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UiRange {
    pub has_range: bool,
    pub start: u64,
    pub end: u64,
    pub range_count: u64,
    pub byte_count: u64,
    pub preview_lines: Vec<String>,
    pub text: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UiProgramContext {
    pub project_path: String,
    pub project_name: String,
    pub program_path: String,
    pub program_name: String,
    pub sha256: String,
    pub has_image_base: bool,
    pub image_base: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UiContextResponse {
    pub available: bool,
    pub source: String,
    pub timestamp_ms: i64,
    pub sequence: u64,
    pub error: String,
    pub focused_view: Option<UiViewInfo>,
    pub open_views: Vec<UiViewInfo>,
    pub code_context: UiCodeContext,
    pub selection: UiRange,
    pub highlight: UiRange,
    pub program: Option<UiProgramContext>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NavigateUiRequest {
    pub target_kind: String,
    pub has_addr: bool,
    pub addr: u64,
    pub address_space: String,
    pub name: String,
    pub view: String,
    pub bring_to_front: bool,
    pub has_selection: bool,
    pub selection_start: u64,
    pub selection_end: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NavigateUiResponse {
    pub navigated: bool,
    pub resolved_view: String,
    pub has_addr: bool,
    pub resolved_addr: u64,
    pub diagnostic: String,
}

