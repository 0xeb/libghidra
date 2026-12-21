// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#pragma once

#include <memory>

#include "libghidra/analysis.hpp"
#include "libghidra/java.hpp"
#include "libghidra/decompiler.hpp"
#include "libghidra/functions.hpp"
#include "libghidra/health.hpp"
#include "libghidra/listing.hpp"
#include "libghidra/memory.hpp"
#include "libghidra/session.hpp"
#include "libghidra/symbols.hpp"
#include "libghidra/types.hpp"
#include "libghidra/ui.hpp"
#include "libghidra/xrefs.hpp"

namespace libghidra::client {

/// Composite interface unifying all service interfaces behind a single pointer.
///
/// Every pure virtual inherits a default `not_supported` stub so that backends
/// only need to override the subset they actually implement.  HttpClient
/// overrides everything; LocalClient overrides its supported subset.
class IClient : public IHealthClient,
                public ISessionClient,
                public IMemoryClient,
                public IFunctionsClient,
                public ISymbolsClient,
                public IXrefsClient,
                public ITypesClient,
                public IDecompilerClient,
                public IListingClient,
                public IAnalysisClient,
                public IJavaClient,
                public IUiClient {
 public:
  ~IClient() override = default;

  // -- IHealthClient defaults ------------------------------------------------

  StatusOr<HealthStatus> GetStatus() override {
    return StatusOr<HealthStatus>::FromError(error_codes::kNotSupported,
                                             "not implemented by this backend");
  }
  StatusOr<std::vector<Capability>> GetCapabilities() override {
    return StatusOr<std::vector<Capability>>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }

  // -- ISessionClient defaults -----------------------------------------------

  StatusOr<OpenProjectResponse> OpenProject(const OpenProjectRequest&) override {
    return StatusOr<OpenProjectResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<CloseProjectResponse> CloseProject(ShutdownPolicy) override {
    return StatusOr<CloseProjectResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListProjectFilesResponse> ListProjectFiles(
      const ListProjectFilesRequest&) override {
    return StatusOr<ListProjectFilesResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ImportProgramResponse> ImportProgram(const ImportProgramRequest&) override {
    return StatusOr<ImportProgramResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<OpenProgramResponse> OpenProgram(const OpenProgramRequest&) override {
    return StatusOr<OpenProgramResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<CloseProgramResponse> CloseProgram(ShutdownPolicy) override {
    return StatusOr<CloseProgramResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<SaveProgramResponse> SaveProgram() override {
    return StatusOr<SaveProgramResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<DiscardProgramResponse> DiscardProgram() override {
    return StatusOr<DiscardProgramResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<RevisionResponse> GetRevision() override {
    return StatusOr<RevisionResponse>::FromError(error_codes::kNotSupported,
                                                 "not implemented by this backend");
  }
  StatusOr<ShutdownResponse> Shutdown(ShutdownPolicy) override {
    return StatusOr<ShutdownResponse>::FromError(error_codes::kNotSupported,
                                                 "not implemented by this backend");
  }
  StatusOr<AddPerfBenchmarkResponse> AddPerfBenchmark(
      const PerfBenchmarkRecord&) override {
    return StatusOr<AddPerfBenchmarkResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListPerfBenchmarksResponse> ListPerfBenchmarks() override {
    return StatusOr<ListPerfBenchmarksResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ClearPerfBenchmarksResponse> ClearPerfBenchmarks() override {
    return StatusOr<ClearPerfBenchmarksResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<DeletePerfBenchmarkResponse> DeletePerfBenchmark(
      const std::string&) override {
    return StatusOr<DeletePerfBenchmarkResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListProgramOptionsResponse> ListProgramOptions(const std::string&,
                                                          const std::string&) override {
    return StatusOr<ListProgramOptionsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<SetProgramOptionResponse> SetProgramOption(const std::string&,
                                                      const std::string&,
                                                      const std::string&) override {
    return StatusOr<SetProgramOptionResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListTransactionsResponse> ListTransactions() override {
    return StatusOr<ListTransactionsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }

  // -- IJavaClient defaults ---------------------------------------------------
  StatusOr<JavaSessionInfo> CreateJavaSession() override {
    return StatusOr<JavaSessionInfo>::FromError(error_codes::kNotSupported,
        "not implemented by this backend");
  }
  StatusOr<std::vector<JavaSessionInfo>> ListJavaSessions() override {
    return StatusOr<std::vector<JavaSessionInfo>>::FromError(error_codes::kNotSupported,
        "not implemented by this backend");
  }
  StatusOr<JavaSessionInfo> ResetJavaSession(const std::string&) override {
    return StatusOr<JavaSessionInfo>::FromError(error_codes::kNotSupported,
        "not implemented by this backend");
  }
  StatusOr<CloseJavaSessionResponse> CloseJavaSession(const std::string&) override {
    return StatusOr<CloseJavaSessionResponse>::FromError(error_codes::kNotSupported,
        "not implemented by this backend");
  }
  StatusOr<JavaExecutionReport> ExecuteJava(const JavaExecutionRequest&) override {
    return StatusOr<JavaExecutionReport>::FromError(error_codes::kNotSupported,
        "not implemented by this backend");
  }

  // -- IAnalysisClient defaults ----------------------------------------------

  StatusOr<StartAnalysisResponse> StartAnalysis(const std::string&) override {
    return StatusOr<StartAnalysisResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListAnalysisJobsResponse> ListAnalysisJobs() override {
    return StatusOr<ListAnalysisJobsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<CancelAnalysisResponse> CancelAnalysis(std::uint64_t) override {
    return StatusOr<CancelAnalysisResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }

  // -- IMemoryClient defaults ------------------------------------------------

  StatusOr<ReadBytesResponse> ReadBytes(std::uint64_t, std::uint32_t) override {
    return StatusOr<ReadBytesResponse>::FromError(error_codes::kNotSupported,
                                                  "not implemented by this backend");
  }
  StatusOr<WriteBytesResponse> WriteBytes(std::uint64_t,
                                          const std::vector<std::uint8_t>&) override {
    return StatusOr<WriteBytesResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<PatchBytesBatchResponse> PatchBytesBatch(
      const std::vector<BytePatch>&) override {
    return StatusOr<PatchBytesBatchResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListMemoryBlocksResponse> ListMemoryBlocks(int, int, std::optional<MemoryBlockLookup> = std::nullopt) override {
    return StatusOr<ListMemoryBlocksResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<CreateMemoryBlockResponse> CreateMemoryBlock(
      const CreateMemoryBlockSpec&) override {
    return StatusOr<CreateMemoryBlockResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<RemoveMemoryBlockResponse> RemoveMemoryBlock(std::uint64_t) override {
    return StatusOr<RemoveMemoryBlockResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<MoveMemoryBlockResponse> MoveMemoryBlock(std::uint64_t,
                                                    std::uint64_t) override {
    return StatusOr<MoveMemoryBlockResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<SetMemoryBlockAttributesResponse> SetMemoryBlockAttributes(
      const SetMemoryBlockAttributesSpec&) override {
    return StatusOr<SetMemoryBlockAttributesResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }

  // -- IFunctionsClient defaults ---------------------------------------------

  StatusOr<GetFunctionResponse> GetFunction(std::uint64_t) override {
    return StatusOr<GetFunctionResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListFunctionsResponse> ListFunctions(std::uint64_t, std::uint64_t, int,
                                                int) override {
    return StatusOr<ListFunctionsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListFunctionsResponse> ListLeafFunctions(std::uint64_t, std::uint64_t, int,
                                                    int) override {
    return StatusOr<ListFunctionsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<CreateFunctionResponse> CreateFunction(
      std::uint64_t, const std::optional<std::string>&) override {
    return StatusOr<CreateFunctionResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<RenameFunctionResponse> RenameFunction(std::uint64_t,
                                                  const std::string&,
      const std::optional<ExpectedProgramContext>& = std::nullopt) override {
    return StatusOr<RenameFunctionResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<FunctionFactsReport> GetFunctionFacts(const GetFunctionFactsRequest&) override {
    return StatusOr<FunctionFactsReport>::FromError(error_codes::kNotSupported, "qualified annotation profile unsupported by this backend");
  }
  StatusOr<NoReturnMutationReport> SetFunctionNoReturn(const SetFunctionNoReturnRequest&) override {
    return StatusOr<NoReturnMutationReport>::FromError(error_codes::kNotSupported, "qualified annotation profile unsupported by this backend");
  }
  StatusOr<FunctionDeletionReport> DeleteFunctionDefinition(
      const DeleteFunctionDefinitionRequest&) override {
    return StatusOr<FunctionDeletionReport>::FromError(
        error_codes::kNotSupported, "guarded definition deletion is not supported by this backend");
  }
  StatusOr<ListBasicBlocksResponse> ListBasicBlocks(std::uint64_t, std::uint64_t, int,
                                                    int) override {
    return StatusOr<ListBasicBlocksResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListCFGEdgesResponse> ListCFGEdges(std::uint64_t, std::uint64_t, int,
                                              int) override {
    return StatusOr<ListCFGEdgesResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListSwitchTablesResponse> ListSwitchTables(std::uint64_t, std::uint64_t,
                                                      int, int) override {
    return StatusOr<ListSwitchTablesResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListDominatorsResponse> ListDominators(std::uint64_t, std::uint64_t,
                                                  int, int) override {
    return StatusOr<ListDominatorsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListPostDominatorsResponse> ListPostDominators(std::uint64_t, std::uint64_t,
                                                          int, int) override {
    return StatusOr<ListPostDominatorsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListLoopsResponse> ListLoops(std::uint64_t, std::uint64_t,
                                        int, int) override {
    return StatusOr<ListLoopsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListFunctionFramesResponse> ListFunctionFrames(std::uint64_t, std::uint64_t,
                                                          int, int) override {
    return StatusOr<ListFunctionFramesResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }

  StatusOr<ListFunctionTagsResponse> ListFunctionTags() override {
    return StatusOr<ListFunctionTagsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<CreateFunctionTagResponse> CreateFunctionTag(const std::string&,
                                                        const std::string&) override {
    return StatusOr<CreateFunctionTagResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<DeleteFunctionTagResponse> DeleteFunctionTag(const std::string&) override {
    return StatusOr<DeleteFunctionTagResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListFunctionTagMappingsResponse> ListFunctionTagMappings(
      std::uint64_t) override {
    return StatusOr<ListFunctionTagMappingsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<TagFunctionResponse> TagFunction(std::uint64_t, const std::string&) override {
    return StatusOr<TagFunctionResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<UntagFunctionResponse> UntagFunction(std::uint64_t,
                                                const std::string&) override {
    return StatusOr<UntagFunctionResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }

  // -- ISymbolsClient defaults -----------------------------------------------

  StatusOr<GetSymbolResponse> GetSymbol(std::uint64_t) override {
    return StatusOr<GetSymbolResponse>::FromError(error_codes::kNotSupported,
                                                  "not implemented by this backend");
  }
  StatusOr<ListSymbolsResponse> ListSymbols(std::uint64_t, std::uint64_t, int,
                                            int) override {
    return StatusOr<ListSymbolsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<CreateLabelResponse> CreateLabel(std::uint64_t,
                                            const std::string&) override {
    return StatusOr<CreateLabelResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<RenameSymbolResponse> RenameSymbol(
      std::uint64_t, const std::string&,
      const std::optional<std::string>& = std::nullopt) override {
    return StatusOr<RenameSymbolResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<DeleteSymbolResponse> DeleteSymbol(std::uint64_t,
                                              const std::string&) override {
    return StatusOr<DeleteSymbolResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }

  // -- IXrefsClient defaults -------------------------------------------------

  StatusOr<ListXrefsResponse> ListXrefs(std::uint64_t, std::uint64_t, int,
                                        int) override {
    return StatusOr<ListXrefsResponse>::FromError(error_codes::kNotSupported,
                                                  "not implemented by this backend");
  }

  // -- ITypesClient defaults -------------------------------------------------

  StatusOr<GetTypeResponse> GetType(const std::string&) override {
    return StatusOr<GetTypeResponse>::FromError(error_codes::kNotSupported,
                                                "not implemented by this backend");
  }
  StatusOr<ListTypesResponse> ListTypes(const std::string&, int, int) override {
    return StatusOr<ListTypesResponse>::FromError(error_codes::kNotSupported,
                                                  "not implemented by this backend");
  }
  StatusOr<ListTypeAliasesResponse> ListTypeAliases(const std::string&, int,
                                                    int) override {
    return StatusOr<ListTypeAliasesResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListTypeUnionsResponse> ListTypeUnions(const std::string&, int,
                                                  int) override {
    return StatusOr<ListTypeUnionsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListTypeEnumsResponse> ListTypeEnums(const std::string&, int,
                                                int) override {
    return StatusOr<ListTypeEnumsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListTypeEnumMembersResponse> ListTypeEnumMembers(const std::string&, int,
                                                            int) override {
    return StatusOr<ListTypeEnumMembersResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListTypeMembersResponse> ListTypeMembers(const std::string&, int,
                                                    int) override {
    return StatusOr<ListTypeMembersResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<GetFunctionSignatureResponse> GetFunctionSignature(std::uint64_t) override {
    return StatusOr<GetFunctionSignatureResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListFunctionSignaturesResponse> ListFunctionSignatures(
      std::uint64_t, std::uint64_t, int, int) override {
    return StatusOr<ListFunctionSignaturesResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<SetFunctionSignatureResponse> SetFunctionSignature(
      std::uint64_t, const std::string&) override {
    return StatusOr<SetFunctionSignatureResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<RenameFunctionParameterResponse> RenameFunctionParameter(
      std::uint64_t, int, const std::string&) override {
    return StatusOr<RenameFunctionParameterResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<SetFunctionParameterTypeResponse> SetFunctionParameterType(
      std::uint64_t, int, const std::string&) override {
    return StatusOr<SetFunctionParameterTypeResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<RenameFunctionLocalResponse> RenameFunctionLocal(
      std::uint64_t, const std::string&, const std::string&) override {
    return StatusOr<RenameFunctionLocalResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<SetFunctionLocalTypeResponse> SetFunctionLocalType(
      std::uint64_t, const std::string&, const std::string&) override {
    return StatusOr<SetFunctionLocalTypeResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ApplyDataTypeResponse> ApplyDataType(std::uint64_t,
                                                const std::string&) override {
    return StatusOr<ApplyDataTypeResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<CreateTypeResponse> CreateType(const std::string&, const std::string&,
                                          std::uint64_t) override {
    return StatusOr<CreateTypeResponse>::FromError(error_codes::kNotSupported,
                                                   "not implemented by this backend");
  }
  StatusOr<DeleteTypeResponse> DeleteType(const std::string&) override {
    return StatusOr<DeleteTypeResponse>::FromError(error_codes::kNotSupported,
                                                   "not implemented by this backend");
  }
  StatusOr<RenameTypeResponse> RenameType(const std::string&,
                                          const std::string&) override {
    return StatusOr<RenameTypeResponse>::FromError(error_codes::kNotSupported,
                                                   "not implemented by this backend");
  }
  StatusOr<CreateTypeAliasResponse> CreateTypeAlias(const std::string&,
                                                    const std::string&) override {
    return StatusOr<CreateTypeAliasResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<DeleteTypeAliasResponse> DeleteTypeAlias(const std::string&) override {
    return StatusOr<DeleteTypeAliasResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<SetTypeAliasTargetResponse> SetTypeAliasTarget(const std::string&,
                                                          const std::string&) override {
    return StatusOr<SetTypeAliasTargetResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<CreateTypeEnumResponse> CreateTypeEnum(const std::string&, std::uint64_t,
                                                  bool) override {
    return StatusOr<CreateTypeEnumResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<DeleteTypeEnumResponse> DeleteTypeEnum(const std::string&) override {
    return StatusOr<DeleteTypeEnumResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<AddTypeEnumMemberResponse> AddTypeEnumMember(const std::string&,
                                                        const std::string&,
                                                        std::int64_t) override {
    return StatusOr<AddTypeEnumMemberResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<DeleteTypeEnumMemberResponse> DeleteTypeEnumMember(const std::string&,
                                                              std::uint64_t) override {
    return StatusOr<DeleteTypeEnumMemberResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<RenameTypeEnumMemberResponse> RenameTypeEnumMember(
      const std::string&, std::uint64_t, const std::string&) override {
    return StatusOr<RenameTypeEnumMemberResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<SetTypeEnumMemberValueResponse> SetTypeEnumMemberValue(
      const std::string&, std::uint64_t, std::int64_t) override {
    return StatusOr<SetTypeEnumMemberValueResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<AddTypeMemberResponse> AddTypeMember(const std::string&, const std::string&,
                                                const std::string&,
                                                std::uint64_t) override {
    return StatusOr<AddTypeMemberResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<DeleteTypeMemberResponse> DeleteTypeMember(const std::string&,
                                                      std::uint64_t) override {
    return StatusOr<DeleteTypeMemberResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<RenameTypeMemberResponse> RenameTypeMember(const std::string&, std::uint64_t,
                                                      const std::string&) override {
    return StatusOr<RenameTypeMemberResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<SetTypeMemberTypeResponse> SetTypeMemberType(const std::string&,
                                                        std::uint64_t,
                                                        const std::string&) override {
    return StatusOr<SetTypeMemberTypeResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<SetTypeMemberCommentResponse> SetTypeMemberComment(const std::string&,
                                                               std::uint64_t,
                                                               const std::string&) override {
    return StatusOr<SetTypeMemberCommentResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<SetTypeEnumMemberCommentResponse> SetTypeEnumMemberComment(
      const std::string&, std::uint64_t, const std::string&) override {
    return StatusOr<SetTypeEnumMemberCommentResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ParseDeclarationsResponse> ParseDeclarations(const std::string&) override {
    return StatusOr<ParseDeclarationsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }

  // -- IDecompilerClient defaults --------------------------------------------

  StatusOr<GetDecompilationResponse> GetDecompilation(std::uint64_t, int) override {
    return StatusOr<GetDecompilationResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListDecompilationsResponse> ListDecompilations(std::uint64_t, std::uint64_t,
                                                          int, int, int) override {
    return StatusOr<ListDecompilationsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<GetPcodeResponse> GetPcode(std::uint64_t, PcodeMaturity, int) override {
    return StatusOr<GetPcodeResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }

  // -- IListingClient defaults -----------------------------------------------

  StatusOr<GetInstructionResponse> GetInstruction(std::uint64_t) override {
    return StatusOr<GetInstructionResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListInstructionsResponse> ListInstructions(std::uint64_t, std::uint64_t, int,
                                                      int) override {
    return StatusOr<ListInstructionsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListInstructionOperandsResponse> ListInstructionOperands(std::uint64_t, std::uint64_t,
                                                                    int, int) override {
    return StatusOr<ListInstructionOperandsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<GetCommentsResponse> GetComments(std::uint64_t, std::uint64_t, int,
                                            int) override {
    return StatusOr<GetCommentsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<SetCommentResponse> SetComment(std::uint64_t, CommentKind,
                                          const std::string&) override {
    return StatusOr<SetCommentResponse>::FromError(error_codes::kNotSupported,
                                                   "not implemented by this backend");
  }
  StatusOr<DeleteCommentResponse> DeleteComment(std::uint64_t, CommentKind) override {
    return StatusOr<DeleteCommentResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<RenameDataItemResponse> RenameDataItem(std::uint64_t,
                                                  const std::string&) override {
    return StatusOr<RenameDataItemResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<DeleteDataItemResponse> DeleteDataItem(std::uint64_t) override {
    return StatusOr<DeleteDataItemResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListDataItemsResponse> ListDataItems(std::uint64_t, std::uint64_t, int,
                                                int) override {
    return StatusOr<ListDataItemsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListBookmarksResponse> ListBookmarks(std::uint64_t, std::uint64_t, int, int,
                                                const std::string&,
                                                const std::string&) override {
    return StatusOr<ListBookmarksResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<AddBookmarkResponse> AddBookmark(std::uint64_t, const std::string&,
                                            const std::string&,
                                            const std::string&) override {
    return StatusOr<AddBookmarkResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<DeleteBookmarkResponse> DeleteBookmark(std::uint64_t, const std::string&,
                                                  const std::string&) override {
    return StatusOr<DeleteBookmarkResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListBreakpointsResponse> ListBreakpoints(std::uint64_t, std::uint64_t, int,
                                                    int, const std::string&,
                                                    const std::string&) override {
    return StatusOr<ListBreakpointsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<AddBreakpointResponse> AddBreakpoint(std::uint64_t, const std::string&,
                                                std::uint64_t, bool,
                                                const std::string&,
                                                const std::string&) override {
    return StatusOr<AddBreakpointResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<SetBreakpointEnabledResponse> SetBreakpointEnabled(std::uint64_t,
                                                              bool) override {
    return StatusOr<SetBreakpointEnabledResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<SetBreakpointKindResponse> SetBreakpointKind(std::uint64_t,
                                                        const std::string&) override {
    return StatusOr<SetBreakpointKindResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<SetBreakpointSizeResponse> SetBreakpointSize(std::uint64_t,
                                                        std::uint64_t) override {
    return StatusOr<SetBreakpointSizeResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<SetBreakpointConditionResponse> SetBreakpointCondition(
      std::uint64_t, const std::string&) override {
    return StatusOr<SetBreakpointConditionResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<SetBreakpointGroupResponse> SetBreakpointGroup(std::uint64_t,
                                                          const std::string&) override {
    return StatusOr<SetBreakpointGroupResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<DeleteBreakpointResponse> DeleteBreakpoint(std::uint64_t) override {
    return StatusOr<DeleteBreakpointResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<ListDefinedStringsResponse> ListDefinedStrings(std::uint64_t, std::uint64_t,
                                                          int, int) override {
    return StatusOr<ListDefinedStringsResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }

  // -- IUiClient defaults ----------------------------------------------------

  StatusOr<UiContextResponse> GetUiContext() override {
    return StatusOr<UiContextResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
  StatusOr<NavigateUiResponse> NavigateUi(const NavigateUiRequest&) override {
    return StatusOr<NavigateUiResponse>::FromError(
        error_codes::kNotSupported, "not implemented by this backend");
  }
};

}  // namespace libghidra::client
