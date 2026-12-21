// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.rpc;

import java.util.ArrayList;
import java.util.List;

import com.google.protobuf.Any;
import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.Message;

import libghidra.host.contract.AnalysisContract;
import libghidra.host.contract.DecompilerContract;
import libghidra.host.contract.FunctionsContract;
import libghidra.host.contract.HealthContract;
import libghidra.host.contract.ListingContract;
import libghidra.host.contract.MemoryContract;
import libghidra.host.contract.SessionContract;
import libghidra.host.contract.SymbolsContract;
import libghidra.host.contract.TypesContract;
import libghidra.host.contract.XrefsContract;
import libghidra.host.http.LibGhidraHttpServer;
import libghidra.host.runtime.SessionRpcException;

public final class RpcDispatcher {

	private final LibGhidraHttpServer.Callbacks callbacks;

	public RpcDispatcher(LibGhidraHttpServer.Callbacks callbacks) {
		this.callbacks = callbacks;
	}

	public libghidra.RpcResponse dispatch(libghidra.RpcRequest request) {
		if (callbacks == null) {
			return error(SessionRpcException.CONFIG_ERROR, "callbacks not configured");
		}
		if (request == null || request.getMethod().isBlank()) {
			return error(SessionRpcException.INVALID_ARGUMENT, "method is required");
		}
		try {
			switch (request.getMethod()) {
				case "libghidra.JavaService/CreateJavaSession":
				case "libghidra.JavaService/ListJavaSessions":
				case "libghidra.JavaService/ResetJavaSession":
				case "libghidra.JavaService/CloseJavaSession":
				case "libghidra.JavaService/ExecuteJava":
					return JavaRpcCodec.dispatch(request, callbacks.javaOperations());
				case "libghidra.UiService/GetUiContext":
				case "libghidra.UiService/NavigateUi":
					return UiRpcCodec.dispatch(request, callbacks.uiOperations());
				case "libghidra.HealthService/GetStatus":
					return healthGetStatus(request);
				case "libghidra.HealthService/GetCapabilities":
					return healthGetCapabilities(request);
				case "libghidra.SessionService/OpenProject":
					return sessionOpenProject(request);
				case "libghidra.SessionService/CloseProject":
					return sessionCloseProject(request);
				case "libghidra.SessionService/ListProjectFiles":
					return sessionListProjectFiles(request);
				case "libghidra.SessionService/ImportProgram":
					return sessionImportProgram(request);
				case "libghidra.SessionService/OpenProgram":
					return sessionOpenProgram(request);
				case "libghidra.SessionService/CloseProgram":
					return sessionCloseProgram(request);
				case "libghidra.SessionService/SaveProgram":
					return sessionSaveProgram(request);
				case "libghidra.SessionService/DiscardProgram":
					return sessionDiscardProgram(request);
				case "libghidra.SessionService/GetRevision":
					return sessionGetRevision(request);
				case "libghidra.SessionService/Shutdown":
					return sessionShutdown(request);
				case "libghidra.SessionService/AddPerfBenchmark":
					return sessionAddPerfBenchmark(request);
				case "libghidra.SessionService/ListPerfBenchmarks":
					return sessionListPerfBenchmarks(request);
				case "libghidra.SessionService/ClearPerfBenchmarks":
					return sessionClearPerfBenchmarks(request);
				case "libghidra.SessionService/DeletePerfBenchmark":
					return sessionDeletePerfBenchmark(request);
				case "libghidra.SessionService/ListProgramOptions":
					return sessionListProgramOptions(request);
				case "libghidra.SessionService/SetProgramOption":
					return sessionSetProgramOption(request);
				case "libghidra.SessionService/ListTransactions":
					return sessionListTransactions(request);
				case "libghidra.AnalysisService/StartAnalysis":
					return analysisStartAnalysis(request);
				case "libghidra.AnalysisService/ListAnalysisJobs":
					return analysisListAnalysisJobs(request);
				case "libghidra.AnalysisService/CancelAnalysis":
					return analysisCancelAnalysis(request);
				case "libghidra.MemoryService/ReadBytes":
					return memoryReadBytes(request);
				case "libghidra.MemoryService/WriteBytes":
					return memoryWriteBytes(request);
				case "libghidra.MemoryService/PatchBytesBatch":
					return memoryPatchBytesBatch(request);
				case "libghidra.MemoryService/ListMemoryBlocks":
					return memoryListMemoryBlocks(request);
				case "libghidra.MemoryService/CreateMemoryBlock":
					return memoryCreateMemoryBlock(request);
				case "libghidra.MemoryService/RemoveMemoryBlock":
					return memoryRemoveMemoryBlock(request);
				case "libghidra.MemoryService/MoveMemoryBlock":
					return memoryMoveMemoryBlock(request);
				case "libghidra.MemoryService/SetMemoryBlockAttributes":
					return memorySetMemoryBlockAttributes(request);
				case "libghidra.FunctionsService/GetFunction":
					return functionsGetFunction(request);
				case "libghidra.FunctionsService/ListFunctions":
					return functionsListFunctions(request);
				case "libghidra.FunctionsService/ListLeafFunctions":
					return functionsListLeafFunctions(request);
				case "libghidra.FunctionsService/CreateFunction":
					return functionsCreateFunction(request);
				case "libghidra.FunctionsService/RenameFunction":
					return functionsRenameFunction(request);
				case "libghidra.FunctionsService/GetFunctionFacts":
					return functionsGetFunctionFacts(request);
				case "libghidra.FunctionsService/SetFunctionNoReturn":
					return functionsSetFunctionNoReturn(request);
				case "libghidra.FunctionsService/DeleteFunctionDefinition":
					return functionsDeleteFunctionDefinition(request);
				case "libghidra.FunctionsService/ListBasicBlocks":
					return functionsListBasicBlocks(request);
				case "libghidra.FunctionsService/ListCFGEdges":
					return functionsListCFGEdges(request);
				case "libghidra.FunctionsService/ListFunctionTags":
					return functionsListFunctionTags(request);
				case "libghidra.FunctionsService/CreateFunctionTag":
					return functionsCreateFunctionTag(request);
				case "libghidra.FunctionsService/DeleteFunctionTag":
					return functionsDeleteFunctionTag(request);
				case "libghidra.FunctionsService/ListFunctionTagMappings":
					return functionsListFunctionTagMappings(request);
				case "libghidra.FunctionsService/TagFunction":
					return functionsTagFunction(request);
				case "libghidra.FunctionsService/UntagFunction":
					return functionsUntagFunction(request);
				case "libghidra.FunctionsService/ListSwitchTables":
					return functionsListSwitchTables(request);
				case "libghidra.FunctionsService/ListDominators":
					return functionsListDominators(request);
				case "libghidra.FunctionsService/ListPostDominators":
					return functionsListPostDominators(request);
				case "libghidra.FunctionsService/ListLoops":
					return functionsListLoops(request);
				case "libghidra.FunctionsService/ListFunctionFrames":
					return functionsListFunctionFrames(request);
				case "libghidra.SymbolsService/GetSymbol":
					return symbolsGetSymbol(request);
				case "libghidra.SymbolsService/ListSymbols":
					return symbolsListSymbols(request);
				case "libghidra.SymbolsService/CreateLabel":
					return symbolsCreateLabel(request);
				case "libghidra.SymbolsService/RenameSymbol":
					return symbolsRenameSymbol(request);
				case "libghidra.SymbolsService/DeleteSymbol":
					return symbolsDeleteSymbol(request);
				case "libghidra.XrefsService/ListXrefs":
					return xrefsListXrefs(request);
				case "libghidra.DecompilerService/DecompileFunction":
					return decompilerDecompileFunction(request);
				case "libghidra.DecompilerService/ListDecompilations":
					return decompilerListDecompilations(request);
				case "libghidra.DecompilerService/GetPcode":
					return decompilerGetPcode(request);
				case "libghidra.ListingService/GetInstruction":
					return listingGetInstruction(request);
				case "libghidra.ListingService/ListInstructions":
					return listingListInstructions(request);
				case "libghidra.ListingService/ListInstructionOperands":
					return listingListInstructionOperands(request);
				case "libghidra.ListingService/GetComments":
					return listingGetComments(request);
				case "libghidra.ListingService/SetComment":
					return listingSetComment(request);
				case "libghidra.ListingService/DeleteComment":
					return listingDeleteComment(request);
				case "libghidra.ListingService/RenameDataItem":
					return listingRenameDataItem(request);
				case "libghidra.ListingService/DeleteDataItem":
					return listingDeleteDataItem(request);
				case "libghidra.ListingService/ListDataItems":
					return listingListDataItems(request);
				case "libghidra.ListingService/ListBookmarks":
					return listingListBookmarks(request);
				case "libghidra.ListingService/AddBookmark":
					return listingAddBookmark(request);
				case "libghidra.ListingService/DeleteBookmark":
					return listingDeleteBookmark(request);
				case "libghidra.ListingService/ListBreakpoints":
					return listingListBreakpoints(request);
				case "libghidra.ListingService/AddBreakpoint":
					return listingAddBreakpoint(request);
				case "libghidra.ListingService/SetBreakpointEnabled":
					return listingSetBreakpointEnabled(request);
				case "libghidra.ListingService/SetBreakpointKind":
					return listingSetBreakpointKind(request);
				case "libghidra.ListingService/SetBreakpointSize":
					return listingSetBreakpointSize(request);
				case "libghidra.ListingService/SetBreakpointCondition":
					return listingSetBreakpointCondition(request);
				case "libghidra.ListingService/SetBreakpointGroup":
					return listingSetBreakpointGroup(request);
				case "libghidra.ListingService/DeleteBreakpoint":
					return listingDeleteBreakpoint(request);
				case "libghidra.ListingService/ListDefinedStrings":
					return listingListDefinedStrings(request);
				case "libghidra.TypesService/GetType":
					return typesGetType(request);
				case "libghidra.TypesService/ListTypes":
					return typesListTypes(request);
				case "libghidra.TypesService/ListTypeAliases":
					return typesListTypeAliases(request);
				case "libghidra.TypesService/ListTypeUnions":
					return typesListTypeUnions(request);
				case "libghidra.TypesService/ListTypeEnums":
					return typesListTypeEnums(request);
				case "libghidra.TypesService/ListTypeEnumMembers":
					return typesListTypeEnumMembers(request);
				case "libghidra.TypesService/ListTypeMembers":
					return typesListTypeMembers(request);
				case "libghidra.TypesService/GetFunctionSignature":
					return typesGetFunctionSignature(request);
				case "libghidra.TypesService/ListFunctionSignatures":
					return typesListFunctionSignatures(request);
				case "libghidra.TypesService/SetFunctionSignature":
					return typesSetFunctionSignature(request);
				case "libghidra.TypesService/RenameFunctionParameter":
					return typesRenameFunctionParameter(request);
				case "libghidra.TypesService/SetFunctionParameterType":
					return typesSetFunctionParameterType(request);
				case "libghidra.TypesService/RenameFunctionLocal":
					return typesRenameFunctionLocal(request);
				case "libghidra.TypesService/SetFunctionLocalType":
					return typesSetFunctionLocalType(request);
				case "libghidra.TypesService/ApplyDataType":
					return typesApplyDataType(request);
				case "libghidra.TypesService/CreateType":
					return typesCreateType(request);
				case "libghidra.TypesService/DeleteType":
					return typesDeleteType(request);
				case "libghidra.TypesService/RenameType":
					return typesRenameType(request);
				case "libghidra.TypesService/CreateTypeAlias":
					return typesCreateTypeAlias(request);
				case "libghidra.TypesService/DeleteTypeAlias":
					return typesDeleteTypeAlias(request);
				case "libghidra.TypesService/SetTypeAliasTarget":
					return typesSetTypeAliasTarget(request);
				case "libghidra.TypesService/CreateTypeEnum":
					return typesCreateTypeEnum(request);
				case "libghidra.TypesService/DeleteTypeEnum":
					return typesDeleteTypeEnum(request);
				case "libghidra.TypesService/AddTypeEnumMember":
					return typesAddTypeEnumMember(request);
				case "libghidra.TypesService/DeleteTypeEnumMember":
					return typesDeleteTypeEnumMember(request);
				case "libghidra.TypesService/RenameTypeEnumMember":
					return typesRenameTypeEnumMember(request);
				case "libghidra.TypesService/SetTypeEnumMemberValue":
					return typesSetTypeEnumMemberValue(request);
				case "libghidra.TypesService/AddTypeMember":
					return typesAddTypeMember(request);
				case "libghidra.TypesService/DeleteTypeMember":
					return typesDeleteTypeMember(request);
				case "libghidra.TypesService/RenameTypeMember":
					return typesRenameTypeMember(request);
				case "libghidra.TypesService/SetTypeMemberType":
					return typesSetTypeMemberType(request);
				case "libghidra.TypesService/SetTypeMemberComment":
					return typesSetTypeMemberComment(request);
				case "libghidra.TypesService/SetTypeEnumMemberComment":
					return typesSetTypeEnumMemberComment(request);
				case "libghidra.TypesService/ParseDeclarations":
					return typesParseDeclarations(request);
				default:
					return error(SessionRpcException.UNKNOWN_METHOD, "unsupported method: " + request.getMethod());
			}
		}
		catch (InvalidProtocolBufferException e) {
			return error(SessionRpcException.INVALID_PAYLOAD, e.getMessage());
		}
		catch (SessionRpcException e) {
			Any details = RpcErrorDetails.pack(e.details());
			if (details != null) {
				return error(e.code(), e.getMessage()).toBuilder()
					.setErrorDetails(details).build();
			}
			return error(e.code(), e.getMessage());
		}
		catch (Exception e) {
			String message = e.getMessage();
			if (message == null || message.isBlank()) {
				message = e.toString();
			}
			return error(SessionRpcException.INTERNAL_ERROR, message);
		}
	}

	private libghidra.RpcResponse healthGetStatus(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		unpackPayload(request, libghidra.HealthStatusRequest.class,
			libghidra.HealthStatusRequest.getDefaultInstance());
		HealthContract.HealthStatusResponse response =
			callbacks.healthStatus(new HealthContract.HealthStatusRequest());
		libghidra.HealthStatusResponse proto = libghidra.HealthStatusResponse.newBuilder()
			.setOk(response != null && response.ok())
			.setServiceName(nullable(response != null ? response.serviceName() : null))
			.setServiceVersion(nullable(response != null ? response.serviceVersion() : null))
			.setHostMode(nullable(response != null ? response.hostMode() : null))
			.setModificationNumber(response != null ? response.modificationNumber() : 0L)
			.addAllWarnings(copyStrings(response != null ? response.warnings() : null))
			.build();
		return ok(proto, proto.getModificationNumber());
	}

	private libghidra.RpcResponse healthGetCapabilities(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		unpackPayload(request, libghidra.CapabilityRequest.class,
			libghidra.CapabilityRequest.getDefaultInstance());
		HealthContract.CapabilityResponse response =
			callbacks.capabilities(new HealthContract.CapabilityRequest());
		libghidra.CapabilityResponse.Builder out = libghidra.CapabilityResponse.newBuilder();
		if (response != null && response.capabilities() != null) {
			for (HealthContract.Capability cap : response.capabilities()) {
				if (cap == null) {
					continue;
				}
				out.addCapabilities(libghidra.Capability.newBuilder()
					.setId(nullable(cap.id()))
					.setStatus(nullable(cap.status()))
					.setNote(nullable(cap.note()))
					.build());
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse sessionOpenProject(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.OpenProjectRequest protoRequest = unpackPayload(request,
			libghidra.OpenProjectRequest.class,
			libghidra.OpenProjectRequest.getDefaultInstance());
		SessionContract.OpenProjectResponse response = callbacks.openProject(
			new SessionContract.OpenProjectRequest(
				protoRequest.getProjectPath(),
				protoRequest.getProjectName(),
				protoRequest.getCreate(),
				protoRequest.getReadOnly()));
		libghidra.OpenProjectResponse proto = libghidra.OpenProjectResponse.newBuilder()
			.setProjectPath(nullable(response != null ? response.projectPath() : null))
			.setProjectName(nullable(response != null ? response.projectName() : null))
			.setCreated(response != null && response.created())
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse sessionCloseProject(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.CloseProjectRequest protoRequest = unpackPayload(request,
			libghidra.CloseProjectRequest.class,
			libghidra.CloseProjectRequest.getDefaultInstance());
		SessionContract.CloseProjectResponse response = callbacks.closeProject(
			new SessionContract.CloseProjectRequest(
				toPolicy(protoRequest.getShutdownPolicy())));
		requireEffect(response != null && response.closed(), "CloseProject");
		libghidra.CloseProjectResponse proto = libghidra.CloseProjectResponse.newBuilder()
			.setClosed(response != null && response.closed())
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse sessionListProjectFiles(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListProjectFilesRequest protoRequest = unpackPayload(request,
			libghidra.ListProjectFilesRequest.class,
			libghidra.ListProjectFilesRequest.getDefaultInstance());
		SessionContract.ListProjectFilesResponse response = callbacks.listProjectFiles(
			new SessionContract.ListProjectFilesRequest(
				protoRequest.getIncludeFolders(),
				protoRequest.getProgramsOnly()));
		libghidra.ListProjectFilesResponse.Builder out =
			libghidra.ListProjectFilesResponse.newBuilder();
		if (response != null && response.files() != null) {
			for (SessionContract.ProjectFile file : response.files()) {
				if (file == null) {
					continue;
				}
				out.addFiles(libghidra.ProjectFile.newBuilder()
					.setPath(nullable(file.path()))
					.setName(nullable(file.name()))
					.setFolderPath(nullable(file.folderPath()))
					.setContentType(nullable(file.contentType()))
					.setDomainObjectClass(nullable(file.domainObjectClass()))
					.setIsFolder(file.isFolder())
					.setIsProgram(file.isProgram())
					.build());
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse sessionImportProgram(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ImportProgramRequest protoRequest = unpackPayload(request,
			libghidra.ImportProgramRequest.class,
			libghidra.ImportProgramRequest.getDefaultInstance());
		List<SessionContract.LoaderArg> loaderArgs = new ArrayList<>();
		for (libghidra.LoaderArg arg : protoRequest.getLoaderArgsList()) {
			loaderArgs.add(new SessionContract.LoaderArg(arg.getName(), arg.getValue()));
		}
		SessionContract.ImportProgramResponse response = callbacks.importProgram(
			new SessionContract.ImportProgramRequest(
				protoRequest.getSourcePath(),
				protoRequest.getProjectFolderPath(),
				protoRequest.getProgramName(),
				protoRequest.getOverwrite(),
				protoRequest.getAnalyze(),
				protoRequest.getLanguageId(),
				protoRequest.getCompilerSpecId(),
				protoRequest.getLoaderClass(),
				loaderArgs,
				List.copyOf(protoRequest.getAnalyzersOffList()),
				List.copyOf(protoRequest.getAnalyzersOnList())));
		libghidra.ImportProgramResponse.Builder out = libghidra.ImportProgramResponse.newBuilder()
			.setPrimaryProgramPath(nullable(response != null ? response.primaryProgramPath() : null));
		if (response != null && response.programPaths() != null) {
			out.addAllProgramPaths(copyStrings(response.programPaths()));
		}
		if (response != null && response.analyzerMatches() != null) {
			for (SessionContract.AnalyzerPatternMatch match : response.analyzerMatches()) {
				if (match == null) {
					continue;
				}
				out.addAnalyzerMatches(libghidra.AnalyzerPatternMatch.newBuilder()
					.setPattern(nullable(match.pattern()))
					.setEnabled(match.enabled())
					.addAllOptions(copyStrings(match.options()))
					.build());
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse sessionOpenProgram(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.OpenProgramRequest protoRequest = unpackPayload(request,
			libghidra.OpenProgramRequest.class,
			libghidra.OpenProgramRequest.getDefaultInstance());
		SessionContract.OpenProgramResponse response = callbacks.openProgram(
			new SessionContract.OpenProgramRequest(
				protoRequest.getProjectPath(),
				protoRequest.getProjectName(),
				protoRequest.getProgramPath(),
				protoRequest.getReadOnly(),
				protoRequest.getLanguageId(),
				protoRequest.getCompilerSpecId(),
				protoRequest.getFormat(),
				protoRequest.getBaseAddress()));
		libghidra.OpenProgramResponse.Builder proto = libghidra.OpenProgramResponse.newBuilder()
			.setProgramName(nullable(response != null ? response.programName() : null))
			.setLanguageId(nullable(response != null ? response.languageId() : null))
			.setCompilerSpec(nullable(response != null ? response.compilerSpec() : null))
			.setImageBase(response != null ? response.imageBase() : 0L)
			.setMd5(nullable(response != null ? response.md5() : null))
			.setSha256(nullable(response != null ? response.sha256() : null))
			.setExecutableFormat(nullable(response != null ? response.executableFormat() : null))
			.setEntryPoint(response != null ? response.entryPoint() : 0L)
			.setHasEntryPoint(response != null && response.hasEntryPoint());
		if (response != null) {
			if (response.defaultAddressSpace() != null) proto.setDefaultAddressSpace(toAddressSpaceProto(response.defaultAddressSpace()));
			if (response.pointerSizeBytes() != null) proto.setPointerSizeBytes(response.pointerSizeBytes());
			if (response.languageSizeBits() != null) proto.setLanguageSizeBits(response.languageSizeBits());
			if (response.processor() != null) proto.setProcessor(response.processor());
			if (response.endianness() != null) proto.setEndianness(response.endianness());
		}
		return ok(proto.build(), 0L);
	}

	private libghidra.RpcResponse sessionCloseProgram(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.CloseProgramRequest protoRequest = unpackPayload(request,
			libghidra.CloseProgramRequest.class,
			libghidra.CloseProgramRequest.getDefaultInstance());
		SessionContract.CloseProgramResponse response = callbacks.closeProgram(
			new SessionContract.CloseProgramRequest(
				toPolicy(protoRequest.getShutdownPolicy())));
		requireEffect(response != null && response.closed(), "CloseProgram");
		libghidra.CloseProgramResponse proto = libghidra.CloseProgramResponse.newBuilder()
			.setClosed(response != null && response.closed())
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse sessionSaveProgram(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.SaveProgramRequest protoRequest = unpackPayload(request,
			libghidra.SaveProgramRequest.class,
			libghidra.SaveProgramRequest.getDefaultInstance());
		SessionContract.SaveProgramResponse response = callbacks.saveProgram(
			new SessionContract.SaveProgramRequest());
		requireEffect(response != null && response.saved(), "SaveProgram");
		libghidra.SaveProgramResponse proto = libghidra.SaveProgramResponse.newBuilder()
			.setSaved(response != null && response.saved())
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse sessionDiscardProgram(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.DiscardProgramRequest protoRequest = unpackPayload(request,
			libghidra.DiscardProgramRequest.class,
			libghidra.DiscardProgramRequest.getDefaultInstance());
		SessionContract.DiscardProgramResponse response = callbacks.discardProgram(
			new SessionContract.DiscardProgramRequest());
		requireEffect(response != null && response.discarded(), "DiscardProgram");
		libghidra.DiscardProgramResponse proto = libghidra.DiscardProgramResponse.newBuilder()
			.setDiscarded(response != null && response.discarded())
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse sessionGetRevision(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.GetRevisionRequest protoRequest = unpackPayload(request,
			libghidra.GetRevisionRequest.class,
			libghidra.GetRevisionRequest.getDefaultInstance());
		SessionContract.GetRevisionResponse response = callbacks.getRevision(
			new SessionContract.GetRevisionRequest());
		long modificationNumber = response != null ? response.modificationNumber() : 0L;
		libghidra.GetRevisionResponse proto = libghidra.GetRevisionResponse.newBuilder()
			.setProgramId(response != null ? response.programId() : 0L)
			.setModificationNumber(modificationNumber)
			.setProgramPath(nullable(response != null ? response.programPath() : null))
			.setFileId(nullable(response != null ? response.fileId() : null))
			.setFileVersion(response != null ? response.fileVersion() : 0)
			.setFileLastModifiedTime(response != null ? response.fileLastModifiedTime() : 0L)
			.setBindingId(nullable(response != null ? response.bindingId() : null))
			.build();
		return ok(proto, modificationNumber);
	}

	private libghidra.RpcResponse sessionShutdown(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ShutdownRequest protoRequest = unpackPayload(request,
			libghidra.ShutdownRequest.class,
			libghidra.ShutdownRequest.getDefaultInstance());
		SessionContract.ShutdownResponse response = callbacks.shutdown(
			new SessionContract.ShutdownRequest(toPolicy(protoRequest.getShutdownPolicy())));
		requireEffect(response != null && response.accepted(), "Shutdown");
		libghidra.ShutdownResponse proto = libghidra.ShutdownResponse.newBuilder()
			.setAccepted(response != null && response.accepted())
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse sessionAddPerfBenchmark(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.AddPerfBenchmarkRequest protoRequest = unpackPayload(request,
			libghidra.AddPerfBenchmarkRequest.class,
			libghidra.AddPerfBenchmarkRequest.getDefaultInstance());
		SessionContract.PerfBenchmarkRecord record = protoRequest.hasRecord()
			? toPerfBenchmarkRecord(protoRequest.getRecord())
			: null;
		SessionContract.AddPerfBenchmarkResponse response = callbacks.addPerfBenchmark(
			new SessionContract.AddPerfBenchmarkRequest(record));
		requireEffect(response != null && response.added(), "AddPerfBenchmark");
		libghidra.AddPerfBenchmarkResponse proto = libghidra.AddPerfBenchmarkResponse.newBuilder()
			.setAdded(response != null && response.added())
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse sessionListPerfBenchmarks(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		unpackPayload(request,
			libghidra.ListPerfBenchmarksRequest.class,
			libghidra.ListPerfBenchmarksRequest.getDefaultInstance());
		SessionContract.ListPerfBenchmarksResponse response = callbacks.listPerfBenchmarks(
			new SessionContract.ListPerfBenchmarksRequest());
		libghidra.ListPerfBenchmarksResponse.Builder out =
			libghidra.ListPerfBenchmarksResponse.newBuilder();
		if (response != null && response.records() != null) {
			for (SessionContract.PerfBenchmarkRecord row : response.records()) {
				if (row == null) {
					continue;
				}
				out.addRecords(toPerfBenchmarkRecordProto(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse sessionClearPerfBenchmarks(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		unpackPayload(request,
			libghidra.ClearPerfBenchmarksRequest.class,
			libghidra.ClearPerfBenchmarksRequest.getDefaultInstance());
		SessionContract.ClearPerfBenchmarksResponse response = callbacks.clearPerfBenchmarks(
			new SessionContract.ClearPerfBenchmarksRequest());
		requireEffect(response != null && response.cleared(), "ClearPerfBenchmarks");
		libghidra.ClearPerfBenchmarksResponse proto = libghidra.ClearPerfBenchmarksResponse.newBuilder()
			.setCleared(response != null && response.cleared())
			.setRemovedCount(response != null ? response.removedCount() : 0)
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse sessionDeletePerfBenchmark(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.DeletePerfBenchmarkRequest protoRequest = unpackPayload(request,
			libghidra.DeletePerfBenchmarkRequest.class,
			libghidra.DeletePerfBenchmarkRequest.getDefaultInstance());
		SessionContract.DeletePerfBenchmarkResponse response = callbacks.deletePerfBenchmark(
			new SessionContract.DeletePerfBenchmarkRequest(protoRequest.getBenchId()));
		requireEffect(response != null && response.deleted(), "DeletePerfBenchmark");
		libghidra.DeletePerfBenchmarkResponse proto = libghidra.DeletePerfBenchmarkResponse.newBuilder()
			.setDeleted(response != null && response.deleted())
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse sessionListProgramOptions(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListProgramOptionsRequest protoRequest = unpackPayload(request,
			libghidra.ListProgramOptionsRequest.class,
			libghidra.ListProgramOptionsRequest.getDefaultInstance());
		SessionContract.ListProgramOptionsResponse response = callbacks.listProgramOptions(
			new SessionContract.ListProgramOptionsRequest(
				protoRequest.getCategory(), protoRequest.getNameFilter()));
		libghidra.ListProgramOptionsResponse.Builder out =
			libghidra.ListProgramOptionsResponse.newBuilder();
		if (response != null && response.options() != null) {
			for (SessionContract.ProgramOptionRecord row : response.options()) {
				if (row == null) {
					continue;
				}
				out.addOptions(libghidra.ProgramOptionRecord.newBuilder()
					.setCategory(nullable(row.category()))
					.setName(nullable(row.name()))
					.setValue(nullable(row.value()))
					.setType(nullable(row.type()))
					.setDescription(nullable(row.description()))
					.setDefaultValue(nullable(row.defaultValue()))
					.setSettable(row.settable())
					.addAllAllowedValues(copyStrings(row.allowedValues()))
					.build());
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse sessionSetProgramOption(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.SetProgramOptionRequest protoRequest = unpackPayload(request,
			libghidra.SetProgramOptionRequest.class,
			libghidra.SetProgramOptionRequest.getDefaultInstance());
		SessionContract.SetProgramOptionResponse response = callbacks.setProgramOption(
			new SessionContract.SetProgramOptionRequest(
				protoRequest.getCategory(), protoRequest.getName(), protoRequest.getValue()));
		requireEffect(response != null && response.applied(), "SetProgramOption");
		libghidra.SetProgramOptionResponse proto = libghidra.SetProgramOptionResponse.newBuilder()
			.setApplied(response != null && response.applied())
			.setPreviousValue(nullable(response != null ? response.previousValue() : null))
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse sessionListTransactions(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		unpackPayload(request,
			libghidra.ListTransactionsRequest.class,
			libghidra.ListTransactionsRequest.getDefaultInstance());
		SessionContract.ListTransactionsResponse response = callbacks.listTransactions(
			new SessionContract.ListTransactionsRequest());
		libghidra.ListTransactionsResponse.Builder out = libghidra.ListTransactionsResponse.newBuilder();
		if (response != null && response.transactions() != null) {
			for (SessionContract.TransactionRecord row : response.transactions()) {
				if (row == null) {
					continue;
				}
				out.addTransactions(libghidra.TransactionRecord.newBuilder()
					.setPosition(row.position())
					.setName(nullable(row.name()))
					.setKind(nullable(row.kind()))
					.addAllOpenSubtransactions(copyStrings(row.openSubtransactions()))
					.build());
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse analysisStartAnalysis(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.StartAnalysisRequest protoRequest = unpackPayload(request,
			libghidra.StartAnalysisRequest.class,
			libghidra.StartAnalysisRequest.getDefaultInstance());
		AnalysisContract.StartAnalysisResponse response = callbacks.startAnalysis(
			new AnalysisContract.StartAnalysisRequest(protoRequest.getMode()));
		libghidra.StartAnalysisResponse.Builder out = libghidra.StartAnalysisResponse.newBuilder();
		if (response != null && response.job() != null) {
			out.setJob(toAnalysisJobProto(response.job()));
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse analysisListAnalysisJobs(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		unpackPayload(request,
			libghidra.ListAnalysisJobsRequest.class,
			libghidra.ListAnalysisJobsRequest.getDefaultInstance());
		AnalysisContract.ListAnalysisJobsResponse response = callbacks.listAnalysisJobs(
			new AnalysisContract.ListAnalysisJobsRequest());
		libghidra.ListAnalysisJobsResponse.Builder out = libghidra.ListAnalysisJobsResponse.newBuilder();
		if (response != null && response.jobs() != null) {
			for (AnalysisContract.AnalysisJobRecord job : response.jobs()) {
				if (job != null) {
					out.addJobs(toAnalysisJobProto(job));
				}
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse analysisCancelAnalysis(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.CancelAnalysisRequest protoRequest = unpackPayload(request,
			libghidra.CancelAnalysisRequest.class,
			libghidra.CancelAnalysisRequest.getDefaultInstance());
		AnalysisContract.CancelAnalysisResponse response = callbacks.cancelAnalysis(
			new AnalysisContract.CancelAnalysisRequest(protoRequest.getJobId()));
		requireEffect(response != null && response.cancelled(), "CancelAnalysis");
		libghidra.CancelAnalysisResponse proto = libghidra.CancelAnalysisResponse.newBuilder()
			.setCancelled(response != null && response.cancelled())
			.build();
		return ok(proto, 0L);
	}

	private static libghidra.AnalysisJobRecord toAnalysisJobProto(AnalysisContract.AnalysisJobRecord job) {
		return libghidra.AnalysisJobRecord.newBuilder()
			.setJobId(job.jobId())
			.setMode(job.mode() != null ? job.mode() : "")
			.setState(job.state() != null ? job.state() : "")
			.setStartedUnixMs(job.startedUnixMs())
			.setEndedUnixMs(job.endedUnixMs())
			.setElapsedMs(Math.max(0L, job.elapsedMs()))
			.setMessage(job.message() != null ? job.message() : "")
			.build();
	}

	private static SessionContract.PerfBenchmarkRecord toPerfBenchmarkRecord(
			libghidra.PerfBenchmarkRecord proto) {
		return new SessionContract.PerfBenchmarkRecord(
			proto.getBenchId(),
			proto.getQueryFamily(),
			proto.getDatasetProfile(),
			proto.getColdMsP50(),
			proto.getColdMsP95(),
			proto.getWarmMsP50(),
			proto.getWarmMsP95(),
			proto.getThroughputQps(),
			proto.getRegressionPct(),
			proto.getStatus());
	}

	private static libghidra.PerfBenchmarkRecord toPerfBenchmarkRecordProto(
			SessionContract.PerfBenchmarkRecord row) {
		return libghidra.PerfBenchmarkRecord.newBuilder()
			.setBenchId(row.benchId() != null ? row.benchId() : "")
			.setQueryFamily(row.queryFamily() != null ? row.queryFamily() : "")
			.setDatasetProfile(row.datasetProfile() != null ? row.datasetProfile() : "")
			.setColdMsP50(row.coldMsP50())
			.setColdMsP95(row.coldMsP95())
			.setWarmMsP50(row.warmMsP50())
			.setWarmMsP95(row.warmMsP95())
			.setThroughputQps(row.throughputQps())
			.setRegressionPct(row.regressionPct())
			.setStatus(row.status() != null ? row.status() : "")
			.build();
	}

	private libghidra.RpcResponse memoryReadBytes(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ReadBytesRequest protoRequest = unpackPayload(request,
			libghidra.ReadBytesRequest.class,
			libghidra.ReadBytesRequest.getDefaultInstance());
		MemoryContract.ReadBytesResponse response = callbacks.readBytes(
			new MemoryContract.ReadBytesRequest(
				protoRequest.getAddress(),
				(int) protoRequest.getLength()));
		byte[] data = response != null ? response.data() : null;
		libghidra.ReadBytesResponse proto = libghidra.ReadBytesResponse.newBuilder()
			.setData(toByteString(data))
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse memoryWriteBytes(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.WriteBytesRequest protoRequest = unpackPayload(request,
			libghidra.WriteBytesRequest.class,
			libghidra.WriteBytesRequest.getDefaultInstance());
		MemoryContract.WriteBytesResponse response = callbacks.writeBytes(
			new MemoryContract.WriteBytesRequest(
				protoRequest.getAddress(),
				protoRequest.getData().toByteArray()));
		libghidra.WriteBytesResponse proto = libghidra.WriteBytesResponse.newBuilder()
			.setBytesWritten(response != null ? response.bytesWritten() : 0)
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse memoryPatchBytesBatch(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.PatchBytesBatchRequest protoRequest = unpackPayload(request,
			libghidra.PatchBytesBatchRequest.class,
			libghidra.PatchBytesBatchRequest.getDefaultInstance());
		List<MemoryContract.BytePatch> patches = new ArrayList<>(protoRequest.getPatchesCount());
		for (libghidra.BytePatch patch : protoRequest.getPatchesList()) {
			patches.add(new MemoryContract.BytePatch(
				patch.getAddress(),
				patch.getData().toByteArray()));
		}
		MemoryContract.PatchBytesBatchResponse response = callbacks.patchBytes(
			new MemoryContract.PatchBytesBatchRequest(
				patches));
		libghidra.PatchBytesBatchResponse proto =
			libghidra.PatchBytesBatchResponse.newBuilder()
				.setPatchCount(response != null ? response.patchCount() : 0)
				.setBytesWritten(response != null ? response.bytesWritten() : 0)
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse memoryListMemoryBlocks(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListMemoryBlocksRequest protoRequest = unpackPayload(request,
			libghidra.ListMemoryBlocksRequest.class,
			libghidra.ListMemoryBlocksRequest.getDefaultInstance());
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		MemoryContract.ListMemoryBlocksResponse response = callbacks.listMemoryBlocks(
			new MemoryContract.ListMemoryBlocksRequest(
				limit,
				offset, protoRequest.hasContainsAddress() ? protoRequest.getContainsAddress() : null,
				protoRequest.hasAddressSpace() ? protoRequest.getAddressSpace() : null));
		libghidra.ListMemoryBlocksResponse.Builder out =
			libghidra.ListMemoryBlocksResponse.newBuilder();
		if (response != null && response.blocks() != null) {
			for (MemoryContract.MemoryBlockRecord row : response.blocks()) {
				out.addBlocks(toMemoryBlockRecordProto(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private static libghidra.MemoryBlockRecord toMemoryBlockRecordProto(
			MemoryContract.MemoryBlockRecord row) {
		libghidra.MemoryBlockRecord.Builder out = libghidra.MemoryBlockRecord.newBuilder()
			.setName(row.name() != null ? row.name() : "")
			.setStartAddress(row.startAddress())
			.setEndAddress(row.endAddress())
			.setSize(row.size())
			.setIsRead(row.isRead())
			.setIsWrite(row.isWrite())
			.setIsExecute(row.isExecute())
			.setIsVolatile(row.isVolatile())
			.setIsInitialized(row.isInitialized())
			.setSourceName(row.sourceName() != null ? row.sourceName() : "")
			.setComment(row.comment() != null ? row.comment() : "");
		if (row.addressSpace() != null) out.setAddressSpace(toAddressSpaceProto(row.addressSpace()));
		return out.build();
	}

	private libghidra.RpcResponse memoryCreateMemoryBlock(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.CreateMemoryBlockRequest protoRequest = unpackPayload(request,
			libghidra.CreateMemoryBlockRequest.class,
			libghidra.CreateMemoryBlockRequest.getDefaultInstance());
		MemoryContract.CreateMemoryBlockResponse response = callbacks.createMemoryBlock(
			new MemoryContract.CreateMemoryBlockRequest(
				protoRequest.getName(),
				protoRequest.getStartAddress(),
				protoRequest.getSize(),
				protoRequest.getIsRead(),
				protoRequest.getIsWrite(),
				protoRequest.getIsExecute(),
				protoRequest.getInitialized(),
				protoRequest.getOverlay()));
		requireEffect(response != null && response.created(),
			response != null ? response.errorCode() : null,
			response != null ? response.errorMessage() : null,
			"CreateMemoryBlock");
		libghidra.CreateMemoryBlockResponse.Builder out =
			libghidra.CreateMemoryBlockResponse.newBuilder()
				.setCreated(response != null && response.created());
		if (response != null && response.block() != null) {
			out.setBlock(toMemoryBlockRecordProto(response.block()));
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse memoryRemoveMemoryBlock(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.RemoveMemoryBlockRequest protoRequest = unpackPayload(request,
			libghidra.RemoveMemoryBlockRequest.class,
			libghidra.RemoveMemoryBlockRequest.getDefaultInstance());
		MemoryContract.RemoveMemoryBlockResponse response = callbacks.removeMemoryBlock(
			new MemoryContract.RemoveMemoryBlockRequest(protoRequest.getAddress()));
		requireEffect(response != null && response.removed(),
			response != null ? response.errorCode() : null,
			response != null ? response.errorMessage() : null,
			"RemoveMemoryBlock");
		libghidra.RemoveMemoryBlockResponse proto =
			libghidra.RemoveMemoryBlockResponse.newBuilder()
				.setRemoved(response != null && response.removed())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse memoryMoveMemoryBlock(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.MoveMemoryBlockRequest protoRequest = unpackPayload(request,
			libghidra.MoveMemoryBlockRequest.class,
			libghidra.MoveMemoryBlockRequest.getDefaultInstance());
		MemoryContract.MoveMemoryBlockResponse response = callbacks.moveMemoryBlock(
			new MemoryContract.MoveMemoryBlockRequest(
				protoRequest.getAddress(),
				protoRequest.getNewStartAddress()));
		requireEffect(response != null && response.moved(),
			response != null ? response.errorCode() : null,
			response != null ? response.errorMessage() : null,
			"MoveMemoryBlock");
		libghidra.MoveMemoryBlockResponse.Builder out =
			libghidra.MoveMemoryBlockResponse.newBuilder()
				.setMoved(response != null && response.moved());
		if (response != null && response.block() != null) {
			out.setBlock(toMemoryBlockRecordProto(response.block()));
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse memorySetMemoryBlockAttributes(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.SetMemoryBlockAttributesRequest protoRequest = unpackPayload(request,
			libghidra.SetMemoryBlockAttributesRequest.class,
			libghidra.SetMemoryBlockAttributesRequest.getDefaultInstance());
		// Every mutable field has explicit presence: hasX() false -> null -> leave alone.
		// Reading them unconditionally would turn "rename this block" into "rename it and
		// also clear read/write/execute", which is exactly the clobber the presence
		// semantics exist to prevent.
		MemoryContract.SetMemoryBlockAttributesResponse response =
			callbacks.setMemoryBlockAttributes(
				new MemoryContract.SetMemoryBlockAttributesRequest(
					protoRequest.getAddress(),
					protoRequest.hasName() ? protoRequest.getName() : null,
					protoRequest.hasIsRead() ? protoRequest.getIsRead() : null,
					protoRequest.hasIsWrite() ? protoRequest.getIsWrite() : null,
					protoRequest.hasIsExecute() ? protoRequest.getIsExecute() : null,
					protoRequest.hasEndAddress() ? protoRequest.getEndAddress() : null));
		requireEffect(response != null && response.updated(),
			response != null ? response.errorCode() : null,
			response != null ? response.errorMessage() : null,
			"SetMemoryBlockAttributes");
		libghidra.SetMemoryBlockAttributesResponse.Builder out =
			libghidra.SetMemoryBlockAttributesResponse.newBuilder()
				.setUpdated(response != null && response.updated());
		if (response != null && response.block() != null) {
			out.setBlock(toMemoryBlockRecordProto(response.block()));
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse functionsGetFunction(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.GetFunctionRequest protoRequest = unpackPayload(request,
			libghidra.GetFunctionRequest.class,
			libghidra.GetFunctionRequest.getDefaultInstance());
		FunctionsContract.GetFunctionResponse response = callbacks.getFunction(
			new FunctionsContract.GetFunctionRequest(
				protoRequest.getAddress()));
		libghidra.GetFunctionResponse.Builder proto = libghidra.GetFunctionResponse.newBuilder();
		if (response != null && response.function() != null) {
			proto.setFunction(toFunctionRecord(response.function()));
		}
		return ok(proto.build(), 0L);
	}

	private libghidra.RpcResponse functionsListFunctions(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListFunctionsRequest protoRequest = unpackPayload(request,
			libghidra.ListFunctionsRequest.class,
			libghidra.ListFunctionsRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		FunctionsContract.ListFunctionsResponse response = callbacks.listFunctions(
			new FunctionsContract.ListFunctionsRequest(
				start,
				end,
				limit,
				offset));
		libghidra.ListFunctionsResponse.Builder out =
			libghidra.ListFunctionsResponse.newBuilder();
		if (response != null && response.functions() != null) {
			for (FunctionsContract.FunctionRecord row : response.functions()) {
				out.addFunctions(toFunctionRecord(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse functionsListLeafFunctions(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListFunctionsRequest protoRequest = unpackPayload(request,
			libghidra.ListFunctionsRequest.class,
			libghidra.ListFunctionsRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		FunctionsContract.ListFunctionsResponse response = callbacks.listLeafFunctions(
			new FunctionsContract.ListFunctionsRequest(
				start,
				end,
				limit,
				offset));
		libghidra.ListFunctionsResponse.Builder out =
			libghidra.ListFunctionsResponse.newBuilder();
		if (response != null && response.functions() != null) {
			for (FunctionsContract.FunctionRecord row : response.functions()) {
				out.addFunctions(toFunctionRecord(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse functionsCreateFunction(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.CreateFunctionRequest protoRequest = unpackPayload(request,
			libghidra.CreateFunctionRequest.class,
			libghidra.CreateFunctionRequest.getDefaultInstance());
		FunctionsContract.CreateFunctionResponse response = callbacks.createFunction(
			new FunctionsContract.CreateFunctionRequest(
				protoRequest.getAddress(),
				protoRequest.hasName() ? protoRequest.getName() : null));
		requireEffect(response != null && response.created() && response.function() != null,
			"CreateFunction");
		return ok(libghidra.CreateFunctionResponse.newBuilder()
			.setCreated(true)
			.setFunction(toFunctionRecord(response.function()))
			.build(), 0L);
	}

	private libghidra.RpcResponse functionsGetFunctionFacts(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		if(request.hasPayload() && request.getPayload().getValue().size()>8192)
			throw SessionRpcException.invalidArgument("annotation request exceeds admission limit");
		var wire=unpackPayload(request,libghidra.GetFunctionFactsRequest.class,libghidra.GetFunctionFactsRequest.getDefaultInstance());
		var decoded=FunctionAnnotationRpcCodec.request(wire);
		var report=callbacks.getFunctionFacts(decoded);
		FunctionAnnotationRpcCodec.requireSuccess(report,decoded);
		return ok(FunctionAnnotationRpcCodec.report(report),0L);
	}

	private libghidra.RpcResponse functionsSetFunctionNoReturn(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		if(request.hasPayload() && request.getPayload().getValue().size()>8192)
			throw SessionRpcException.invalidArgument("annotation request exceeds admission limit");
		var wire=unpackPayload(request,libghidra.SetFunctionNoReturnRequest.class,libghidra.SetFunctionNoReturnRequest.getDefaultInstance());
		var decoded=FunctionAnnotationRpcCodec.request(wire);
		var report=callbacks.setFunctionNoReturn(decoded);
		FunctionAnnotationRpcCodec.requireSuccess(report,decoded);
		return ok(FunctionAnnotationRpcCodec.report(report),0L);
	}

	private libghidra.RpcResponse functionsDeleteFunctionDefinition(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		if (request.hasPayload() && request.getPayload().getValue().size() > 8192)
			throw SessionRpcException.invalidArgument("single deletion request exceeds admission limit");
		var proto = unpackPayload(request, libghidra.DeleteFunctionDefinitionRequest.class,
			libghidra.DeleteFunctionDefinitionRequest.getDefaultInstance());
		var decoded = FunctionDeletionRpcCodec.request(proto);
		var report = callbacks.deleteFunctionDefinition(decoded);
		FunctionDeletionRpcCodec.requireSuccess(report, decoded);
		return ok(FunctionDeletionRpcCodec.report(report), 0L);
	}

	private libghidra.RpcResponse functionsRenameFunction(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.RenameFunctionRequest protoRequest = unpackPayload(request,
			libghidra.RenameFunctionRequest.class,
			libghidra.RenameFunctionRequest.getDefaultInstance());
		FunctionsContract.RenameFunctionResponse response = callbacks.renameFunction(
			new FunctionsContract.RenameFunctionRequest(
				protoRequest.getAddress(),
				protoRequest.getNewName(),
				protoRequest.hasExpectedContext() ? new SessionContract.ExpectedProgramContext(
					protoRequest.getExpectedContext().getBindingId(),
					protoRequest.getExpectedContext().hasModificationNumber()
						? protoRequest.getExpectedContext().getModificationNumber() : null) : null));
		requireEffect(response != null && response.renamed(),
			response != null ? response.errorCode() : null,
			response != null ? response.errorMessage() : null,
			"RenameFunction");
		var proto = libghidra.RenameFunctionResponse.newBuilder()
			.setRenamed(response.renamed()).setName(nullable(response.name()));
		if (response.receipt() != null) {
			var receipt = response.receipt();
			var context = libghidra.ExpectedProgramContext.newBuilder().setBindingId(receipt.effectContext().bindingId());
			if (receipt.effectContext().modificationNumber() != null)
				context.setModificationNumber(receipt.effectContext().modificationNumber());
			proto.setReceipt(libghidra.FunctionMutationReceipt.newBuilder().setEffectContext(context)
				.setSubjectSymbolId(receipt.subjectSymbolId()).setEntryAddress(receipt.entryAddress())
				.setAddressSpaceName(receipt.addressSpaceName()));
		}
		return ok(proto.build(), 0L);
	}

	private libghidra.RpcResponse functionsListBasicBlocks(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListBasicBlocksRequest protoRequest = unpackPayload(request,
			libghidra.ListBasicBlocksRequest.class,
			libghidra.ListBasicBlocksRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		FunctionsContract.ListBasicBlocksResponse response = callbacks.listBasicBlocks(
			new FunctionsContract.ListBasicBlocksRequest(
				start, end, limit, offset));
		libghidra.ListBasicBlocksResponse.Builder out =
			libghidra.ListBasicBlocksResponse.newBuilder();
		if (response != null && response.blocks() != null) {
			for (FunctionsContract.BasicBlockRecord row : response.blocks()) {
				out.addBlocks(libghidra.BasicBlockRecord.newBuilder()
					.setFunctionEntry(row.functionEntry())
					.setStartAddress(row.startAddress())
					.setEndAddress(row.endAddress())
					.setInDegree(row.inDegree())
					.setOutDegree(row.outDegree())
					.build());
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse functionsListCFGEdges(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListCFGEdgesRequest protoRequest = unpackPayload(request,
			libghidra.ListCFGEdgesRequest.class,
			libghidra.ListCFGEdgesRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		FunctionsContract.ListCFGEdgesResponse response = callbacks.listCFGEdges(
			new FunctionsContract.ListCFGEdgesRequest(
				start, end, limit, offset));
		libghidra.ListCFGEdgesResponse.Builder out =
			libghidra.ListCFGEdgesResponse.newBuilder();
		if (response != null && response.edges() != null) {
			for (FunctionsContract.CFGEdgeRecord row : response.edges()) {
				out.addEdges(libghidra.CFGEdgeRecord.newBuilder()
					.setFunctionEntry(row.functionEntry())
					.setSrcBlockStart(row.srcBlockStart())
					.setDstBlockStart(row.dstBlockStart())
					.setEdgeKind(row.edgeKind() != null ? row.edgeKind() : "")
					.build());
			}
		}
		return ok(out.build(), 0L);
	}

	// ── Function tags ─────────────────────────────────────────────────────

	private libghidra.RpcResponse functionsListFunctionTags(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListFunctionTagsRequest protoRequest = unpackPayload(request,
			libghidra.ListFunctionTagsRequest.class,
			libghidra.ListFunctionTagsRequest.getDefaultInstance());
		FunctionsContract.ListFunctionTagsResponse response = callbacks.listFunctionTags(
			new FunctionsContract.ListFunctionTagsRequest(
				));
		libghidra.ListFunctionTagsResponse.Builder out =
			libghidra.ListFunctionTagsResponse.newBuilder();
		if (response != null && response.tags() != null) {
			for (FunctionsContract.FunctionTagRecord row : response.tags()) {
				out.addTags(libghidra.FunctionTagRecord.newBuilder()
					.setName(row.name() != null ? row.name() : "")
					.setComment(row.comment() != null ? row.comment() : "")
					.build());
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse functionsCreateFunctionTag(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.CreateFunctionTagRequest protoRequest = unpackPayload(request,
			libghidra.CreateFunctionTagRequest.class,
			libghidra.CreateFunctionTagRequest.getDefaultInstance());
		FunctionsContract.CreateFunctionTagResponse response = callbacks.createFunctionTag(
			new FunctionsContract.CreateFunctionTagRequest(
				protoRequest.getName(),
				protoRequest.getComment()));
		requireEffect(response != null && response.created(), "CreateFunctionTag");
		return ok(libghidra.CreateFunctionTagResponse.newBuilder()
			.setCreated(response != null && response.created())
			.build(), 0L);
	}

	private libghidra.RpcResponse functionsDeleteFunctionTag(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.DeleteFunctionTagRequest protoRequest = unpackPayload(request,
			libghidra.DeleteFunctionTagRequest.class,
			libghidra.DeleteFunctionTagRequest.getDefaultInstance());
		FunctionsContract.DeleteFunctionTagResponse response = callbacks.deleteFunctionTag(
			new FunctionsContract.DeleteFunctionTagRequest(
				protoRequest.getName()));
		requireEffect(response != null && response.deleted(), "DeleteFunctionTag");
		return ok(libghidra.DeleteFunctionTagResponse.newBuilder()
			.setDeleted(response != null && response.deleted())
			.build(), 0L);
	}

	private libghidra.RpcResponse functionsListFunctionTagMappings(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListFunctionTagMappingsRequest protoRequest = unpackPayload(request,
			libghidra.ListFunctionTagMappingsRequest.class,
			libghidra.ListFunctionTagMappingsRequest.getDefaultInstance());
		FunctionsContract.ListFunctionTagMappingsResponse response = callbacks.listFunctionTagMappings(
			new FunctionsContract.ListFunctionTagMappingsRequest(
				protoRequest.getFunctionEntry()));
		libghidra.ListFunctionTagMappingsResponse.Builder out =
			libghidra.ListFunctionTagMappingsResponse.newBuilder();
		if (response != null && response.mappings() != null) {
			for (FunctionsContract.FunctionTagMappingRecord row : response.mappings()) {
				out.addMappings(libghidra.FunctionTagMappingRecord.newBuilder()
					.setFunctionEntry(row.functionEntry())
					.setTagName(row.tagName() != null ? row.tagName() : "")
					.build());
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse functionsTagFunction(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.TagFunctionRequest protoRequest = unpackPayload(request,
			libghidra.TagFunctionRequest.class,
			libghidra.TagFunctionRequest.getDefaultInstance());
		FunctionsContract.TagFunctionResponse response = callbacks.tagFunction(
			new FunctionsContract.TagFunctionRequest(
				protoRequest.getFunctionEntry(),
				protoRequest.getTagName()));
		requireEffect(response != null && response.updated(), "TagFunction");
		return ok(libghidra.TagFunctionResponse.newBuilder()
			.setUpdated(response != null && response.updated())
			.build(), 0L);
	}

	private libghidra.RpcResponse functionsUntagFunction(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.UntagFunctionRequest protoRequest = unpackPayload(request,
			libghidra.UntagFunctionRequest.class,
			libghidra.UntagFunctionRequest.getDefaultInstance());
		FunctionsContract.UntagFunctionResponse response = callbacks.untagFunction(
			new FunctionsContract.UntagFunctionRequest(
				protoRequest.getFunctionEntry(),
				protoRequest.getTagName()));
		requireEffect(response != null && response.updated(), "UntagFunction");
		return ok(libghidra.UntagFunctionResponse.newBuilder()
			.setUpdated(response != null && response.updated())
			.build(), 0L);
	}

	private libghidra.RpcResponse functionsListSwitchTables(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListSwitchTablesRequest protoRequest = unpackPayload(request,
			libghidra.ListSwitchTablesRequest.class,
			libghidra.ListSwitchTablesRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		FunctionsContract.ListSwitchTablesResponse response = callbacks.listSwitchTables(
			new FunctionsContract.ListSwitchTablesRequest(start, end, limit, offset));
		libghidra.ListSwitchTablesResponse.Builder out =
			libghidra.ListSwitchTablesResponse.newBuilder();
		if (response != null && response.switchTables() != null) {
			for (FunctionsContract.SwitchTableRecord row : response.switchTables()) {
				libghidra.SwitchTableRecord.Builder rec = libghidra.SwitchTableRecord.newBuilder()
					.setFunctionEntry(row.functionEntry())
					.setSwitchAddress(row.switchAddress())
					.setCaseCount(row.caseCount())
					.setDefaultAddress(row.defaultAddress());
				if (row.cases() != null) {
					for (FunctionsContract.SwitchCaseRecord c : row.cases()) {
						rec.addCases(libghidra.SwitchCaseRecord.newBuilder()
							.setValue(c.value())
							.setTargetAddress(c.targetAddress())
							.build());
					}
				}
				out.addSwitchTables(rec.build());
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse functionsListDominators(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListDominatorsRequest protoRequest = unpackPayload(request,
			libghidra.ListDominatorsRequest.class,
			libghidra.ListDominatorsRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		FunctionsContract.ListDominatorsResponse response = callbacks.listDominators(
			new FunctionsContract.ListDominatorsRequest(start, end, limit, offset));
		libghidra.ListDominatorsResponse.Builder out =
			libghidra.ListDominatorsResponse.newBuilder();
		if (response != null && response.dominators() != null) {
			for (FunctionsContract.DominatorRecord row : response.dominators()) {
				out.addDominators(libghidra.DominatorRecord.newBuilder()
					.setFunctionEntry(row.functionEntry())
					.setBlockAddress(row.blockAddress())
					.setIdomAddress(row.idomAddress())
					.setDepth(row.depth())
					.setIsEntry(row.isEntry())
					.build());
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse functionsListPostDominators(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListPostDominatorsRequest protoRequest = unpackPayload(request,
			libghidra.ListPostDominatorsRequest.class,
			libghidra.ListPostDominatorsRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		FunctionsContract.ListPostDominatorsResponse response = callbacks.listPostDominators(
			new FunctionsContract.ListPostDominatorsRequest(start, end, limit, offset));
		libghidra.ListPostDominatorsResponse.Builder out =
			libghidra.ListPostDominatorsResponse.newBuilder();
		if (response != null && response.postDominators() != null) {
			for (FunctionsContract.PostDominatorRecord row : response.postDominators()) {
				out.addPostDominators(libghidra.PostDominatorRecord.newBuilder()
					.setFunctionEntry(row.functionEntry())
					.setBlockAddress(row.blockAddress())
					.setIpdomAddress(row.ipdomAddress())
					.setDepth(row.depth())
					.setIsExit(row.isExit())
					.build());
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse functionsListLoops(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListLoopsRequest protoRequest = unpackPayload(request,
			libghidra.ListLoopsRequest.class,
			libghidra.ListLoopsRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		FunctionsContract.ListLoopsResponse response = callbacks.listLoops(
			new FunctionsContract.ListLoopsRequest(start, end, limit, offset));
		libghidra.ListLoopsResponse.Builder out =
			libghidra.ListLoopsResponse.newBuilder();
		if (response != null && response.loops() != null) {
			for (FunctionsContract.LoopRecord row : response.loops()) {
				out.addLoops(libghidra.LoopRecord.newBuilder()
					.setFunctionEntry(row.functionEntry())
					.setHeaderAddress(row.headerAddress())
					.setBackEdgeSource(row.backEdgeSource())
					.setLoopKind(row.loopKind() != null ? row.loopKind() : "")
					.setBlockCount(row.blockCount())
					.setDepth(row.depth())
					.build());
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse functionsListFunctionFrames(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListFunctionFramesRequest protoRequest = unpackPayload(request,
			libghidra.ListFunctionFramesRequest.class,
			libghidra.ListFunctionFramesRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		FunctionsContract.ListFunctionFramesResponse response = callbacks.listFunctionFrames(
			new FunctionsContract.ListFunctionFramesRequest(start, end, limit, offset));
		libghidra.ListFunctionFramesResponse.Builder out =
			libghidra.ListFunctionFramesResponse.newBuilder();
		if (response != null && response.frames() != null) {
			for (FunctionsContract.FunctionFrameRecord row : response.frames()) {
				libghidra.FunctionFrameRecord.Builder rec = libghidra.FunctionFrameRecord.newBuilder()
					.setFunctionEntry(row.functionEntry())
					.setFrameSize(row.frameSize())
					.setLocalSize(row.localSize())
					.setParameterSize(row.parameterSize())
					.setParameterOffset(row.parameterOffset())
					.setReturnAddressOffset(row.returnAddressOffset())
					.setGrowsNegative(row.growsNegative())
					.setStackPointerRegister(
						row.stackPointerRegister() != null ? row.stackPointerRegister() : "");
				if (row.stackVariables() != null) {
					for (FunctionsContract.StackVariableRecord v : row.stackVariables()) {
						rec.addStackVariables(libghidra.StackVariableRecord.newBuilder()
							.setVarId(v.varId() != null ? v.varId() : "")
							.setName(v.name() != null ? v.name() : "")
							.setDataType(v.dataType() != null ? v.dataType() : "")
							.setStackOffset(v.stackOffset())
							.setSize(v.size())
							.setIsParameter(v.isParameter())
							.setFirstUseOffset(v.firstUseOffset())
							.setSourceType(v.sourceType() != null ? v.sourceType() : "")
							.build());
					}
				}
				out.addFrames(rec.build());
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse symbolsGetSymbol(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.GetSymbolRequest protoRequest = unpackPayload(request,
			libghidra.GetSymbolRequest.class,
			libghidra.GetSymbolRequest.getDefaultInstance());
		SymbolsContract.GetSymbolResponse response = callbacks.getSymbol(
			new SymbolsContract.GetSymbolRequest(
				protoRequest.getAddress()));
		// Only set the symbol field when there is a real symbol. Setting it to a
		// default instance would make GetSymbolResponse.hasSymbol() true on the
		// client, turning a not-found into a phantom empty symbol.
		SymbolsContract.SymbolRecord row = response != null ? response.symbol() : null;
		libghidra.GetSymbolResponse.Builder proto = libghidra.GetSymbolResponse.newBuilder();
		if (row != null) {
			proto.setSymbol(toSymbolRecord(row));
		}
		return ok(proto.build(), 0L);
	}

	private libghidra.RpcResponse symbolsListSymbols(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListSymbolsRequest protoRequest = unpackPayload(request,
			libghidra.ListSymbolsRequest.class,
			libghidra.ListSymbolsRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		SymbolsContract.ListSymbolsResponse response = callbacks.listSymbols(
			new SymbolsContract.ListSymbolsRequest(
				start,
				end,
				limit,
				offset));
		libghidra.ListSymbolsResponse.Builder out = libghidra.ListSymbolsResponse.newBuilder();
		if (response != null && response.symbols() != null) {
			for (SymbolsContract.SymbolRecord row : response.symbols()) {
				out.addSymbols(toSymbolRecord(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse symbolsCreateLabel(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.CreateLabelRequest protoRequest = unpackPayload(request,
			libghidra.CreateLabelRequest.class,
			libghidra.CreateLabelRequest.getDefaultInstance());
		SymbolsContract.CreateLabelResponse response = callbacks.createLabel(
			new SymbolsContract.CreateLabelRequest(
				protoRequest.getAddress(),
				protoRequest.getName()));
		requireEffect(response != null && response.created() && response.symbol() != null,
			"CreateLabel");
		return ok(libghidra.CreateLabelResponse.newBuilder()
			.setCreated(true)
			.setSymbol(toSymbolRecord(response.symbol()))
			.build(), 0L);
	}

	private libghidra.RpcResponse symbolsRenameSymbol(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.RenameSymbolRequest protoRequest = unpackPayload(request,
			libghidra.RenameSymbolRequest.class,
			libghidra.RenameSymbolRequest.getDefaultInstance());
		SymbolsContract.RenameSymbolResponse response = callbacks.renameSymbol(
			new SymbolsContract.RenameSymbolRequest(
				protoRequest.getAddress(),
				protoRequest.getNewName(),
				protoRequest.hasOldName() ? protoRequest.getOldName() : null));
		requireEffect(response != null && response.renamed(), "RenameSymbol");
		libghidra.RenameSymbolResponse proto = libghidra.RenameSymbolResponse.newBuilder()
			.setRenamed(response != null && response.renamed())
			.setName(nullable(response != null ? response.name() : null))
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse symbolsDeleteSymbol(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.DeleteSymbolRequest protoRequest = unpackPayload(request,
			libghidra.DeleteSymbolRequest.class,
			libghidra.DeleteSymbolRequest.getDefaultInstance());
		SymbolsContract.DeleteSymbolResponse response = callbacks.deleteSymbol(
			new SymbolsContract.DeleteSymbolRequest(
				protoRequest.getAddress(),
				protoRequest.getName()));
		requireEffect(response != null && response.deleted(), "DeleteSymbol");
		libghidra.DeleteSymbolResponse proto = libghidra.DeleteSymbolResponse.newBuilder()
			.setDeleted(response != null && response.deleted())
			.setDeletedCount(response != null ? response.deletedCount() : 0)
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse xrefsListXrefs(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListXrefsRequest protoRequest = unpackPayload(request,
			libghidra.ListXrefsRequest.class,
			libghidra.ListXrefsRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		XrefsContract.ListXrefsResponse response = callbacks.listXrefs(
			new XrefsContract.ListXrefsRequest(
				start,
				end,
				limit,
				offset,
				protoRequest.getExactToAddress(),
				protoRequest.getToAddress(),
				protoRequest.getExactFromFunction(),
				protoRequest.getFunctionAddress(),
				protoRequest.getExactToFunction(),
				protoRequest.getToFunctionAddress(),
				protoRequest.getToExternal()));
		libghidra.ListXrefsResponse.Builder out = libghidra.ListXrefsResponse.newBuilder();
		if (response != null && response.xrefs() != null) {
			for (XrefsContract.XrefRecord row : response.xrefs()) {
				out.addXrefs(toXrefRecord(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse decompilerDecompileFunction(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.DecompileFunctionRequest protoRequest = unpackPayload(request,
			libghidra.DecompileFunctionRequest.class,
			libghidra.DecompileFunctionRequest.getDefaultInstance());
		DecompilerContract.DecompileFunctionResponse response = callbacks.decompileFunction(
			new DecompilerContract.DecompileFunctionRequest(
				protoRequest.getAddress(),
				(int) protoRequest.getTimeoutMs()));
		// Not found (no function contains the address) leaves the field unset, so
		// the client sees has_decompilation() == false -- never a blank record.
		libghidra.DecompileFunctionResponse.Builder proto =
			libghidra.DecompileFunctionResponse.newBuilder();
		if (response != null && response.decompilation() != null) {
			proto.setDecompilation(toDecompileRecord(response.decompilation()));
		}
		return ok(proto.build(), 0L);
	}

	private libghidra.RpcResponse decompilerGetPcode(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.GetPcodeRequest protoRequest = unpackPayload(request,
			libghidra.GetPcodeRequest.class,
			libghidra.GetPcodeRequest.getDefaultInstance());
		DecompilerContract.GetPcodeResponse response = callbacks.getPcode(
			new DecompilerContract.GetPcodeRequest(
				protoRequest.getAddress(),
				(int) protoRequest.getTimeoutMs(),
				protoRequest.getMaturity() == libghidra.PcodeMaturity.PCODE_MATURITY_RAW
					? DecompilerContract.PcodeMaturity.RAW
					: DecompilerContract.PcodeMaturity.HIGH));
		libghidra.GetPcodeResponse.Builder out = libghidra.GetPcodeResponse.newBuilder();
		if (response != null && response.pcode() != null) {
			out.setPcode(toProtoPcodeRecord(response.pcode()));
		}
		return ok(out.build(), 0L);
	}

	private static libghidra.PcodeRecord toProtoPcodeRecord(DecompilerContract.PcodeRecord rec) {
		libghidra.PcodeRecord.Builder b = libghidra.PcodeRecord.newBuilder()
			.setFunctionEntryAddress(rec.functionEntryAddress())
			.setCompleted(rec.completed())
			.setMaturity(rec.maturity() == DecompilerContract.PcodeMaturity.RAW
				? libghidra.PcodeMaturity.PCODE_MATURITY_RAW
				: libghidra.PcodeMaturity.PCODE_MATURITY_HIGH);
		if (rec.errorMessage() != null) {
			b.setErrorMessage(rec.errorMessage());
		}
		if (rec.ops() != null) {
			for (DecompilerContract.PcodeOpRecord op : rec.ops()) {
				libghidra.PcodeOpRecord.Builder ob = libghidra.PcodeOpRecord.newBuilder()
					.setSeq(op.seq())
					.setAddr(op.address())
					.setHasAddress(op.hasAddress());
				if (op.op() != null) {
					ob.setOp(op.op());
				}
				if (op.hasOutput() && op.output() != null) {
					ob.setOutput(toProtoVarnode(op.output()));
				}
				if (op.inputs() != null) {
					for (DecompilerContract.VarnodeRecord in : op.inputs()) {
						ob.addInputs(toProtoVarnode(in));
					}
				}
				b.addOps(ob.build());
			}
		}
		return b.build();
	}

	private static libghidra.VarnodeRecord toProtoVarnode(DecompilerContract.VarnodeRecord vn) {
		libghidra.VarnodeRecord.Builder b = libghidra.VarnodeRecord.newBuilder()
			.setOffset(vn.offset())
			.setSize(vn.size());
		if (vn.space() != null) {
			b.setSpace(vn.space());
		}
		if (vn.kind() != null) {
			b.setKind(vn.kind());
		}
		return b.build();
	}

	private libghidra.RpcResponse decompilerListDecompilations(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListDecompilationsRequest protoRequest = unpackPayload(request,
			libghidra.ListDecompilationsRequest.class,
			libghidra.ListDecompilationsRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		DecompilerContract.ListDecompilationsResponse response = callbacks.listDecompilations(
			new DecompilerContract.ListDecompilationsRequest(
				start,
				end,
				limit,
				offset,
				(int) protoRequest.getTimeoutMs()));
		libghidra.ListDecompilationsResponse.Builder out =
			libghidra.ListDecompilationsResponse.newBuilder();
		if (response != null && response.decompilations() != null) {
			for (DecompilerContract.DecompileRecord row : response.decompilations()) {
				out.addDecompilations(toDecompileRecord(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse listingGetInstruction(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.GetInstructionRequest protoRequest = unpackPayload(request,
			libghidra.GetInstructionRequest.class,
			libghidra.GetInstructionRequest.getDefaultInstance());
		ListingContract.GetInstructionResponse response = callbacks.getInstruction(
			new ListingContract.GetInstructionRequest(
				protoRequest.getAddress()));
		// Not found (no instruction starts at the address) leaves the field unset.
		libghidra.GetInstructionResponse.Builder proto = libghidra.GetInstructionResponse.newBuilder();
		if (response != null && response.instruction() != null) {
			proto.setInstruction(toInstructionRecord(response.instruction()));
		}
		return ok(proto.build(), 0L);
	}

	private libghidra.RpcResponse listingListInstructions(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListInstructionsRequest protoRequest = unpackPayload(request,
			libghidra.ListInstructionsRequest.class,
			libghidra.ListInstructionsRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		ListingContract.ListInstructionsResponse response = callbacks.listInstructions(
			new ListingContract.ListInstructionsRequest(
				start,
				end,
				limit,
				offset));
		libghidra.ListInstructionsResponse.Builder out =
			libghidra.ListInstructionsResponse.newBuilder();
		if (response != null && response.instructions() != null) {
			for (ListingContract.InstructionRecord row : response.instructions()) {
				out.addInstructions(toInstructionRecord(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse listingListInstructionOperands(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListInstructionOperandsRequest protoRequest = unpackPayload(request,
			libghidra.ListInstructionOperandsRequest.class,
			libghidra.ListInstructionOperandsRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		ListingContract.ListInstructionOperandsResponse response = callbacks.listInstructionOperands(
			new ListingContract.ListInstructionOperandsRequest(
				start,
				end,
				limit,
				offset));
		libghidra.ListInstructionOperandsResponse.Builder out =
			libghidra.ListInstructionOperandsResponse.newBuilder();
		if (response != null && response.operands() != null) {
			for (ListingContract.InstructionOperandRecord row : response.operands()) {
				out.addOperands(toInstructionOperandRecord(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse listingGetComments(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.GetCommentsRequest protoRequest = unpackPayload(request,
			libghidra.GetCommentsRequest.class,
			libghidra.GetCommentsRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		ListingContract.GetCommentsResponse response = callbacks.getComments(
			new ListingContract.GetCommentsRequest(
				start,
				end,
				limit,
				offset));
		libghidra.GetCommentsResponse.Builder out = libghidra.GetCommentsResponse.newBuilder();
		if (response != null && response.comments() != null) {
			for (ListingContract.CommentRecord row : response.comments()) {
				out.addComments(toCommentRecord(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse listingSetComment(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.SetCommentRequest protoRequest = unpackPayload(request,
			libghidra.SetCommentRequest.class,
			libghidra.SetCommentRequest.getDefaultInstance());
		ListingContract.SetCommentResponse response = callbacks.setComment(
			new ListingContract.SetCommentRequest(
				protoRequest.getAddress(),
				toCommentKind(protoRequest.getKind()),
				protoRequest.getText()));
		requireEffect(response != null && response.updated(),
			response != null ? response.errorCode() : null,
			response != null ? response.errorMessage() : null,
			"SetComment");
		libghidra.SetCommentResponse proto = libghidra.SetCommentResponse.newBuilder()
			.setUpdated(response != null && response.updated())
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse listingDeleteComment(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.DeleteCommentRequest protoRequest = unpackPayload(request,
			libghidra.DeleteCommentRequest.class,
			libghidra.DeleteCommentRequest.getDefaultInstance());
		ListingContract.DeleteCommentResponse response = callbacks.deleteComment(
			new ListingContract.DeleteCommentRequest(
				protoRequest.getAddress(),
				toCommentKind(protoRequest.getKind())));
		requireEffect(response != null && response.deleted(),
			response != null ? response.errorCode() : null,
			response != null ? response.errorMessage() : null,
			"DeleteComment");
		libghidra.DeleteCommentResponse proto =
			libghidra.DeleteCommentResponse.newBuilder()
				.setDeleted(response != null && response.deleted())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse listingRenameDataItem(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.RenameDataItemRequest protoRequest = unpackPayload(request,
			libghidra.RenameDataItemRequest.class,
			libghidra.RenameDataItemRequest.getDefaultInstance());
		ListingContract.RenameDataItemResponse response = callbacks.renameDataItem(
			new ListingContract.RenameDataItemRequest(
				protoRequest.getAddress(),
				protoRequest.getNewName()));
		requireEffect(response != null && response.updated(), "RenameDataItem");
		libghidra.RenameDataItemResponse proto =
			libghidra.RenameDataItemResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.setName(nullable(response != null ? response.name() : null))
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse listingDeleteDataItem(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.DeleteDataItemRequest protoRequest = unpackPayload(request,
			libghidra.DeleteDataItemRequest.class,
			libghidra.DeleteDataItemRequest.getDefaultInstance());
		ListingContract.DeleteDataItemResponse response = callbacks.deleteDataItem(
			new ListingContract.DeleteDataItemRequest(
				protoRequest.getAddress()));
		requireEffect(response != null && response.deleted(), "DeleteDataItem");
		libghidra.DeleteDataItemResponse proto =
			libghidra.DeleteDataItemResponse.newBuilder()
				.setDeleted(response != null && response.deleted())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse listingListDataItems(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListDataItemsRequest protoRequest = unpackPayload(request,
			libghidra.ListDataItemsRequest.class,
			libghidra.ListDataItemsRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		ListingContract.ListDataItemsResponse response = callbacks.listDataItems(
			new ListingContract.ListDataItemsRequest(
				start,
				end,
				limit,
				offset));
		libghidra.ListDataItemsResponse.Builder out =
			libghidra.ListDataItemsResponse.newBuilder();
		if (response != null && response.dataItems() != null) {
			for (ListingContract.DataItemRecord row : response.dataItems()) {
				out.addDataItems(toDataItemRecord(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse listingListBookmarks(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListBookmarksRequest protoRequest = unpackPayload(request,
			libghidra.ListBookmarksRequest.class,
			libghidra.ListBookmarksRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		ListingContract.ListBookmarksResponse response = callbacks.listBookmarks(
			new ListingContract.ListBookmarksRequest(
				start,
				end,
				limit,
				offset,
				protoRequest.getTypeFilter(),
				protoRequest.getCategoryFilter()));
		libghidra.ListBookmarksResponse.Builder out =
			libghidra.ListBookmarksResponse.newBuilder();
		if (response != null && response.bookmarks() != null) {
			for (ListingContract.BookmarkRecord row : response.bookmarks()) {
				out.addBookmarks(toBookmarkRecord(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse listingAddBookmark(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.AddBookmarkRequest protoRequest = unpackPayload(request,
			libghidra.AddBookmarkRequest.class,
			libghidra.AddBookmarkRequest.getDefaultInstance());
		ListingContract.AddBookmarkResponse response = callbacks.addBookmark(
			new ListingContract.AddBookmarkRequest(
				protoRequest.getAddress(),
				protoRequest.getType(),
				protoRequest.getCategory(),
				protoRequest.getComment()));
		requireEffect(response != null && response.updated(), "AddBookmark");
		libghidra.AddBookmarkResponse proto = libghidra.AddBookmarkResponse.newBuilder()
			.setUpdated(response != null && response.updated())
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse listingDeleteBookmark(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.DeleteBookmarkRequest protoRequest = unpackPayload(request,
			libghidra.DeleteBookmarkRequest.class,
			libghidra.DeleteBookmarkRequest.getDefaultInstance());
		ListingContract.DeleteBookmarkResponse response = callbacks.deleteBookmark(
			new ListingContract.DeleteBookmarkRequest(
				protoRequest.getAddress(),
				protoRequest.getType(),
				protoRequest.getCategory()));
		requireEffect(response != null && response.deleted(), "DeleteBookmark");
		libghidra.DeleteBookmarkResponse proto =
			libghidra.DeleteBookmarkResponse.newBuilder()
				.setDeleted(response != null && response.deleted())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse listingListBreakpoints(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListBreakpointsRequest protoRequest = unpackPayload(request,
			libghidra.ListBreakpointsRequest.class,
			libghidra.ListBreakpointsRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		ListingContract.ListBreakpointsResponse response = callbacks.listBreakpoints(
			new ListingContract.ListBreakpointsRequest(
				start,
				end,
				limit,
				offset,
				protoRequest.getKindFilter(),
				protoRequest.getGroupFilter()));
		libghidra.ListBreakpointsResponse.Builder out =
			libghidra.ListBreakpointsResponse.newBuilder();
		if (response != null && response.breakpoints() != null) {
			for (ListingContract.BreakpointRecord row : response.breakpoints()) {
				out.addBreakpoints(toBreakpointRecord(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse listingAddBreakpoint(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.AddBreakpointRequest protoRequest = unpackPayload(request,
			libghidra.AddBreakpointRequest.class,
			libghidra.AddBreakpointRequest.getDefaultInstance());
		ListingContract.AddBreakpointResponse response = callbacks.addBreakpoint(
			new ListingContract.AddBreakpointRequest(
				protoRequest.getAddress(),
				protoRequest.getKind(),
				protoRequest.getSize(),
				protoRequest.getEnabled(),
				protoRequest.getCondition(),
				protoRequest.getGroup()));
		requireEffect(response != null && response.updated(), "AddBreakpoint");
		libghidra.AddBreakpointResponse proto = libghidra.AddBreakpointResponse.newBuilder()
			.setUpdated(response != null && response.updated())
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse listingSetBreakpointEnabled(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.SetBreakpointEnabledRequest protoRequest = unpackPayload(request,
			libghidra.SetBreakpointEnabledRequest.class,
			libghidra.SetBreakpointEnabledRequest.getDefaultInstance());
		ListingContract.SetBreakpointEnabledResponse response = callbacks.setBreakpointEnabled(
			new ListingContract.SetBreakpointEnabledRequest(
				protoRequest.getAddress(),
				protoRequest.getEnabled()));
		requireEffect(response != null && response.updated(), "SetBreakpointEnabled");
		libghidra.SetBreakpointEnabledResponse proto =
			libghidra.SetBreakpointEnabledResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse listingSetBreakpointKind(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.SetBreakpointKindRequest protoRequest = unpackPayload(request,
			libghidra.SetBreakpointKindRequest.class,
			libghidra.SetBreakpointKindRequest.getDefaultInstance());
		ListingContract.SetBreakpointKindResponse response = callbacks.setBreakpointKind(
			new ListingContract.SetBreakpointKindRequest(
				protoRequest.getAddress(),
				protoRequest.getKind()));
		requireEffect(response != null && response.updated(), "SetBreakpointKind");
		libghidra.SetBreakpointKindResponse proto =
			libghidra.SetBreakpointKindResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse listingSetBreakpointSize(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.SetBreakpointSizeRequest protoRequest = unpackPayload(request,
			libghidra.SetBreakpointSizeRequest.class,
			libghidra.SetBreakpointSizeRequest.getDefaultInstance());
		ListingContract.SetBreakpointSizeResponse response = callbacks.setBreakpointSize(
			new ListingContract.SetBreakpointSizeRequest(
				protoRequest.getAddress(),
				protoRequest.getSize()));
		requireEffect(response != null && response.updated(), "SetBreakpointSize");
		libghidra.SetBreakpointSizeResponse proto =
			libghidra.SetBreakpointSizeResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse listingSetBreakpointCondition(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.SetBreakpointConditionRequest protoRequest = unpackPayload(request,
			libghidra.SetBreakpointConditionRequest.class,
			libghidra.SetBreakpointConditionRequest.getDefaultInstance());
		ListingContract.SetBreakpointConditionResponse response = callbacks.setBreakpointCondition(
			new ListingContract.SetBreakpointConditionRequest(
				protoRequest.getAddress(),
				protoRequest.getCondition()));
		requireEffect(response != null && response.updated(), "SetBreakpointCondition");
		libghidra.SetBreakpointConditionResponse proto =
			libghidra.SetBreakpointConditionResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse listingSetBreakpointGroup(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.SetBreakpointGroupRequest protoRequest = unpackPayload(request,
			libghidra.SetBreakpointGroupRequest.class,
			libghidra.SetBreakpointGroupRequest.getDefaultInstance());
		ListingContract.SetBreakpointGroupResponse response = callbacks.setBreakpointGroup(
			new ListingContract.SetBreakpointGroupRequest(
				protoRequest.getAddress(),
				protoRequest.getGroup()));
		requireEffect(response != null && response.updated(), "SetBreakpointGroup");
		libghidra.SetBreakpointGroupResponse proto =
			libghidra.SetBreakpointGroupResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse listingDeleteBreakpoint(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.DeleteBreakpointRequest protoRequest = unpackPayload(request,
			libghidra.DeleteBreakpointRequest.class,
			libghidra.DeleteBreakpointRequest.getDefaultInstance());
		ListingContract.DeleteBreakpointResponse response = callbacks.deleteBreakpoint(
			new ListingContract.DeleteBreakpointRequest(
				protoRequest.getAddress()));
		requireEffect(response != null && response.deleted(), "DeleteBreakpoint");
		libghidra.DeleteBreakpointResponse proto =
			libghidra.DeleteBreakpointResponse.newBuilder()
				.setDeleted(response != null && response.deleted())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse listingListDefinedStrings(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListDefinedStringsRequest protoRequest = unpackPayload(request,
			libghidra.ListDefinedStringsRequest.class,
			libghidra.ListDefinedStringsRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		ListingContract.ListDefinedStringsResponse response = callbacks.listDefinedStrings(
			new ListingContract.ListDefinedStringsRequest(
				start, end, limit, offset));
		libghidra.ListDefinedStringsResponse.Builder out =
			libghidra.ListDefinedStringsResponse.newBuilder();
		if (response != null && response.strings() != null) {
			for (ListingContract.DefinedStringRecord row : response.strings()) {
				out.addStrings(libghidra.DefinedStringRecord.newBuilder()
					.setAddress(row.address())
					.setValue(row.value() != null ? row.value() : "")
					.setLength(row.length())
					.setDataType(row.dataType() != null ? row.dataType() : "")
					.setEncoding(row.encoding() != null ? row.encoding() : "")
					.build());
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse typesGetType(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.GetTypeRequest protoRequest = unpackPayload(request,
			libghidra.GetTypeRequest.class,
			libghidra.GetTypeRequest.getDefaultInstance());
		TypesContract.GetTypeResponse response = callbacks.getType(
			new TypesContract.GetTypeRequest(
				protoRequest.getPath()));
		// Not found (no type at that path or name) leaves the field unset.
		libghidra.GetTypeResponse.Builder proto = libghidra.GetTypeResponse.newBuilder();
		if (response != null && response.type() != null) {
			proto.setType(toTypeRecord(response.type()));
		}
		return ok(proto.build(), 0L);
	}

	private libghidra.RpcResponse typesListTypes(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListTypesRequest protoRequest = unpackPayload(request,
			libghidra.ListTypesRequest.class,
			libghidra.ListTypesRequest.getDefaultInstance());
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		TypesContract.ListTypesResponse response = callbacks.listTypes(
			new TypesContract.ListTypesRequest(
				protoRequest.getQuery(),
				limit,
				offset));
		libghidra.ListTypesResponse.Builder out = libghidra.ListTypesResponse.newBuilder();
		if (response != null && response.types() != null) {
			for (TypesContract.TypeRecord row : response.types()) {
				out.addTypes(toTypeRecord(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse typesListTypeAliases(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListTypeAliasesRequest protoRequest = unpackPayload(request,
			libghidra.ListTypeAliasesRequest.class,
			libghidra.ListTypeAliasesRequest.getDefaultInstance());
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		TypesContract.ListTypeAliasesResponse response = callbacks.listTypeAliases(
			new TypesContract.ListTypeAliasesRequest(
				protoRequest.getQuery(),
				limit,
				offset));
		libghidra.ListTypeAliasesResponse.Builder out =
			libghidra.ListTypeAliasesResponse.newBuilder();
		if (response != null && response.aliases() != null) {
			for (TypesContract.TypeAliasRecord row : response.aliases()) {
				out.addAliases(toTypeAliasRecord(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse typesListTypeUnions(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListTypeUnionsRequest protoRequest = unpackPayload(request,
			libghidra.ListTypeUnionsRequest.class,
			libghidra.ListTypeUnionsRequest.getDefaultInstance());
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		TypesContract.ListTypeUnionsResponse response = callbacks.listTypeUnions(
			new TypesContract.ListTypeUnionsRequest(
				protoRequest.getQuery(),
				limit,
				offset));
		libghidra.ListTypeUnionsResponse.Builder out =
			libghidra.ListTypeUnionsResponse.newBuilder();
		if (response != null && response.unions() != null) {
			for (TypesContract.TypeUnionRecord row : response.unions()) {
				out.addUnions(toTypeUnionRecord(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse typesListTypeEnums(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListTypeEnumsRequest protoRequest = unpackPayload(request,
			libghidra.ListTypeEnumsRequest.class,
			libghidra.ListTypeEnumsRequest.getDefaultInstance());
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		TypesContract.ListTypeEnumsResponse response = callbacks.listTypeEnums(
			new TypesContract.ListTypeEnumsRequest(
				protoRequest.getQuery(),
				limit,
				offset));
		libghidra.ListTypeEnumsResponse.Builder out =
			libghidra.ListTypeEnumsResponse.newBuilder();
		if (response != null && response.enums() != null) {
			for (TypesContract.TypeEnumRecord row : response.enums()) {
				out.addEnums(toTypeEnumRecord(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse typesListTypeEnumMembers(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListTypeEnumMembersRequest protoRequest = unpackPayload(request,
			libghidra.ListTypeEnumMembersRequest.class,
			libghidra.ListTypeEnumMembersRequest.getDefaultInstance());
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		TypesContract.ListTypeEnumMembersResponse response = callbacks.listTypeEnumMembers(
			new TypesContract.ListTypeEnumMembersRequest(
				protoRequest.getType(),
				limit,
				offset));
		libghidra.ListTypeEnumMembersResponse.Builder out =
			libghidra.ListTypeEnumMembersResponse.newBuilder();
		if (response != null && response.members() != null) {
			for (TypesContract.TypeEnumMemberRecord row : response.members()) {
				out.addMembers(toTypeEnumMemberRecord(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse typesListTypeMembers(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListTypeMembersRequest protoRequest = unpackPayload(request,
			libghidra.ListTypeMembersRequest.class,
			libghidra.ListTypeMembersRequest.getDefaultInstance());
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		TypesContract.ListTypeMembersResponse response = callbacks.listTypeMembers(
			new TypesContract.ListTypeMembersRequest(
				protoRequest.getType(),
				limit,
				offset));
		libghidra.ListTypeMembersResponse.Builder out =
			libghidra.ListTypeMembersResponse.newBuilder();
		if (response != null && response.members() != null) {
			for (TypesContract.TypeMemberRecord row : response.members()) {
				out.addMembers(toTypeMemberRecord(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse typesGetFunctionSignature(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.GetFunctionSignatureRequest protoRequest = unpackPayload(request,
			libghidra.GetFunctionSignatureRequest.class,
			libghidra.GetFunctionSignatureRequest.getDefaultInstance());
		TypesContract.GetFunctionSignatureResponse response = callbacks.getFunctionSignature(
			new TypesContract.GetFunctionSignatureRequest(
				protoRequest.getAddress()));
		// Not found (no function contains the address) leaves the field unset.
		libghidra.GetFunctionSignatureResponse.Builder proto =
			libghidra.GetFunctionSignatureResponse.newBuilder();
		if (response != null && response.signature() != null) {
			proto.setSignature(toSignatureRecord(response.signature()));
		}
		return ok(proto.build(), 0L);
	}

	private libghidra.RpcResponse typesListFunctionSignatures(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ListFunctionSignaturesRequest protoRequest = unpackPayload(request,
			libghidra.ListFunctionSignaturesRequest.class,
			libghidra.ListFunctionSignaturesRequest.getDefaultInstance());
		long start = protoRequest.hasRange() ? protoRequest.getRange().getStart() : 0L;
		long end = (protoRequest.hasRange() && protoRequest.getRange().getEnd() != 0L)
			? protoRequest.getRange().getEnd() : -1L;
		int limit = protoRequest.hasPage() ? (int) protoRequest.getPage().getLimit() : 0;
		int offset = protoRequest.hasPage() ? (int) protoRequest.getPage().getOffset() : 0;
		TypesContract.ListFunctionSignaturesResponse response = callbacks.listFunctionSignatures(
			new TypesContract.ListFunctionSignaturesRequest(
				start,
				end,
				limit,
				offset));
		libghidra.ListFunctionSignaturesResponse.Builder out =
			libghidra.ListFunctionSignaturesResponse.newBuilder();
		if (response != null && response.signatures() != null) {
			for (TypesContract.FunctionSignatureRecord row : response.signatures()) {
				out.addSignatures(toSignatureRecord(row));
			}
		}
		return ok(out.build(), 0L);
	}

	private libghidra.RpcResponse typesSetFunctionSignature(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.SetFunctionSignatureRequest protoRequest = unpackPayload(request,
			libghidra.SetFunctionSignatureRequest.class,
			libghidra.SetFunctionSignatureRequest.getDefaultInstance());
		TypesContract.SetFunctionSignatureResponse response = callbacks.setFunctionSignature(
			new TypesContract.SetFunctionSignatureRequest(
				protoRequest.getAddress(),
				protoRequest.getPrototype(),
				protoRequest.getCallingConvention()));
		requireEffect(response != null && response.updated(),
			response != null ? response.errorCode() : null,
			response != null ? response.errorMessage() : null,
			"SetFunctionSignature");
		libghidra.SetFunctionSignatureResponse proto =
			libghidra.SetFunctionSignatureResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.setFunctionName(nullable(response != null ? response.functionName() : null))
				.setPrototype(nullable(response != null ? response.prototype() : null))
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesRenameFunctionParameter(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.RenameFunctionParameterRequest protoRequest = unpackPayload(request,
			libghidra.RenameFunctionParameterRequest.class,
			libghidra.RenameFunctionParameterRequest.getDefaultInstance());
		TypesContract.RenameFunctionParameterResponse response = callbacks.renameFunctionParameter(
			new TypesContract.RenameFunctionParameterRequest(
				protoRequest.getAddress(),
				protoRequest.getOrdinal(),
				protoRequest.getNewName()));
		requireEffect(response != null && response.updated(),
			response != null ? response.errorCode() : null,
			response != null ? response.errorMessage() : null,
			"RenameFunctionParameter");
		libghidra.RenameFunctionParameterResponse proto =
			libghidra.RenameFunctionParameterResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.setName(nullable(response != null ? response.name() : null))
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesSetFunctionParameterType(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.SetFunctionParameterTypeRequest protoRequest = unpackPayload(request,
			libghidra.SetFunctionParameterTypeRequest.class,
			libghidra.SetFunctionParameterTypeRequest.getDefaultInstance());
		TypesContract.SetFunctionParameterTypeResponse response = callbacks.setFunctionParameterType(
			new TypesContract.SetFunctionParameterTypeRequest(
				protoRequest.getAddress(),
				protoRequest.getOrdinal(),
				protoRequest.getDataType()));
		requireEffect(response != null && response.updated(),
			response != null ? response.errorCode() : null,
			response != null ? response.errorMessage() : null,
			"SetFunctionParameterType");
		libghidra.SetFunctionParameterTypeResponse proto =
			libghidra.SetFunctionParameterTypeResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.setDataType(nullable(response != null ? response.dataType() : null))
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesRenameFunctionLocal(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.RenameFunctionLocalRequest protoRequest = unpackPayload(request,
			libghidra.RenameFunctionLocalRequest.class,
			libghidra.RenameFunctionLocalRequest.getDefaultInstance());
		TypesContract.RenameFunctionLocalResponse response = callbacks.renameFunctionLocal(
			new TypesContract.RenameFunctionLocalRequest(
				protoRequest.getAddress(),
				protoRequest.getLocalId(),
				protoRequest.getNewName()));
		requireEffect(response != null && response.updated(),
			response != null ? response.errorCode() : null,
			response != null ? response.errorMessage() : null,
			"RenameFunctionLocal");
		libghidra.RenameFunctionLocalResponse proto =
			libghidra.RenameFunctionLocalResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.setLocalId(nullable(response != null ? response.localId() : null))
				.setName(nullable(response != null ? response.name() : null))
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesSetFunctionLocalType(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.SetFunctionLocalTypeRequest protoRequest = unpackPayload(request,
			libghidra.SetFunctionLocalTypeRequest.class,
			libghidra.SetFunctionLocalTypeRequest.getDefaultInstance());
		TypesContract.SetFunctionLocalTypeResponse response = callbacks.setFunctionLocalType(
			new TypesContract.SetFunctionLocalTypeRequest(
				protoRequest.getAddress(),
				protoRequest.getLocalId(),
				protoRequest.getDataType()));
		requireEffect(response != null && response.updated(),
			response != null ? response.errorCode() : null,
			response != null ? response.errorMessage() : null,
			"SetFunctionLocalType");
		libghidra.SetFunctionLocalTypeResponse proto =
			libghidra.SetFunctionLocalTypeResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.setLocalId(nullable(response != null ? response.localId() : null))
				.setDataType(nullable(response != null ? response.dataType() : null))
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesApplyDataType(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ApplyDataTypeRequest protoRequest = unpackPayload(request,
			libghidra.ApplyDataTypeRequest.class,
			libghidra.ApplyDataTypeRequest.getDefaultInstance());
		TypesContract.ApplyDataTypeResponse response = callbacks.applyDataType(
			new TypesContract.ApplyDataTypeRequest(
				protoRequest.getAddress(),
				protoRequest.getDataType()));
		requireEffect(response != null && response.updated(), "ApplyDataType");
		libghidra.ApplyDataTypeResponse proto = libghidra.ApplyDataTypeResponse.newBuilder()
			.setUpdated(response != null && response.updated())
			.setDataType(nullable(response != null ? response.dataType() : null))
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesCreateType(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.CreateTypeRequest protoRequest = unpackPayload(request,
			libghidra.CreateTypeRequest.class,
			libghidra.CreateTypeRequest.getDefaultInstance());
		TypesContract.CreateTypeResponse response = callbacks.createType(
			new TypesContract.CreateTypeRequest(
				protoRequest.getName(),
				protoRequest.getKind(),
				protoRequest.getSize()));
		requireEffect(response != null && response.updated(), "CreateType");
		libghidra.CreateTypeResponse proto = libghidra.CreateTypeResponse.newBuilder()
			.setUpdated(response != null && response.updated())
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesDeleteType(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.DeleteTypeRequest protoRequest = unpackPayload(request,
			libghidra.DeleteTypeRequest.class,
			libghidra.DeleteTypeRequest.getDefaultInstance());
		TypesContract.DeleteTypeResponse response = callbacks.deleteType(
			new TypesContract.DeleteTypeRequest(
				protoRequest.getType()));
		requireEffect(response != null && response.deleted(), "DeleteType");
		libghidra.DeleteTypeResponse proto = libghidra.DeleteTypeResponse.newBuilder()
			.setDeleted(response != null && response.deleted())
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesRenameType(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.RenameTypeRequest protoRequest = unpackPayload(request,
			libghidra.RenameTypeRequest.class,
			libghidra.RenameTypeRequest.getDefaultInstance());
		TypesContract.RenameTypeResponse response = callbacks.renameType(
			new TypesContract.RenameTypeRequest(
				protoRequest.getType(),
				protoRequest.getNewName()));
		requireEffect(response != null && response.updated(), "RenameType");
		libghidra.RenameTypeResponse proto = libghidra.RenameTypeResponse.newBuilder()
			.setUpdated(response != null && response.updated())
			.setName(nullable(response != null ? response.name() : null))
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesCreateTypeAlias(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.CreateTypeAliasRequest protoRequest = unpackPayload(request,
			libghidra.CreateTypeAliasRequest.class,
			libghidra.CreateTypeAliasRequest.getDefaultInstance());
		TypesContract.CreateTypeAliasResponse response = callbacks.createTypeAlias(
			new TypesContract.CreateTypeAliasRequest(
				protoRequest.getName(),
				protoRequest.getTargetType()));
		requireEffect(response != null && response.updated(), "CreateTypeAlias");
		libghidra.CreateTypeAliasResponse proto = libghidra.CreateTypeAliasResponse.newBuilder()
			.setUpdated(response != null && response.updated())
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesDeleteTypeAlias(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.DeleteTypeAliasRequest protoRequest = unpackPayload(request,
			libghidra.DeleteTypeAliasRequest.class,
			libghidra.DeleteTypeAliasRequest.getDefaultInstance());
		TypesContract.DeleteTypeAliasResponse response = callbacks.deleteTypeAlias(
			new TypesContract.DeleteTypeAliasRequest(
				protoRequest.getType()));
		requireEffect(response != null && response.deleted(), "DeleteTypeAlias");
		libghidra.DeleteTypeAliasResponse proto = libghidra.DeleteTypeAliasResponse.newBuilder()
			.setDeleted(response != null && response.deleted())
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesSetTypeAliasTarget(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.SetTypeAliasTargetRequest protoRequest = unpackPayload(request,
			libghidra.SetTypeAliasTargetRequest.class,
			libghidra.SetTypeAliasTargetRequest.getDefaultInstance());
		TypesContract.SetTypeAliasTargetResponse response = callbacks.setTypeAliasTarget(
			new TypesContract.SetTypeAliasTargetRequest(
				protoRequest.getType(),
				protoRequest.getTargetType()));
		requireEffect(response != null && response.updated(), "SetTypeAliasTarget");
		libghidra.SetTypeAliasTargetResponse proto =
			libghidra.SetTypeAliasTargetResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesCreateTypeEnum(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.CreateTypeEnumRequest protoRequest = unpackPayload(request,
			libghidra.CreateTypeEnumRequest.class,
			libghidra.CreateTypeEnumRequest.getDefaultInstance());
		TypesContract.CreateTypeEnumResponse response = callbacks.createTypeEnum(
			new TypesContract.CreateTypeEnumRequest(
				protoRequest.getName(),
				protoRequest.getWidth(),
				protoRequest.getSigned()));
		requireEffect(response != null && response.updated(), "CreateTypeEnum");
		libghidra.CreateTypeEnumResponse proto = libghidra.CreateTypeEnumResponse.newBuilder()
			.setUpdated(response != null && response.updated())
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesDeleteTypeEnum(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.DeleteTypeEnumRequest protoRequest = unpackPayload(request,
			libghidra.DeleteTypeEnumRequest.class,
			libghidra.DeleteTypeEnumRequest.getDefaultInstance());
		TypesContract.DeleteTypeEnumResponse response = callbacks.deleteTypeEnum(
			new TypesContract.DeleteTypeEnumRequest(
				protoRequest.getType()));
		requireEffect(response != null && response.deleted(), "DeleteTypeEnum");
		libghidra.DeleteTypeEnumResponse proto = libghidra.DeleteTypeEnumResponse.newBuilder()
			.setDeleted(response != null && response.deleted())
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesAddTypeEnumMember(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.AddTypeEnumMemberRequest protoRequest = unpackPayload(request,
			libghidra.AddTypeEnumMemberRequest.class,
			libghidra.AddTypeEnumMemberRequest.getDefaultInstance());
		TypesContract.AddTypeEnumMemberResponse response = callbacks.addTypeEnumMember(
			new TypesContract.AddTypeEnumMemberRequest(
				protoRequest.getType(),
				protoRequest.getName(),
				protoRequest.getValue()));
		requireEffect(response != null && response.updated(), "AddTypeEnumMember");
		libghidra.AddTypeEnumMemberResponse proto =
			libghidra.AddTypeEnumMemberResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesDeleteTypeEnumMember(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.DeleteTypeEnumMemberRequest protoRequest = unpackPayload(request,
			libghidra.DeleteTypeEnumMemberRequest.class,
			libghidra.DeleteTypeEnumMemberRequest.getDefaultInstance());
		TypesContract.DeleteTypeEnumMemberResponse response = callbacks.deleteTypeEnumMember(
			new TypesContract.DeleteTypeEnumMemberRequest(
				protoRequest.getType(),
				protoRequest.getOrdinal()));
		requireEffect(response != null && response.deleted(), "DeleteTypeEnumMember");
		libghidra.DeleteTypeEnumMemberResponse proto =
			libghidra.DeleteTypeEnumMemberResponse.newBuilder()
				.setDeleted(response != null && response.deleted())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesRenameTypeEnumMember(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.RenameTypeEnumMemberRequest protoRequest = unpackPayload(request,
			libghidra.RenameTypeEnumMemberRequest.class,
			libghidra.RenameTypeEnumMemberRequest.getDefaultInstance());
		TypesContract.RenameTypeEnumMemberResponse response = callbacks.renameTypeEnumMember(
			new TypesContract.RenameTypeEnumMemberRequest(
				protoRequest.getType(),
				protoRequest.getOrdinal(),
				protoRequest.getNewName()));
		requireEffect(response != null && response.updated(), "RenameTypeEnumMember");
		libghidra.RenameTypeEnumMemberResponse proto =
			libghidra.RenameTypeEnumMemberResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesSetTypeEnumMemberValue(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.SetTypeEnumMemberValueRequest protoRequest = unpackPayload(request,
			libghidra.SetTypeEnumMemberValueRequest.class,
			libghidra.SetTypeEnumMemberValueRequest.getDefaultInstance());
		TypesContract.SetTypeEnumMemberValueResponse response = callbacks.setTypeEnumMemberValue(
			new TypesContract.SetTypeEnumMemberValueRequest(
				protoRequest.getType(),
				protoRequest.getOrdinal(),
				protoRequest.getValue()));
		requireEffect(response != null && response.updated(), "SetTypeEnumMemberValue");
		libghidra.SetTypeEnumMemberValueResponse proto =
			libghidra.SetTypeEnumMemberValueResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesAddTypeMember(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.AddTypeMemberRequest protoRequest = unpackPayload(request,
			libghidra.AddTypeMemberRequest.class,
			libghidra.AddTypeMemberRequest.getDefaultInstance());
		TypesContract.AddTypeMemberResponse response = callbacks.addTypeMember(
			new TypesContract.AddTypeMemberRequest(
				protoRequest.getType(),
				protoRequest.getName(),
				protoRequest.getMemberType(),
				protoRequest.getSize()));
		requireEffect(response != null && response.updated(), "AddTypeMember");
		libghidra.AddTypeMemberResponse proto = libghidra.AddTypeMemberResponse.newBuilder()
			.setUpdated(response != null && response.updated())
			.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesDeleteTypeMember(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.DeleteTypeMemberRequest protoRequest = unpackPayload(request,
			libghidra.DeleteTypeMemberRequest.class,
			libghidra.DeleteTypeMemberRequest.getDefaultInstance());
		TypesContract.DeleteTypeMemberResponse response = callbacks.deleteTypeMember(
			new TypesContract.DeleteTypeMemberRequest(
				protoRequest.getType(),
				protoRequest.getOrdinal()));
		requireEffect(response != null && response.deleted(), "DeleteTypeMember");
		libghidra.DeleteTypeMemberResponse proto =
			libghidra.DeleteTypeMemberResponse.newBuilder()
				.setDeleted(response != null && response.deleted())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesRenameTypeMember(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.RenameTypeMemberRequest protoRequest = unpackPayload(request,
			libghidra.RenameTypeMemberRequest.class,
			libghidra.RenameTypeMemberRequest.getDefaultInstance());
		TypesContract.RenameTypeMemberResponse response = callbacks.renameTypeMember(
			new TypesContract.RenameTypeMemberRequest(
				protoRequest.getType(),
				protoRequest.getOrdinal(),
				protoRequest.getNewName()));
		requireEffect(response != null && response.updated(), "RenameTypeMember");
		libghidra.RenameTypeMemberResponse proto =
			libghidra.RenameTypeMemberResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesSetTypeMemberType(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.SetTypeMemberTypeRequest protoRequest = unpackPayload(request,
			libghidra.SetTypeMemberTypeRequest.class,
			libghidra.SetTypeMemberTypeRequest.getDefaultInstance());
		TypesContract.SetTypeMemberTypeResponse response = callbacks.setTypeMemberType(
			new TypesContract.SetTypeMemberTypeRequest(
				protoRequest.getType(),
				protoRequest.getOrdinal(),
				protoRequest.getMemberType()));
		requireEffect(response != null && response.updated(), "SetTypeMemberType");
		libghidra.SetTypeMemberTypeResponse proto =
			libghidra.SetTypeMemberTypeResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesSetTypeMemberComment(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.SetTypeMemberCommentRequest protoRequest = unpackPayload(request,
			libghidra.SetTypeMemberCommentRequest.class,
			libghidra.SetTypeMemberCommentRequest.getDefaultInstance());
		TypesContract.SetTypeMemberCommentResponse response = callbacks.setTypeMemberComment(
			new TypesContract.SetTypeMemberCommentRequest(
				protoRequest.getType(),
				protoRequest.getOrdinal(),
				protoRequest.getComment()));
		requireEffect(response != null && response.updated(), "SetTypeMemberComment");
		libghidra.SetTypeMemberCommentResponse proto =
			libghidra.SetTypeMemberCommentResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesSetTypeEnumMemberComment(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.SetTypeEnumMemberCommentRequest protoRequest = unpackPayload(request,
			libghidra.SetTypeEnumMemberCommentRequest.class,
			libghidra.SetTypeEnumMemberCommentRequest.getDefaultInstance());
		TypesContract.SetTypeEnumMemberCommentResponse response = callbacks.setTypeEnumMemberComment(
			new TypesContract.SetTypeEnumMemberCommentRequest(
				protoRequest.getType(),
				protoRequest.getOrdinal(),
				protoRequest.getComment()));
		requireEffect(response != null && response.updated(), "SetTypeEnumMemberComment");
		libghidra.SetTypeEnumMemberCommentResponse proto =
			libghidra.SetTypeEnumMemberCommentResponse.newBuilder()
				.setUpdated(response != null && response.updated())
				.build();
		return ok(proto, 0L);
	}

	private libghidra.RpcResponse typesParseDeclarations(libghidra.RpcRequest request)
			throws InvalidProtocolBufferException {
		libghidra.ParseDeclarationsRequest protoRequest = unpackPayload(request,
			libghidra.ParseDeclarationsRequest.class,
			libghidra.ParseDeclarationsRequest.getDefaultInstance());
		TypesContract.ParseDeclarationsResponse response = callbacks.parseDeclarations(
			new TypesContract.ParseDeclarationsRequest(
				protoRequest.getSourceText()));
		libghidra.ParseDeclarationsResponse.Builder builder =
			libghidra.ParseDeclarationsResponse.newBuilder()
				.setTypesCreated(response != null ? response.typesCreated() : 0);
		if (response != null && response.typeNames() != null) {
			builder.addAllTypeNames(response.typeNames());
		}
		if (response != null && response.errors() != null) {
			builder.addAllErrors(response.errors());
		}
		return ok(builder.build(), 0L);
	}

	// Record encoders. Each takes a record that exists: a single-record Get*
	// handler sets its response field only when the runtime found the item, so
	// "not found" reaches the client as an unset field (has_x() == false), and a
	// list never carries a placeholder row. There is no null -> default-instance
	// path: a blank record would decode as a real item at address 0.

	private static libghidra.DecompileRecord toDecompileRecord(DecompilerContract.DecompileRecord row) {
		libghidra.DecompileRecord.Builder builder = libghidra.DecompileRecord.newBuilder()
			.setFunctionEntryAddress(row.functionEntryAddress())
			.setFunctionName(nullable(row.functionName()))
			.setPrototype(nullable(row.prototype()))
			.setPseudocode(nullable(row.pseudocode()))
			.setCompleted(row.completed())
			.setIsFallback(row.isFallback())
			.setErrorMessage(nullable(row.errorMessage()));
		if (row.locals() != null) {
			for (DecompilerContract.DecompileLocalRecord local : row.locals()) {
				builder.addLocals(toDecompileLocalRecord(local));
			}
		}
		if (row.tokens() != null) {
			for (DecompilerContract.DecompileTokenRecord token : row.tokens()) {
				builder.addTokens(toDecompileTokenRecord(token));
			}
		}
		return builder.build();
	}

	private static libghidra.DecompileTokenRecord toDecompileTokenRecord(DecompilerContract.DecompileTokenRecord row) {
		libghidra.DecompileTokenRecord.Builder builder = libghidra.DecompileTokenRecord.newBuilder()
			.setText(nullable(row.text()))
			.setKind(toProtoDecompileTokenKind(row.kind()))
			.setLineNumber(row.lineNumber())
			.setColumnOffset(row.columnOffset())
			.setVarName(nullable(row.varName()))
			.setVarType(nullable(row.varType()))
			.setVarStorage(nullable(row.varStorage()));
		return builder.build();
	}

	private static libghidra.DecompileTokenKind toProtoDecompileTokenKind(DecompilerContract.DecompileTokenKind kind) {
		if (kind == null) {
			return libghidra.DecompileTokenKind.DECOMPILE_TOKEN_KIND_UNSPECIFIED;
		}
		return switch (kind) {
			case KEYWORD -> libghidra.DecompileTokenKind.DECOMPILE_TOKEN_KIND_KEYWORD;
			case COMMENT -> libghidra.DecompileTokenKind.DECOMPILE_TOKEN_KIND_COMMENT;
			case TYPE -> libghidra.DecompileTokenKind.DECOMPILE_TOKEN_KIND_TYPE;
			case FUNCTION -> libghidra.DecompileTokenKind.DECOMPILE_TOKEN_KIND_FUNCTION;
			case VARIABLE -> libghidra.DecompileTokenKind.DECOMPILE_TOKEN_KIND_VARIABLE;
			case CONST -> libghidra.DecompileTokenKind.DECOMPILE_TOKEN_KIND_CONST;
			case PARAMETER -> libghidra.DecompileTokenKind.DECOMPILE_TOKEN_KIND_PARAMETER;
			case GLOBAL -> libghidra.DecompileTokenKind.DECOMPILE_TOKEN_KIND_GLOBAL;
			case DEFAULT -> libghidra.DecompileTokenKind.DECOMPILE_TOKEN_KIND_DEFAULT;
			case ERROR -> libghidra.DecompileTokenKind.DECOMPILE_TOKEN_KIND_ERROR;
			case SPECIAL -> libghidra.DecompileTokenKind.DECOMPILE_TOKEN_KIND_SPECIAL;
			case UNSPECIFIED -> libghidra.DecompileTokenKind.DECOMPILE_TOKEN_KIND_UNSPECIFIED;
		};
	}

	private static libghidra.DecompileLocalRecord toDecompileLocalRecord(
			DecompilerContract.DecompileLocalRecord row) {
		return libghidra.DecompileLocalRecord.newBuilder()
			.setLocalId(nullable(row.localId()))
			.setKind(toDecompileLocalKind(row.kind()))
			.setName(nullable(row.name()))
			.setDataType(nullable(row.dataType()))
			.setStorage(nullable(row.storage()))
			.setOrdinal(row.ordinal())
			.build();
	}

	private static libghidra.DecompileLocalKind toDecompileLocalKind(
			DecompilerContract.DecompileLocalKind kind) {
		if (kind == null) {
			return libghidra.DecompileLocalKind.DECOMPILE_LOCAL_KIND_UNSPECIFIED;
		}
		switch (kind) {
			case PARAM:
				return libghidra.DecompileLocalKind.DECOMPILE_LOCAL_KIND_PARAM;
			case LOCAL:
				return libghidra.DecompileLocalKind.DECOMPILE_LOCAL_KIND_LOCAL;
			case TEMP:
				return libghidra.DecompileLocalKind.DECOMPILE_LOCAL_KIND_TEMP;
			case UNSPECIFIED:
			default:
				return libghidra.DecompileLocalKind.DECOMPILE_LOCAL_KIND_UNSPECIFIED;
		}
	}

	private static libghidra.InstructionRecord toInstructionRecord(ListingContract.InstructionRecord row) {
		return libghidra.InstructionRecord.newBuilder()
			.setAddress(row.address())
			.setMnemonic(nullable(row.mnemonic()))
			.setOperandText(nullable(row.operandText()))
			.setDisassembly(nullable(row.disassembly()))
			.setLength(row.length())
			.build();
	}

	private static libghidra.InstructionOperandRecord toInstructionOperandRecord(
			ListingContract.InstructionOperandRecord row) {
		return libghidra.InstructionOperandRecord.newBuilder()
			.setAddress(row.address())
			.setOperandIndex(row.operandIndex())
			.setText(nullable(row.text()))
			.setTypeName(nullable(row.typeName()))
			.setRefType(nullable(row.refType()))
			.build();
	}

	private static libghidra.CommentRecord toCommentRecord(ListingContract.CommentRecord row) {
		return libghidra.CommentRecord.newBuilder()
			.setAddress(row.address())
			.setKind(toProtoCommentKind(row.kind()))
			.setText(nullable(row.text()))
			.build();
	}

	private static libghidra.BookmarkRecord toBookmarkRecord(ListingContract.BookmarkRecord row) {
		return libghidra.BookmarkRecord.newBuilder()
			.setAddress(row.address())
			.setType(nullable(row.type()))
			.setCategory(nullable(row.category()))
			.setComment(nullable(row.comment()))
			.build();
	}

	private static libghidra.DataItemRecord toDataItemRecord(ListingContract.DataItemRecord row) {
		return libghidra.DataItemRecord.newBuilder()
			.setAddress(row.address())
			.setEndAddress(row.endAddress())
			.setName(nullable(row.name()))
			.setDataType(nullable(row.dataType()))
			.setSize(row.size())
			.setValueRepr(nullable(row.valueRepr()))
			.build();
	}

	private static libghidra.BreakpointRecord toBreakpointRecord(ListingContract.BreakpointRecord row) {
		return libghidra.BreakpointRecord.newBuilder()
			.setAddress(row.address())
			.setEnabled(row.enabled())
			.setKind(nullable(row.kind()))
			.setSize(row.size())
			.setCondition(nullable(row.condition()))
			.setGroup(nullable(row.group()))
			.build();
	}

	private static libghidra.TypeRecord toTypeRecord(TypesContract.TypeRecord row) {
		return libghidra.TypeRecord.newBuilder()
			.setTypeId(row.typeId())
			.setName(nullable(row.name()))
			.setPathName(nullable(row.pathName()))
			.setCategoryPath(nullable(row.categoryPath()))
			.setDisplayName(nullable(row.displayName()))
			.setKind(nullable(row.kind()))
			.setLength(row.length())
			.setIsNotYetDefined(row.isNotYetDefined())
			.setSourceArchive(nullable(row.sourceArchive()))
			.setUniversalId(nullable(row.universalId()))
			.build();
	}

	private static libghidra.TypeAliasRecord toTypeAliasRecord(TypesContract.TypeAliasRecord row) {
		return libghidra.TypeAliasRecord.newBuilder()
			.setTypeId(row.typeId())
			.setPathName(nullable(row.pathName()))
			.setName(nullable(row.name()))
			.setTargetType(nullable(row.targetType()))
			.setDeclaration(nullable(row.declaration()))
			.build();
	}

	private static libghidra.TypeUnionRecord toTypeUnionRecord(TypesContract.TypeUnionRecord row) {
		return libghidra.TypeUnionRecord.newBuilder()
			.setTypeId(row.typeId())
			.setPathName(nullable(row.pathName()))
			.setName(nullable(row.name()))
			.setSize(row.size())
			.setDeclaration(nullable(row.declaration()))
			.build();
	}

	private static libghidra.TypeEnumRecord toTypeEnumRecord(TypesContract.TypeEnumRecord row) {
		return libghidra.TypeEnumRecord.newBuilder()
			.setTypeId(row.typeId())
			.setPathName(nullable(row.pathName()))
			.setName(nullable(row.name()))
			.setWidth(row.width())
			.setSigned(row.signed())
			.setDeclaration(nullable(row.declaration()))
			.build();
	}

	private static libghidra.TypeEnumMemberRecord toTypeEnumMemberRecord(
			TypesContract.TypeEnumMemberRecord row) {
		return libghidra.TypeEnumMemberRecord.newBuilder()
			.setTypeId(row.typeId())
			.setTypePathName(nullable(row.typePathName()))
			.setTypeName(nullable(row.typeName()))
			.setOrdinal(row.ordinal())
			.setName(nullable(row.name()))
			.setValue(row.value())
			.setComment(nullable(row.comment()))
			.build();
	}

	private static libghidra.TypeMemberRecord toTypeMemberRecord(TypesContract.TypeMemberRecord row) {
		return libghidra.TypeMemberRecord.newBuilder()
			.setParentTypeId(row.parentTypeId())
			.setParentTypePathName(nullable(row.parentTypePathName()))
			.setParentTypeName(nullable(row.parentTypeName()))
			.setOrdinal(row.ordinal())
			.setName(nullable(row.name()))
			.setMemberType(nullable(row.memberType()))
			.setOffset(row.offset())
			.setSize(row.size())
			.setComment(nullable(row.comment()))
			.build();
	}

	private static libghidra.AddressSpaceDescriptor toAddressSpaceProto(
			libghidra.host.contract.CommonContract.AddressSpaceDescriptor row) {
		var out = libghidra.AddressSpaceDescriptor.newBuilder().setName(row.name()).setKind(row.kind())
			.setAddressSizeBits(row.addressSizeBits()).setAddressableUnitSizeBytes(row.addressableUnitSizeBytes())
			.setMinOffset(row.minOffset()).setMaxOffset(row.maxOffset()).setIsOverlay(row.isOverlay());
		if (row.physicalSpaceName() != null) out.setPhysicalSpaceName(row.physicalSpaceName());
		return out.build();
	}

	private static libghidra.FunctionRecord toFunctionRecord(FunctionsContract.FunctionRecord row) {
		libghidra.FunctionRecord.Builder out = libghidra.FunctionRecord.newBuilder()
			.setEntryAddress(row.entryAddress())
			.setName(nullable(row.name()))
			.setStartAddress(row.startAddress())
			.setEndAddress(row.endAddress())
			.setSize(row.size())
			.setNamespaceName(nullable(row.namespaceName()))
			.setPrototype(nullable(row.prototype()))
			.setIsThunk(row.isThunk())
			.setParameterCount(row.parameterCount());
		if (row.noReturn() != null) out.setNoReturn(row.noReturn());
		if (row.signatureSource() != null) out.setSignatureSource(row.signatureSource());
		if (row.entryAddressSpaceName() != null) out.setEntryAddressSpaceName(row.entryAddressSpaceName());
		return out.build();
	}

	private static libghidra.SymbolRecord toSymbolRecord(SymbolsContract.SymbolRecord row) {
		return libghidra.SymbolRecord.newBuilder()
			.setSymbolId(row.symbolId())
			.setAddress(row.address())
			.setName(nullable(row.name()))
			.setFullName(nullable(row.fullName()))
			.setType(nullable(row.type()))
			.setNamespaceName(nullable(row.namespaceName()))
			.setSource(nullable(row.source()))
			.setIsPrimary(row.isPrimary())
			.setIsExternal(row.isExternal())
			.setIsDynamic(row.isDynamic())
			.setIsExternalEntryPoint(row.isExternalEntryPoint())
			.setImportSlotAddress(row.importSlotAddress())
			.build();
	}

	private static libghidra.XrefRecord toXrefRecord(XrefsContract.XrefRecord row) {
		return libghidra.XrefRecord.newBuilder()
			.setFromAddress(row.fromAddress())
			.setToAddress(row.toAddress())
			.setOperandIndex(row.operandIndex())
			.setRefType(nullable(row.refType()))
			.setIsPrimary(row.isPrimary())
			.setSource(nullable(row.source()))
			.setSymbolId(row.symbolId())
			.setIsExternal(row.isExternal())
			.setIsMemory(row.isMemory())
			.setIsFlow(row.isFlow())
			.setFromFunctionAddress(row.fromFunctionAddress())
			.setFromFunctionName(nullable(row.fromFunctionName()))
			.setToFunctionAddress(row.toFunctionAddress())
			.setToFunctionName(nullable(row.toFunctionName()))
			.build();
	}

	private static libghidra.ParameterRecord toParameterRecord(TypesContract.ParameterRecord row) {
		return libghidra.ParameterRecord.newBuilder()
			.setOrdinal(row.ordinal())
			.setName(nullable(row.name()))
			.setDataType(nullable(row.dataType()))
			.setFormalDataType(nullable(row.formalDataType()))
			.setIsAutoParameter(row.isAutoParameter())
			.setIsForcedIndirect(row.isForcedIndirect())
			.build();
	}

	private static libghidra.FunctionSignatureRecord toSignatureRecord(
			TypesContract.FunctionSignatureRecord row) {
		libghidra.FunctionSignatureRecord.Builder out =
			libghidra.FunctionSignatureRecord.newBuilder()
				.setFunctionEntryAddress(row.functionEntryAddress())
				.setFunctionName(nullable(row.functionName()))
				.setPrototype(nullable(row.prototype()))
				.setReturnType(nullable(row.returnType()))
				.setHasVarArgs(row.hasVarArgs())
				.setCallingConvention(nullable(row.callingConvention()));
		if (row.parameters() != null) {
			for (TypesContract.ParameterRecord param : row.parameters()) {
				out.addParameters(toParameterRecord(param));
			}
		}
		return out.build();
	}

	private static SessionContract.ShutdownPolicy toPolicy(libghidra.ShutdownPolicy policy) {
		if (policy == null) {
			return SessionContract.ShutdownPolicy.UNSPECIFIED;
		}
		switch (policy) {
			case SHUTDOWN_POLICY_SAVE:
				return SessionContract.ShutdownPolicy.SAVE;
			case SHUTDOWN_POLICY_DISCARD:
				return SessionContract.ShutdownPolicy.DISCARD;
			case SHUTDOWN_POLICY_NONE:
				return SessionContract.ShutdownPolicy.NONE;
			default:
				return SessionContract.ShutdownPolicy.UNSPECIFIED;
		}
	}

	private static ListingContract.CommentKind toCommentKind(libghidra.CommentKind kind) {
		if (kind == null) {
			return ListingContract.CommentKind.UNSPECIFIED;
		}
		switch (kind) {
			case COMMENT_KIND_EOL:
				return ListingContract.CommentKind.EOL;
			case COMMENT_KIND_PRE:
				return ListingContract.CommentKind.PRE;
			case COMMENT_KIND_POST:
				return ListingContract.CommentKind.POST;
			case COMMENT_KIND_PLATE:
				return ListingContract.CommentKind.PLATE;
			case COMMENT_KIND_REPEATABLE:
				return ListingContract.CommentKind.REPEATABLE;
			case COMMENT_KIND_UNSPECIFIED:
			default:
				return ListingContract.CommentKind.UNSPECIFIED;
		}
	}

	private static libghidra.CommentKind toProtoCommentKind(ListingContract.CommentKind kind) {
		if (kind == null) {
			return libghidra.CommentKind.COMMENT_KIND_UNSPECIFIED;
		}
		switch (kind) {
			case EOL:
				return libghidra.CommentKind.COMMENT_KIND_EOL;
			case PRE:
				return libghidra.CommentKind.COMMENT_KIND_PRE;
			case POST:
				return libghidra.CommentKind.COMMENT_KIND_POST;
			case PLATE:
				return libghidra.CommentKind.COMMENT_KIND_PLATE;
			case REPEATABLE:
				return libghidra.CommentKind.COMMENT_KIND_REPEATABLE;
			case UNSPECIFIED:
			default:
				return libghidra.CommentKind.COMMENT_KIND_UNSPECIFIED;
		}
	}

	private static List<String> copyStrings(List<String> in) {
		if (in == null || in.isEmpty()) {
			return List.of();
		}
		List<String> out = new ArrayList<>(in.size());
		for (String item : in) {
			out.add(nullable(item));
		}
		return out;
	}

	private static <T extends Message> T unpackPayload(
			libghidra.RpcRequest request,
			Class<T> payloadClass,
			T defaultInstance) throws InvalidProtocolBufferException {
		if (request == null || !request.hasPayload()) {
			return defaultInstance;
		}
		Any any = request.getPayload();
		if (any == null || any.equals(Any.getDefaultInstance())) {
			return defaultInstance;
		}
		return any.unpack(payloadClass);
	}

	private static String nullable(String value) {
		return value != null ? value : "";
	}

	private static ByteString toByteString(byte[] data) {
		return data != null ? ByteString.copyFrom(data) : ByteString.EMPTY;
	}

	private static libghidra.RpcResponse ok(Message payload, long revision) {
		libghidra.RpcResponse.Builder out = libghidra.RpcResponse.newBuilder()
			.setSuccess(true)
			.setRevision(revision);
		if (payload != null) {
			out.setPayload(Any.pack(payload));
		}
		return out.build();
	}

	/**
	 * The write contract's backstop. A write either succeeds with its effect, every
	 * response flag true, or fails with a code from the vocabulary (rpc.proto,
	 * RpcResponse.error_code). Runtimes report a failure by throwing
	 * SessionRpcException; a false flag that still reaches here becomes an error
	 * rather than an "ok + false" answer.
	 */
	private static void requireEffect(boolean effect, String method) {
		requireEffect(effect, null, null, method);
	}

	private static void requireEffect(boolean effect, String code, String message, String method) {
		if (effect) {
			return;
		}
		throw new SessionRpcException(
			code != null && !code.isBlank() ? code : SessionRpcException.INTERNAL_ERROR,
			message != null && !message.isBlank()
				? message
				: method + " reported no effect and no reason");
	}

	private static libghidra.RpcResponse error(String code, String message) {
		return libghidra.RpcResponse.newBuilder()
			.setSuccess(false)
			.setErrorCode(nullable(code))
			.setErrorMessage(nullable(message))
			.build();
	}
}
