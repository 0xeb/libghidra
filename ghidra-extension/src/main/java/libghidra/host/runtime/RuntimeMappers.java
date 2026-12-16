// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.runtime;

import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.BuiltInDataType;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Union;
import ghidra.program.model.lang.OperandType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableFilter;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import libghidra.host.contract.CommonContract;
import ghidra.program.model.address.AddressSpace;
import libghidra.host.contract.FunctionsContract;
import libghidra.host.contract.ListingContract;
import libghidra.host.contract.SymbolsContract;
import libghidra.host.contract.TypesContract;
import libghidra.host.contract.XrefsContract;

final class RuntimeMappers {

	private RuntimeMappers() {
	}

	static ListingContract.InstructionRecord toInstructionRecord(Instruction instruction) {
		String mnemonic = instruction.getMnemonicString();
		StringBuilder operands = new StringBuilder();
		int operandCount = instruction.getNumOperands();
		for (int i = 0; i < operandCount; i++) {
			if (i > 0) {
				operands.append(", ");
			}
			operands.append(instruction.getDefaultOperandRepresentation(i));
		}
		return new ListingContract.InstructionRecord(
			instruction.getAddress().getOffset(),
			mnemonic != null ? mnemonic : "",
			operands.toString(),
			instruction.toString(),
			instruction.getLength());
	}

	static ListingContract.InstructionOperandRecord toInstructionOperandRecord(
			Instruction instruction, int operandIndex) {
		String text = instruction.getDefaultOperandRepresentation(operandIndex);
		String typeName = operandTypeName(instruction.getOperandType(operandIndex));
		RefType ref = instruction.getOperandRefType(operandIndex);
		return new ListingContract.InstructionOperandRecord(
			instruction.getAddress().getOffset(),
			operandIndex,
			text != null ? text : "",
			typeName,
			ref != null ? ref.toString() : "");
	}

	// Structural operand kind in the canonical cross-tool vocabulary. Read/write/flow
	// is a RefType concept (surfaced separately as ref_type), NOT an OperandType flag,
	// so only the structural predicates are decoded here (empirically verified against
	// Ghidra's OperandType bits): reg 0x200, scalar 0x4000, [reg+disp] 0x402000
	// (ADDRESS|DYNAMIC), direct/code address 0x2080/0x2040 (ADDRESS).
	private static String operandTypeName(int operandType) {
		if (OperandType.isRegister(operandType)) {
			return "register";
		}
		if (OperandType.isScalar(operandType)) {
			return "immediate";
		}
		if (OperandType.isAddress(operandType) && OperandType.isDynamic(operandType)) {
			return "memory";
		}
		if (OperandType.isAddress(operandType)) {
			return "address";
		}
		if (OperandType.isDynamic(operandType)) {
			return "memory";
		}
		return "unknown";
	}

	static CommonContract.AddressSpaceDescriptor toAddressSpaceDescriptor(AddressSpace space) {
		String kind = switch (space.getType()) {
			case AddressSpace.TYPE_RAM -> "ram";
			case AddressSpace.TYPE_CODE -> "code";
			case AddressSpace.TYPE_OTHER -> "other";
			case AddressSpace.TYPE_EXTERNAL -> "external";
			case AddressSpace.TYPE_REGISTER -> "register";
			case AddressSpace.TYPE_STACK -> "stack";
			case AddressSpace.TYPE_CONSTANT -> "constant";
			case AddressSpace.TYPE_UNIQUE -> "unique";
			case AddressSpace.TYPE_JOIN -> "join";
			case AddressSpace.TYPE_SYMBOL -> "symbol";
			case AddressSpace.TYPE_VARIABLE -> "variable";
			case AddressSpace.TYPE_DELETED -> "deleted";
			case AddressSpace.TYPE_NONE -> "none";
			default -> "unknown";
		};
		return new CommonContract.AddressSpaceDescriptor(space.getName(), kind, space.getSize(),
			space.getAddressableUnitSize(), space.getMinAddress().getOffset(),
			space.getMaxAddress().getOffset(), space.isOverlaySpace(),
			space.isOverlaySpace() ? space.getPhysicalSpace().getName() : null);
	}

	static FunctionsContract.FunctionRecord toFunctionRecord(Function function) {
		if (function == null) {
			return null;
		}

		Address entry = function.getEntryPoint();
		long entryAddress = entry.getOffset();
		String entrySpace = entryAddressSpaceName(entry);
		long startAddress = entryAddress;
		long endAddress = entryAddress;
		long size = 0L;
		try {
			if (function.getBody() != null && !function.getBody().isEmpty()) {
				startAddress = function.getBody().getMinAddress().getOffset();
				endAddress = function.getBody().getMaxAddress().getOffset();
				size = function.getBody().getNumAddresses();
			}
		}
		catch (RuntimeException e) {
			ghidra.util.Msg.warn(
				RuntimeMappers.class,
				"failed to read function body for 0x" + Long.toHexString(entryAddress) + ": " +
					e.getMessage(),
				e);
		}

		String namespaceName = "";
		try {
			if (function.getParentNamespace() != null) {
				namespaceName = function.getParentNamespace().getName(true);
			}
		}
		catch (RuntimeException e) {
			ghidra.util.Msg.warn(
				RuntimeMappers.class,
				"failed to read namespace for function 0x" + Long.toHexString(entryAddress) + ": " +
					e.getMessage(),
				e);
		}

		String name = "";
		try {
			name = function.getName();
		}
		catch (RuntimeException e) {
			ghidra.util.Msg.warn(
				RuntimeMappers.class,
				"failed to read name for function 0x" + Long.toHexString(entryAddress) + ": " +
					e.getMessage(),
				e);
		}

		String prototype = "";
		try {
			prototype = function.getPrototypeString(false, false);
		}
		catch (RuntimeException e) {
			ghidra.util.Msg.warn(
				RuntimeMappers.class,
				"failed to read prototype for function 0x" + Long.toHexString(entryAddress) + ": " +
					e.getMessage(),
				e);
		}

		boolean isThunk = false;
		try {
			isThunk = function.isThunk();
		}
		catch (RuntimeException e) {
			ghidra.util.Msg.warn(
				RuntimeMappers.class,
				"failed to read thunk state for function 0x" + Long.toHexString(entryAddress) + ": " +
					e.getMessage(),
				e);
		}

		int parameterCount = 0;
		try {
			parameterCount = function.getParameterCount();
		}
		catch (RuntimeException e) {
			ghidra.util.Msg.warn(
				RuntimeMappers.class,
				"failed to read parameter count for function 0x" + Long.toHexString(entryAddress) + ": " +
					e.getMessage(),
				e);
		}

		return new FunctionsContract.FunctionRecord(
			entryAddress,
			name,
			startAddress,
			endAddress,
			size,
			namespaceName != null ? namespaceName : "",
			prototype != null ? prototype : "",
			isThunk,
			parameterCount,
			function.hasNoReturn(),
			function.getSignatureSource().name(),
			entrySpace);
	}

	// Scalar metadata only: resolving an overlay offset can populate its regions.
	// Never reconstruct an address or infer operation eligibility from this name.
	static String entryAddressSpaceName(Address entry) {
		if (entry == null) return null;
		var space = entry.getAddressSpace();
		if (space == null) return null;
		String name = space.getName();
		if (name == null || name.length() > 256 || name.isBlank()) return null;
		try {
			var encoded = StandardCharsets.UTF_8.newEncoder()
				.onMalformedInput(CodingErrorAction.REPORT)
				.onUnmappableCharacter(CodingErrorAction.REPORT)
				.encode(CharBuffer.wrap(name));
			return encoded.remaining() <= 256 ? name : null;
		}
		catch (CharacterCodingException invalidMetadata) {
			return null;
		}
	}

	static SymbolsContract.SymbolRecord toSymbolRecord(Symbol symbol) {
		if (symbol == null || symbol.isDeleted()) {
			return null;
		}
		String fullName = symbol.getName(true);
		String namespaceName = "";
		if (symbol.getParentNamespace() != null) {
			namespaceName = symbol.getParentNamespace().getName(true);
		}
		String typeName = symbol.getSymbolType() != null ? symbol.getSymbolType().toString() : "UNKNOWN";
		String sourceName = symbol.getSource() != null ? symbol.getSource().name() : "UNKNOWN";
		return new SymbolsContract.SymbolRecord(
			symbol.getID(),
			symbol.getAddress().getOffset(),
			symbol.getName(),
			fullName != null ? fullName : "",
			typeName,
			namespaceName != null ? namespaceName : "",
			sourceName,
			symbol.isPrimary(),
			symbol.isExternal(),
			symbol.isDynamic(),
			symbol.isExternalEntryPoint(),
			importSlotAddress(symbol));
	}

	/**
	 * The memory address that stands for an external symbol: the lowest defined
	 * data item in memory with a reference to it (a PE import address table slot,
	 * an ELF GOT entry), or 0 when the symbol is not external or has none. The
	 * offline backend applies the same rule to the program database.
	 */
	static long importSlotAddress(Symbol symbol) {
		if (!symbol.isExternal()) {
			return 0;
		}
		Program program = symbol.getProgram();
		Memory memory = program.getMemory();
		Listing listing = program.getListing();
		Address best = null;
		for (Reference ref : program.getReferenceManager().getReferencesTo(symbol.getAddress())) {
			Address from = ref.getFromAddress();
			if (!from.isMemoryAddress() || !memory.contains(from) ||
				listing.getDefinedDataAt(from) == null) {
				continue;
			}
			if (best == null || from.compareTo(best) < 0) {
				best = from;
			}
		}
		return best != null ? best.getOffset() : 0;
	}

	static XrefsContract.XrefRecord toXrefRecord(Reference reference) {
		if (reference == null) {
			return null;
		}
		String typeName = reference.getReferenceType() != null
				? reference.getReferenceType().toString()
				: "UNKNOWN";
		boolean isFlow = reference.getReferenceType() != null && reference.getReferenceType().isFlow();
		String sourceName = reference.getSource() != null ? reference.getSource().name() : "UNKNOWN";
		return new XrefsContract.XrefRecord(
			reference.getFromAddress().getOffset(),
			reference.getToAddress().getOffset(),
			reference.getOperandIndex(),
			typeName,
			reference.isPrimary(),
			sourceName,
			reference.getSymbolID(),
			reference.isExternalReference(),
			reference.isMemoryReference(),
			isFlow,
			0L,
			"",
			0L,
			"");
	}

	static TypesContract.TypeRecord toTypeRecord(DataTypeManager manager, DataType dataType) {
		if (manager == null || dataType == null || dataType.isDeleted()) {
			return null;
		}
		long typeId = manager.getID(dataType);
		String categoryPath = dataType.getCategoryPath() != null
				? dataType.getCategoryPath().getPath()
				: "";
		String sourceArchive = dataType.getSourceArchive() != null
				? dataType.getSourceArchive().getName()
				: "";
		String universalId = dataType.getUniversalID() != null
				? dataType.getUniversalID().toString()
				: "";
		return new TypesContract.TypeRecord(
			typeId,
			RuntimeSupport.nullableString(dataType.getName()),
			RuntimeSupport.nullableString(dataType.getPathName()),
			RuntimeSupport.nullableString(categoryPath),
			RuntimeSupport.nullableString(dataType.getDisplayName()),
			detectTypeKind(dataType),
			dataType.getLength(),
			dataType.isNotYetDefined(),
			RuntimeSupport.nullableString(sourceArchive),
			RuntimeSupport.nullableString(universalId));
	}

	static TypesContract.TypeAliasRecord toTypeAliasRecord(
			DataTypeManager manager,
			TypeDef dataType) {
		if (manager == null || dataType == null || dataType.isDeleted()) {
			return null;
		}
		long typeId = manager.getID(dataType);
		DataType base = dataType.getBaseDataType();
		String targetType = base != null ? RuntimeSupport.nullableString(base.getPathName()) : "";
		return new TypesContract.TypeAliasRecord(
			typeId,
			RuntimeSupport.nullableString(dataType.getPathName()),
			RuntimeSupport.nullableString(dataType.getName()),
			targetType,
			RuntimeSupport.nullableString(dataType.getDisplayName()));
	}

	static TypesContract.TypeUnionRecord toTypeUnionRecord(
			DataTypeManager manager,
			Union dataType) {
		if (manager == null || dataType == null || dataType.isDeleted()) {
			return null;
		}
		long typeId = manager.getID(dataType);
		long size = Math.max(0L, (long) dataType.getLength());
		return new TypesContract.TypeUnionRecord(
			typeId,
			RuntimeSupport.nullableString(dataType.getPathName()),
			RuntimeSupport.nullableString(dataType.getName()),
			size,
			RuntimeSupport.nullableString(dataType.getDisplayName()));
	}

	static TypesContract.TypeEnumRecord toTypeEnumRecord(
			DataTypeManager manager,
			ghidra.program.model.data.Enum dataType) {
		if (manager == null || dataType == null || dataType.isDeleted()) {
			return null;
		}
		long typeId = manager.getID(dataType);
		long width = Math.max(0L, (long) dataType.getLength());
		boolean signed;
		try {
			signed = dataType.isSigned();
		}
		catch (Exception ignored) {
			signed = false;
		}
		return new TypesContract.TypeEnumRecord(
			typeId,
			RuntimeSupport.nullableString(dataType.getPathName()),
			RuntimeSupport.nullableString(dataType.getName()),
			width,
			signed,
			RuntimeSupport.nullableString(dataType.getDisplayName()));
	}

	static int appendTypeEnumMembers(
			List<TypesContract.TypeEnumMemberRecord> out,
			DataTypeManager manager,
			ghidra.program.model.data.Enum enumType,
			int seen,
			int offset,
			int limit) {
		if (out == null || manager == null || enumType == null || enumType.isDeleted()) {
			return seen;
		}
		long typeId = manager.getID(enumType);
		String typePath = RuntimeSupport.nullableString(enumType.getPathName());
		String typeName = RuntimeSupport.nullableString(enumType.getName());
		String[] names = enumType.getNames();
		for (int i = 0; i < names.length; i++) {
			if (seen++ < offset) {
				continue;
			}
			String name = names[i];
			long value = 0L;
			try {
				value = enumType.getValue(name);
			}
			catch (Exception ignored) {
				value = 0L;
			}
			String comment = "";
			try {
				comment = RuntimeSupport.nullableString(enumType.getComment(name));
			}
			catch (Exception ignored) {
			}
			out.add(new TypesContract.TypeEnumMemberRecord(
				typeId,
				typePath,
				typeName,
				i,
				RuntimeSupport.nullableString(name),
				value,
				comment));
			if (out.size() >= limit) {
				break;
			}
		}
		return seen;
	}

	static int appendTypeMembers(
			List<TypesContract.TypeMemberRecord> out,
			DataTypeManager manager,
			Composite composite,
			int seen,
			int offset,
			int limit) {
		if (out == null || manager == null || composite == null || composite.isDeleted()) {
			return seen;
		}
		long parentTypeId = manager.getID(composite);
		String parentPath = RuntimeSupport.nullableString(composite.getPathName());
		String parentName = RuntimeSupport.nullableString(composite.getName());
		// getComponents() includes the undefined DEFAULT padding filler present in
		// every non-packed structure (emitting one phantom "field_<n>" member per
		// padding byte). getDefinedComponents() returns only the real declared fields.
		DataTypeComponent[] components = composite.getDefinedComponents();
		for (int i = 0; i < components.length; i++) {
			DataTypeComponent component = components[i];
			if (component == null) {
				continue;
			}
			if (seen++ < offset) {
				continue;
			}
			// Use the component's real ordinal, not the array index: getDefinedComponents
			// skips filler so array index != ordinal in a non-packed struct.
			int ordinal = component.getOrdinal();
			String name = RuntimeSupport.nullableString(component.getFieldName());
			if (name.isBlank()) {
				name = "field_" + ordinal;
			}
			DataType memberType = component.getDataType();
			String memberTypePath = memberType != null
					? RuntimeSupport.nullableString(memberType.getPathName())
					: "";
			long size = Math.max(0L, (long) component.getLength());
			String comment = RuntimeSupport.nullableString(component.getComment());
			out.add(new TypesContract.TypeMemberRecord(
				parentTypeId,
				parentPath,
				parentName,
				ordinal,
				name,
				memberTypePath,
				component.getOffset(),
				size,
				comment));
			if (out.size() >= limit) {
				break;
			}
		}
		return seen;
	}

	static TypesContract.FunctionSignatureRecord toFunctionSignatureRecord(Function function) {
		if (function == null) {
			return null;
		}
		String prototype = function.getPrototypeString(false, false);
		String returnType = "";
		DataType returnDataType = function.getReturnType();
		if (returnDataType != null) {
			returnType = RuntimeSupport.nullableString(returnDataType.getPathName());
		}

		List<TypesContract.ParameterRecord> parameters = new ArrayList<>();
		for (Parameter parameter : function.getParameters(VariableFilter.PARAMETER_FILTER)) {
			if (parameter == null) {
				continue;
			}
			DataType effectiveDataType = parameter.getDataType();
			DataType formalDataType = parameter.getFormalDataType();
			parameters.add(new TypesContract.ParameterRecord(
				parameter.getOrdinal(),
				RuntimeSupport.nullableString(parameter.getName()),
				effectiveDataType != null ? RuntimeSupport.nullableString(effectiveDataType.getPathName()) : "",
				formalDataType != null ? RuntimeSupport.nullableString(formalDataType.getPathName()) : "",
				parameter.isAutoParameter(),
				parameter.isForcedIndirect()));
		}

		return new TypesContract.FunctionSignatureRecord(
			function.getEntryPoint().getOffset(),
			RuntimeSupport.nullableString(function.getName()),
			RuntimeSupport.nullableString(prototype),
			returnType,
			function.hasVarArgs(),
			RuntimeSupport.nullableString(function.getCallingConventionName()),
			parameters);
	}

	static void appendCommentIfPresent(
			List<ListingContract.CommentRecord> rows,
			long address,
			ListingContract.CommentKind kind,
			String text) {
		if (rows == null || kind == null || text == null || text.isBlank()) {
			return;
		}
		rows.add(new ListingContract.CommentRecord(address, kind, text));
	}

	private static String detectTypeKind(DataType dataType) {
		if (dataType instanceof TypeDef) {
			return "TYPEDEF";
		}
		if (dataType instanceof Structure) {
			return "STRUCT";
		}
		if (dataType instanceof Union) {
			return "UNION";
		}
		if (dataType instanceof ghidra.program.model.data.Enum) {
			return "ENUM";
		}
		if (dataType instanceof Pointer) {
			return "POINTER";
		}
		if (dataType instanceof Array) {
			return "ARRAY";
		}
		if (dataType instanceof FunctionDefinition) {
			return "FUNCTION_DEF";
		}
		if (dataType instanceof BuiltInDataType) {
			return "BUILTIN";
		}
		return "OTHER";
	}
}
