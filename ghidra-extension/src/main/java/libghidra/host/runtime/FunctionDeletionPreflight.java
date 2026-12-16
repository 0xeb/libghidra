// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
package libghidra.host.runtime;

import java.io.IOException;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;
import db.*;
import ghidra.framework.Application;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.*;
import libghidra.host.contract.FunctionsContract;
import static libghidra.host.contract.FunctionsContract.DeletionReason.*;

/** Read-only, version-qualified native indexes. Caller holds DB write/binding exclusion. */
final class FunctionDeletionPreflight {
	static final String PROFILE = "programdb.delete.single.shared.p1";
	static final int CHILD_LIMIT = 32, REFERENCE_LIMIT = 64, RANGE_LIMIT = 8,
		TAG_LIMIT = 64, ADDRESS_SYMBOL_LIMIT = 64;
	static final long BODY_LIMIT = 4096;
	private final ProgramDB program;
	private final Runnable beforeCheckpoint;
	private final Table thunks, symbols, bodies, tags, mappings;
	private Integer children, references, bodyRecords, tagMappings, addressSymbols;
	private Boolean incomingThunk;

	static final class Rejection extends RuntimeException {
		final FunctionsContract.DeletionReason reason;
		Rejection(FunctionsContract.DeletionReason reason, String message) {
			super(message); this.reason = reason;
		}
	}
	private static void reject(FunctionsContract.DeletionReason reason, String message) {
		throw new Rejection(reason, message);
	}
	FunctionDeletionPreflight(ProgramDB program) {
		this(program, () -> {});
	}
	FunctionDeletionPreflight(ProgramDB program, Runnable beforeCheckpoint) {
		this.program = program;
		this.beforeCheckpoint = beforeCheckpoint;
		// The reviewed synchronized-domain getter returns a cached array reference;
		// checking presence does not enumerate or materialize the group.
		if (program.getClass() != ProgramDB.class || !"12.2".equals(Application.getApplicationVersion()) ||
			!"x86:LE:64:default".equals(program.getLanguageID().toString()) ||
			program.getSynchronizedDomainObjects() != null) {
			reject(PROFILE_UNSUPPORTED, "single deletion requires the reviewed ProgramDB/language/version profile");
		}
		var handle = program.getDBHandle();
		thunks = requireTable(handle, "Thunk Functions", false,
			new Schema(0, "ID", new Field[]{LongField.INSTANCE}, new String[]{"Linked Function ID"}), 0);
		symbols = requireTable(handle, "Symbols", false, new Schema(5, "Key", new Field[]{
			StringField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE, ByteField.INSTANCE,
			ByteField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE,
			IntField.INSTANCE, StringField.INSTANCE, StringField.INSTANCE, StringField.INSTANCE,
			StringField.INSTANCE, IntField.INSTANCE}, new String[]{"Name", "Address", "Namespace",
			"Symbol Type", "Flags", "Locator Hash", "Primary", "Datatype", "Variable Offset",
			"ExtOrigImportName", "ExtProgAddr", "Comment", "LibPath", "LibOrdinal"},
			new int[]{5,6,7,8,9,10,11,12,13}), 0,1,2,5,6);
		bodies = requireTable(handle, "Range Map - SCOPE ADDRESSES", true,
			new Schema(0, "From", new Field[]{LongField.INSTANCE, LongField.INSTANCE},
				new String[]{"To", "Value"}), 1);
		tags = requireTable(handle, "Function Tags", true,
			new Schema(0, "ID", new Field[]{StringField.INSTANCE, StringField.INSTANCE},
				new String[]{"Tag", "Comment"}));
		mappings = requireTable(handle, "Function Tag Map", true,
			new Schema(0, "ID", new Field[]{LongField.INSTANCE, LongField.INSTANCE},
				new String[]{"Function ID", "Tag ID"}), 0);
		requireTable(handle, "FROM REFS", false, new Schema(0, "From Address",
			new Field[]{IntField.INSTANCE, BinaryField.INSTANCE}, new String[]{"Number of Refs", "Ref Data"}));
		requireTable(handle, "TO REFS", false, new Schema(1, "To Address",
			new Field[]{IntField.INSTANCE, BinaryField.INSTANCE, ByteField.INSTANCE},
			new String[]{"Number of Refs", "Ref Data", "Ref Level"}));
		if (mappings != null && tags == null && mappings.getRecordCount() != 0)
			reject(PROFILE_UNSUPPORTED, "tag mappings without a qualified tag catalog");
	}
	private static Table requireTable(DBHandle handle, String name, boolean lazy,
			Schema expected, int... indexes) {
		if (handle.isClosed()) throw new SessionRpcException(SessionRpcException.ACCESS_CONFLICT,
			"program database is closing during profile qualification");
		Table table = handle.getTable(name);
		if (table == null && lazy) return null;
		if (table == null || !expected.equals(table.getSchema()) ||
			!Arrays.equals(expected.getFieldNames(), table.getSchema().getFieldNames()))
			reject(PROFILE_UNSUPPORTED, "unsupported native table schema: " + name);
		for (int column : indexes) {
			if (Arrays.stream(table.getIndexedColumns()).noneMatch(i -> i == column))
				reject(PROFILE_UNSUPPORTED, "missing native table index: " + name);
		}
		return table;
	}
	private RecordIterator equalRecords(Table table, int column, long value) throws IOException {
		LongField key = new LongField(value);
		return table.indexIterator(column, key, key, true);
	}
	private void checkpoint() { beforeCheckpoint.run(); RequestCancellation.throwIfCancelled(); }

	/** Guard before getFunctionAt: constructing a FunctionDB resolves its thunk target recursively. */
	Long prepareTarget(Address address) throws IOException {
		checkpoint();
		long addressKey = program.getAddressMap().getKey(address, false);
		RecordIterator primary = equalRecords(symbols, 6, addressKey);
		if (!primary.hasNext()) return null;
		DBRecord symbol = primary.next();
		if (primary.hasNext()) reject(PROFILE_UNSUPPORTED, "multiple primary symbols at exact target");
		if (Byte.toUnsignedInt(symbol.getByteValue(3)) != SymbolType.FUNCTION.getID()) return null;
		long id = symbol.getKey();
		incomingThunk = thunks.hasRecord(new LongField(id), 0);
		if (incomingThunk) reject(DEPENDENCY_PRESENT, "incoming thunk dependency");
		DBRecord thunk = thunks.getRecord(id);
		if (thunk != null) {
			long linked = thunk.getLongValue(0);
			if (thunks.hasRecord(linked)) reject(DEPENDENCY_PRESENT, "outgoing thunk chain outside profile");
			Symbol linkedSymbol = program.getSymbolTable().getSymbol(linked);
			if (linkedSymbol == null || linkedSymbol.getSymbolType() != SymbolType.FUNCTION ||
				!linkedSymbol.getAddress().isMemoryAddress())
				reject(PROFILE_UNSUPPORTED, "leaf thunk target outside reviewed memory profile");
			checkChildren(linked, new LinkedHashSet<>(), false);
		}
		return id;
	}
	void check(Function function) throws IOException {
		checkpoint();
		long id = function.getID();
		// No getTags/getAllFunctionTags before these constant/indexed guards.
		if (tags != null && tags.getRecordCount() > TAG_LIMIT)
			reject(PREFLIGHT_LIMIT, "tag catalog exceeds profile limit");
		tagMappings = 0;
		if (mappings != null) {
			RecordIterator rows = equalRecords(mappings, 0, id);
			while (rows.hasNext()) {
				checkpoint();
				if (tagMappings == TAG_LIMIT) reject(PREFLIGHT_LIMIT, "function tag mapping limit");
				rows.next(); tagMappings++;
			}
		}
		Set<Address> affected = new LinkedHashSet<>();
		affected.add(function.getEntryPoint());
		children = 0;
		checkChildren(id, affected, true);
		// A public getBody() builds the complete set. Guard the native value index first.
		if (bodies == null) reject(PROFILE_UNSUPPORTED, "missing function body range map");
		bodyRecords = 0;
		RecordIterator ranges = equalRecords(bodies, 1, id);
		while (ranges.hasNext()) {
			checkpoint();
			if (bodyRecords == RANGE_LIMIT) reject(PREFLIGHT_LIMIT, "body record limit");
			ranges.next(); bodyRecords++;
		}
		AddressSetView body = function.getBody();
		if (body.getNumAddressRanges() > RANGE_LIMIT)
			reject(PREFLIGHT_LIMIT, "body address/range limit");
		java.math.BigInteger bodySize = java.math.BigInteger.ZERO;
		for (AddressRange range : body.getAddressRanges()) {
			bodySize = bodySize.add(range.getBigLength());
			if (bodySize.compareTo(java.math.BigInteger.valueOf(BODY_LIMIT)) > 0)
				reject(PREFLIGHT_LIMIT, "body address limit");
			if (!range.getMinAddress().getAddressSpace().equals(function.getEntryPoint().getAddressSpace()))
				reject(PROFILE_UNSUPPORTED, "cross-space function body outside profile");
		}
		addressSymbols = 0;
		references = 0;
		for (Address address : affected) {
			checkpoint();
			SymbolIterator syms = program.getSymbolTable().getSymbolsAsIterator(address);
			while (syms.hasNext()) {
				if (addressSymbols == ADDRESS_SYMBOL_LIMIT)
					reject(PREFLIGHT_LIMIT, "affected-address symbol limit");
				syms.next(); addressSymbols++;
			}
			addReferences(program.getReferenceManager().getReferenceCountTo(address));
		}
		// Source addresses are indexed; do not load a next reference list outside the body.
		AddressIterator sources = program.getReferenceManager().getReferenceSourceIterator(body, true);
		while (sources.hasNext()) {
			checkpoint();
			addReferences(program.getReferenceManager().getReferenceCountFrom(sources.next()));
		}
	}
	private void addReferences(int count) {
		if (count < 0) reject(PROFILE_UNSUPPORTED, "invalid native reference count");
		if (count > REFERENCE_LIMIT - references) {
			references = REFERENCE_LIMIT + 1; // Bounded lower bound, not an invented total fanout.
			reject(PREFLIGHT_LIMIT, "affected reference limit");
		}
		references += count;
	}
	private void checkChildren(long id, Set<Address> affected, boolean countEvidence) throws IOException {
		RecordIterator rows = equalRecords(symbols, 2, id);
		int seen = 0;
		while (rows.hasNext()) {
			checkpoint();
			if (seen == CHILD_LIMIT) reject(PREFLIGHT_LIMIT, "direct child symbol limit");
			DBRecord row = rows.next(); seen++;
			if (countEvidence) children = seen;
			int type = Byte.toUnsignedInt(row.getByteValue(3));
			if (type != SymbolType.LABEL.getID() && type != SymbolType.PARAMETER.getID() &&
				type != SymbolType.LOCAL_VAR.getID())
				reject(DEPENDENCY_PRESENT, "nested namespace or unexpected child symbol type");
			if (type == SymbolType.LABEL.getID()) {
				Symbol symbol = program.getSymbolTable().getSymbol(row.getKey());
				if (symbol == null || !symbol.getAddress().isMemoryAddress())
					reject(PROFILE_UNSUPPORTED, "nonmemory child label outside profile");
				affected.add(symbol.getAddress());
			}
		}
	}
	FunctionsContract.FunctionDeletionPreflight evidence() {
		return new FunctionsContract.FunctionDeletionPreflight(children, references, bodyRecords,
			tagMappings, addressSymbols, incomingThunk);
	}
}
