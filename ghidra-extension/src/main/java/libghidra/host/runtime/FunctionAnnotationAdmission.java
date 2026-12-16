// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
package libghidra.host.runtime;

import java.io.IOException;
import java.util.Arrays;
import db.*;
import ghidra.framework.Application;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import libghidra.host.contract.FunctionAnnotationContract.AbiScalars;
import libghidra.host.contract.FunctionAnnotationContract.Reason;
import static libghidra.host.runtime.FunctionAnnotationMutation.fail;

/** Read-only fixed-schema/index qualification. Invoke before constructing FunctionDB. */
final class FunctionAnnotationAdmission {
	private final ProgramDB program;
	private final Table functions, symbols, thunks;
	FunctionAnnotationAdmission(ProgramDB program) {
		this.program=program;
		if(program.getClass()!=ProgramDB.class || !"12.2".equals(Application.getApplicationVersion()) ||
			!"x86:LE:64:default".equals(program.getLanguageID().toString()) || program.getSynchronizedDomainObjects()!=null)
			throw fail(SessionRpcException.NOT_SUPPORTED,Reason.PROFILE_UNSUPPORTED,"unreviewed program/version/language/transaction profile");
		DBHandle db=program.getDBHandle();
		functions=table(db,"Function Data",new Schema(3,"ID",new Field[]{LongField.INSTANCE,IntField.INSTANCE,
			IntField.INSTANCE,IntField.INSTANCE,ByteField.INSTANCE,ByteField.INSTANCE,StringField.INSTANCE},
			new String[]{"Return DataType ID","StackPurge","StackReturnOffset","StackLocalSize","Flags","Calling Convention ID","Return Storage"}));
		thunks=table(db,"Thunk Functions",new Schema(0,"ID",new Field[]{LongField.INSTANCE},new String[]{"Linked Function ID"}),0);
		symbols=table(db,"Symbols",new Schema(5,"Key",new Field[]{StringField.INSTANCE,LongField.INSTANCE,
			LongField.INSTANCE,ByteField.INSTANCE,ByteField.INSTANCE,LongField.INSTANCE,LongField.INSTANCE,
			LongField.INSTANCE,IntField.INSTANCE,StringField.INSTANCE,StringField.INSTANCE,StringField.INSTANCE,
			StringField.INSTANCE,IntField.INSTANCE},new String[]{"Name","Address","Namespace","Symbol Type","Flags",
			"Locator Hash","Primary","Datatype","Variable Offset","ExtOrigImportName","ExtProgAddr","Comment","LibPath","LibOrdinal"},
			new int[]{5,6,7,8,9,10,11,12,13}),0,1,2,5,6);
	}
	private static Table table(DBHandle db,String name,Schema expected,int...indexes) {
		if(db.isClosed()) throw fail(SessionRpcException.ACCESS_CONFLICT,Reason.BUSY,"database closing");
		Table table=db.getTable(name);
		if(table==null || !expected.equals(table.getSchema()) || !Arrays.equals(expected.getFieldNames(),table.getSchema().getFieldNames()))
			throw fail(SessionRpcException.NOT_SUPPORTED,Reason.PROFILE_UNSUPPORTED,"unreviewed native schema: "+name);
		for(int column:indexes) if(Arrays.stream(table.getIndexedColumns()).noneMatch(i->i==column))
			throw fail(SessionRpcException.NOT_SUPPORTED,Reason.PROFILE_UNSUPPORTED,"missing native index: "+name);
		return table;
	}
	Long prepare(Address address,boolean writer) throws IOException {
		long key=program.getAddressMap().getKey(address,false);
		// An unmapped address-map key is not an equality lookup for the requested address.
		if(key==ghidra.program.database.map.AddressMap.INVALID_ADDRESS_KEY) return null;
		LongField value=new LongField(key);
		RecordIterator rows=symbols.indexIterator(6,value,value,true);
		if(!rows.hasNext())return null;
		DBRecord symbol=rows.next();
		if(rows.hasNext()) throw fail(SessionRpcException.NOT_SUPPORTED,Reason.INCONSISTENT_STATE,"multiple exact primary symbols");
		if(Byte.toUnsignedInt(symbol.getByteValue(3))!=SymbolType.FUNCTION.getID())return null;
		long id=symbol.getKey();
		if(!functions.hasRecord(id)) throw fail(SessionRpcException.NOT_SUPPORTED,Reason.INCONSISTENT_STATE,"primary function missing native record");
		if(thunks.hasRecord(id)) throw fail(SessionRpcException.NOT_SUPPORTED,Reason.OUTGOING_THUNK,"outgoing thunk rejected before function acquisition");
		if(writer && thunks.hasRecord(new LongField(id),0))
			throw fail(SessionRpcException.NOT_SUPPORTED,Reason.INCOMING_DEPENDENCY,"incoming thunk rejected before setter acquisition");
		return id;
	}
	private DBRecord scalarRecord(long id) throws IOException {
		DBRecord record=functions.getRecord(id);
		if(record==null)throw fail(SessionRpcException.INTERNAL_ERROR,Reason.INCONSISTENT_STATE,"admitted function record disappeared");
		return record;
	}
	/** Fresh table state, not the mutable FunctionDB record passed to a failed setter. */
	boolean noReturn(long id,Function function) throws IOException {
		return checkedNoReturn(function.hasNoReturn(),scalarRecord(id).getByteValue(4));
	}
	static boolean checkedNoReturn(boolean cached,int storedFlags) {
		// Reviewed FunctionAdapter flag at Functions v3: no-return is bit 2.
		if(cached!=((storedFlags&4)!=0))
			throw fail(SessionRpcException.INTERNAL_ERROR,Reason.NATIVE_FAILURE,"cached NoReturn disagrees with fresh native function record");
		return cached;
	}
	void verifyAbi(long id,AbiScalars a) throws IOException {
		DBRecord record=scalarRecord(id);
		int purge=record.getIntValue(1),flags=Byte.toUnsignedInt(record.getByteValue(4));
		String convention=program.getDataTypeManager().getCallingConventionName(record.getByteValue(5));
		SourceType source=SourceType.getSourceType((flags&0x70)>>>4);
		if(a.rawStackPurge()!=purge || a.nativeIsValid()!=(purge<=0xffffff) ||
			a.varArgs()!=((flags&1)!=0) || a.customVariableStorage()!=((flags&8)!=0) || source==null ||
			!source.name().equals(a.signatureSource()) || !java.util.Objects.equals(convention,a.callingConventionName()))
			throw fail(SessionRpcException.INTERNAL_ERROR,Reason.NATIVE_FAILURE,"cached ABI scalars disagree with fresh native function record");
	}
}
