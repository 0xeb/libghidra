// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
package libghidra.host.rpc;

import com.google.protobuf.Any;
import com.google.protobuf.Message;
import libghidra.host.contract.FunctionsContract;
import libghidra.host.contract.JavaContract;

/** Shared typed error encoding. Human messages retain their original meaning. */
final class RpcErrorDetails {
	private RpcErrorDetails() {}
	static Any pack(Object details) {
		if(details instanceof Any any) return any;
		if(details instanceof JavaContract.Report report) return Any.pack(JavaRpcCodec.report(report));
		if(details instanceof FunctionsContract.FunctionDeletionReport report) return Any.pack(FunctionDeletionRpcCodec.report(report));
		if(details instanceof libghidra.host.contract.FunctionAnnotationContract.NoReturnReport report) return Any.pack(FunctionAnnotationRpcCodec.report(report));
		if(details instanceof libghidra.host.contract.FunctionAnnotationContract.FactsReport report) return Any.pack(FunctionAnnotationRpcCodec.report(report));
		if(details instanceof Message message) return Any.pack(message);
		return null;
	}
}
