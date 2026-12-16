// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.service;
import java.util.List;
import libghidra.host.contract.JavaContract;
import libghidra.host.runtime.JavaOperations;

public final class JavaServiceHandler implements JavaOperations {
	private final JavaOperations runtime;
	public JavaServiceHandler(JavaOperations runtime) {
		this.runtime = runtime;
	}
	public JavaContract.SessionInfo createJavaSession(JavaContract.CreateRequest r) {
		return runtime.createJavaSession(r);
	}
	public List<JavaContract.SessionInfo> listJavaSessions(JavaContract.ListRequest r) {
		return runtime.listJavaSessions(r);
	}
	public JavaContract.SessionInfo resetJavaSession(JavaContract.SessionRequest r) {
		return runtime.resetJavaSession(r);
	}
	public JavaContract.CloseResponse closeJavaSession(JavaContract.SessionRequest r) {
		return runtime.closeJavaSession(r);
	}
	public JavaContract.Report executeJava(JavaContract.Request r) {
		return runtime.executeJava(r);
	}
}
