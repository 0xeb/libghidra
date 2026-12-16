// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.runtime;
import java.util.List;
import libghidra.host.contract.JavaContract;

public interface JavaOperations {
	JavaContract.SessionInfo createJavaSession(JavaContract.CreateRequest request);
	List<JavaContract.SessionInfo> listJavaSessions(JavaContract.ListRequest request);
	JavaContract.SessionInfo resetJavaSession(JavaContract.SessionRequest request);
	JavaContract.CloseResponse closeJavaSession(JavaContract.SessionRequest request);
	JavaContract.Report executeJava(JavaContract.Request request);
}
