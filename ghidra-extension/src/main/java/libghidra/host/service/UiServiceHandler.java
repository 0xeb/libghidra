// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.service;

import libghidra.host.contract.UiContract;
import libghidra.host.runtime.UiOperations;

public final class UiServiceHandler implements UiOperations {
	private final UiOperations runtime;

	public UiServiceHandler(UiOperations runtime) {
		this.runtime = runtime;
	}

	@Override
	public UiContract.GetUiContextResponse getUiContext(UiContract.GetUiContextRequest request) {
		if (request == null) {
			request = new UiContract.GetUiContextRequest();
		}
		return runtime.getUiContext(request);
	}

	@Override
	public UiContract.NavigateUiResponse navigateUi(UiContract.NavigateUiRequest request) {
		if (request == null) {
			request = new UiContract.NavigateUiRequest("", false, 0L, "", "", "", false, false, 0L, 0L);
		}
		return runtime.navigateUi(request);
	}
}
