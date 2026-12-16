// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
package libghidra.host.contract;

/** Shared typed source metadata. Descriptor absence means unavailable. */
public final class CommonContract {
	private CommonContract() { }

	public record AddressSpaceDescriptor(String name, String kind, int addressSizeBits,
		int addressableUnitSizeBytes, long minOffset, long maxOffset, boolean isOverlay,
		String physicalSpaceName) { }
}
