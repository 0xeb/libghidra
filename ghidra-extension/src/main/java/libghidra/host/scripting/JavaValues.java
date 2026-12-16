// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

package libghidra.host.scripting;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import libghidra.host.contract.JavaContract;

/** Explicit value conversion: never reflect over a Ghidra object graph. */
public final class JavaValues {
	private JavaValues() {}
	private static final BigInteger MAX_UINT = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
	public static JavaContract.Value encode(Object value) {
		return encode(value, 0, new IdentityHashMap<>(), new long[] {0});
	}
	private static int textSize(String value) {
		for (int i = 0; i < value.length(); i++) {
			char c = value.charAt(i);
			if (Character.isHighSurrogate(c)) {
				if (++i == value.length() || !Character.isLowSurrogate(value.charAt(i)))
					throw new IllegalArgumentException("Java result contains an unpaired surrogate");
			} else if (Character.isLowSurrogate(c)) {
				throw new IllegalArgumentException("Java result contains an unpaired surrogate");
			}
		}
		return value.getBytes(StandardCharsets.UTF_8).length;
	}
	private static void account(long[] size, long amount) {
		size[0] += amount;
		if (size[0] > 8 * 1024 * 1024)
			throw new IllegalArgumentException("Java result exceeds 8 MiB");
	}
	private static JavaContract.Value encode(
	    Object v, int depth, IdentityHashMap<Object, Boolean> seen, long[] size) {
		if (depth > 64)
			throw new IllegalArgumentException("Java result exceeds depth 64");
		account(size, 16);
		if (v == null)
			return new JavaContract.Value(JavaContract.Kind.NULL, null);
		if (v instanceof Boolean b)
			return new JavaContract.Value(JavaContract.Kind.BOOL, b);
		if (v instanceof Byte || v instanceof Short || v instanceof Integer || v instanceof Long)
			return new JavaContract.Value(JavaContract.Kind.INT, ((Number) v).longValue());
		if (v instanceof BigInteger b) {
			if (b.signum() < 0 || b.compareTo(MAX_UINT) > 0)
				throw new IllegalArgumentException("unsigned Java result outside uint64 range");
			return new JavaContract.Value(JavaContract.Kind.UINT, b);
		}
		if (v instanceof Float || v instanceof Double) {
			double n = ((Number) v).doubleValue();
			if (!Double.isFinite(n))
				throw new IllegalArgumentException("Java result must be finite");
			return new JavaContract.Value(JavaContract.Kind.DOUBLE, n);
		}
		if (v instanceof Character c)
			v = c.toString();
		if (v instanceof String s) {
			account(size, textSize(s));
			return new JavaContract.Value(JavaContract.Kind.STRING, s);
		}
		if (v instanceof byte[] bytes) {
			account(size, bytes.length);
			return new JavaContract.Value(JavaContract.Kind.BYTES, bytes.clone());
		}
		if (seen.put(v, Boolean.TRUE) != null)
			throw new IllegalArgumentException("cyclic Java result");
		try {
			if (v instanceof List<?> list) {
				List<JavaContract.Value> out = new ArrayList<>();
				for (Object item : list) out.add(encode(item, depth + 1, seen, size));
				return new JavaContract.Value(JavaContract.Kind.LIST, out);
			}
			if (v instanceof Map<?,?> map) {
				Map<String, JavaContract.Value> out = new LinkedHashMap<>();
				for (var item : map.entrySet()) {
					if (!(item.getKey() instanceof String key))
						throw new IllegalArgumentException("Java result map keys must be strings");
					account(size, textSize(key));
					out.put(key, encode(item.getValue(), depth + 1, seen, size));
				}
				return new JavaContract.Value(JavaContract.Kind.OBJECT, out);
			}
			throw new IllegalArgumentException("unsupported Java result type: " + v.getClass().getName());
		} finally {
			seen.remove(v);
		}
	}
	@SuppressWarnings("unchecked")
	public static Object decode(JavaContract.Value value) {
		return switch (value.kind()) {
			case NULL -> null;
			case LIST -> {
				List<Object> out = new ArrayList<>();
				for (var item : (List<JavaContract.Value>) value.value()) out.add(decode(item));
				yield out;
			}
			case OBJECT -> {
				Map<String, Object> out = new LinkedHashMap<>();
				((Map<String, JavaContract.Value>) value.value()).forEach((k, v) -> out.put(k, decode(v)));
				yield out;
			}
			case BYTES -> ((byte[]) value.value()).clone();
			default -> value.value();
		};
	}
}
