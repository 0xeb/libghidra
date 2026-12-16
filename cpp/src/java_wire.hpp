// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#pragma once
#include "libghidra/java.hpp"
#include "libghidra/java.pb.h"

namespace libghidra::client::java_wire {
void encode(const JavaValue& value, libghidra::JavaValue* out, int depth = 0);
JavaValue decode(const libghidra::JavaValue& value, int depth = 0);
JavaExecutionReport report(const libghidra::JavaExecutionReport& value);
JavaSessionInfo session(const libghidra::JavaSessionInfo& value);
}  // namespace libghidra::client::java_wire
