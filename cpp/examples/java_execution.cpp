// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#include <iostream>

#include "libghidra/ghidra.hpp"

// Usage: api_java_execution [http://127.0.0.1:18080]
// Connect to a host with a program open. No extension rebuild between calls.
int main(int argc, char** argv) {
  auto client = ghidra::connect(argc > 1 ? argv[1] : "http://127.0.0.1:18080");
  auto session = client->CreateJavaSession();
  if (!session.ok()) {
    std::cerr << session.status.message << '\n';
    return 1;
  }
  auto run = [&](ghidra::JavaExecutionRequest request) {
    auto result = client->ExecuteJava(request);
    const auto* report =
        result.ok() ? &*result.value
                    : result.status.details_as<ghidra::JavaExecutionReport>();
    if (report) {
      std::cout << report->stdout_text;
      std::cerr << report->stderr_text;
      if (report->result) {
        auto json = ghidra::JavaValueToJson(*report->result);
        if (json.ok()) std::cout << *json.value << '\n';
      }
      for (const auto& d : report->diagnostics)
        std::cerr << d.source_name << ':' << d.line << ':' << d.column << ": "
                  << d.message << '\n';
    }
    if (!result.ok())
      std::cerr << result.status.code << ": " << result.status.message << '\n';
    return result.ok();
  };
  ghidra::JavaExecutionRequest request;
  request.session_id = session.value->session_id;
  request.input = ghidra::JavaSnippet{R"(
    var functions = currentProgram.getFunctionManager();
    session.put("functions", functions);
    result(Map.of("program", currentProgram.getName(), "functions", functions.getFunctionCount()));
  )"};
  bool ok = run(request);
  request.input = ghidra::JavaSnippet{"result(functions.getFunctionCount());"};
  ok = run(request) && ok;
  request.input = ghidra::JavaScriptSource{"Probe", {{"Probe.java", R"(
    import ghidra.app.script.GhidraScript;
    import static libghidra.host.scripting.JavaExecution.*;
    public class Probe extends GhidraScript {
      public void run() {
        result(((ghidra.program.model.listing.FunctionManager)session().get("functions")).getFunctionCount());
      }
    }
  )"}}};
  ok = run(request) && ok;
  request.session_id
      .clear();  // Independent preview, followed by a committed edit.
  request.input = ghidra::JavaSnippet{R"(
    currentProgram.getOptions("Java exploration").setString("note", "dynamic Java example");
    result(currentProgram.getOptions("Java exploration").getString("note", ""));
  )"};
  request.transaction_mode = ghidra::JavaTransactionMode::kPreview;
  ok = run(request) && ok;
  request.transaction_mode = ghidra::JavaTransactionMode::kCommit;
  ok = run(request) && ok;
  auto closed = client->CloseJavaSession(session.value->session_id);
  return ok && closed.ok() ? 0 : 1;
}
