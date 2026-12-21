# libghidra Proto Contracts

This directory is the source of truth for all external API contracts. The current
contracts define 118 typed domain RPCs across 11 service areas, plus one generic
transport RPC.

## Service Catalog

| Proto file | Service | RPCs | Description |
|-----------|---------|------|-------------|
| `health.proto` | HealthService | 2 | `GetStatus`, `GetCapabilities` |
| `session.proto` | SessionService | 17 | Project and program lifecycle (`OpenProject`, `CloseProject`, `ListProjectFiles`, `ImportProgram`, `OpenProgram`, `CloseProgram`, `SaveProgram`, `DiscardProgram`, `GetRevision`, `Shutdown`), perf benchmarks (`Add`/`List`/`Clear`/`DeletePerfBenchmark`), program options (`ListProgramOptions`, `SetProgramOption`) and transaction history (`ListTransactions`) |
| `analysis.proto` | AnalysisService | 3 | Background auto-analysis jobs: `StartAnalysis`, `ListAnalysisJobs`, `CancelAnalysis` |
| `memory.proto` | MemoryService | 8 | `ReadBytes`, `WriteBytes`, `PatchBytesBatch`, `ListMemoryBlocks`, `CreateMemoryBlock`, `RemoveMemoryBlock`, `MoveMemoryBlock`, `SetMemoryBlockAttributes` |
| `functions.proto` | FunctionsService | 19 | Functions, guarded single-definition deletion, leaf functions, CFG, structural analysis, stack frames, and function tags |
| `symbols.proto` | SymbolsService | 5 | `GetSymbol`, `ListSymbols`, `CreateLabel`, `RenameSymbol`, `DeleteSymbol` |
| `xrefs.proto` | XrefsService | 1 | `ListXrefs` |
| `types.proto` | TypesService | 34 | Types, aliases, enums, members, function signatures, parameters, locals, data type application, declaration parsing |
| `decompiler.proto` | DecompilerService | 3 | `DecompileFunction`, `ListDecompilations`, `GetPcode` |
| `listing.proto` | ListingService | 21 | Instructions and per-operand decoding, comments, data items, bookmarks, breakpoints, defined strings |
| `java.proto` | JavaService | 5 | Execute snippets or full source; create, list, reset, and close persistent Java sessions (C++ live SDK) |
| `ui.proto` | UiService | 2 | Live Ghidra GUI context snapshot (`GetUiContext`) and GUI view/target navigation (`NavigateUi`) |
| `common.proto` | — | 0 | Shared types: `ErrorDetail`, `Pagination`, `AddressRange`, `ShutdownPolicy` |
| `rpc.proto` | RpcService | 1 | Generic `Call` — `RpcRequest`/`RpcResponse` envelope |

**Total: 120 domain service RPCs + 1 transport RPC = 121 RPCs**

Client SDKs may expose convenience names that differ from the wire RPC name. For
example, the wire RPC is `DecompilerService/DecompileFunction`, while SDKs expose
helpers such as `get_decompilation` and `GetDecompilation`.

## Transport

Binary protobuf over HTTP — **not gRPC**.

- Endpoint: `POST /rpc`
- Request body: serialized `libghidra.RpcRequest` (contains method name + serialized inner request)
- Response body: serialized `libghidra.RpcResponse` (contains serialized inner response or error)
- Defined in `rpc.proto`

### Execution failures

`JavaService/ExecuteJava` returns `JavaExecutionReport` on success. On failure,
`success` is false with the normal error code and optional typed `error_details`
containing the report. Output and compiler diagnostics therefore survive failures
without representing failed writes as successful RPCs. Java values use an explicit
recursive `oneof`, preserving signed/unsigned 64-bit integers and bytes.

`FunctionsService/DeleteFunctionDefinition` uses the same typed error channel for
`FunctionDeletionReport`. It requires an original program context, one exact
qualified entry and positive `functions.delete.single.shared.v1` support. A successful
receipt records historical absence and finalized shared transaction completion;
it does not promise isolation, saved state or an exclusive undo step. Partial or
uncertain errors remain errors even when a retained diagnostic reports absence.
SDKs retain opaque error-detail bytes and decode known reports; missing observations
remain absent. Never retry a dispatched deletion after a timeout, disconnect or 503,
and never refresh the source context to retry an old address.

### Not found

A single-record read (`GetFunction`, `GetSymbol`, `GetInstruction`,
`DecompileFunction`, `GetPcode`, `GetType`, `GetFunctionSignature`) that names
nothing is a success whose record field is **unset** (`has_x()` is false; the
SDKs return an empty optional / `None`). The host never sends a placeholder
record. An error status is reserved for a request the host cannot serve: with
no program open these reads fail with `not_loaded`, as every other read does.

## Codegen

Pre-generated stubs are checked into the repository. **Hand-written code is never touched by regeneration** — generated files live in language-specific generated locations, with Python `_pb2.py` files checked into the package source tree.

| Language | Generated output | Tool |
|----------|-----------------|------|
| C++ | `cpp/generated/libghidra/*.pb.{h,cc}` | protoc `--cpp_out` |
| Java | `ghidra-extension/src/main/generated/` | protoc `--java_out` |
| Rust | `rust/generated/libghidra.rs` | prost-build (build.rs) |
| Python | `python/src/libghidra/*_pb2.py` | protoc `--python_out` |

### Regenerate all stubs (one command)

```bash
python proto/tools/regen.py --protoc /path/to/protoc
```

### Regenerate a single language

```bash
python proto/tools/regen.py --protoc /path/to/protoc --languages rust
python proto/tools/regen.py --protoc /path/to/protoc --languages cpp java
```

The script auto-detects proto files, calls protoc for C++/Java/Python, and runs the prost-build codegen crate for Rust. Set `PROTOC` env var to skip `--protoc` flag.

### Build-time auto-regeneration

Each language's build system can automatically regenerate stubs when `.proto` files change. All approaches fall back to pre-generated stubs when protoc is not available.

| Language | Mechanism | Trigger | Fallback |
|----------|-----------|---------|----------|
| C++ | CMake `add_custom_command` | Proto file newer than generated output | Uses checked-in `.pb.{h,cc}` files |
| Rust | `build.rs` with prost-build | `cargo build` (rerun-if-changed on proto dir) | Copies `generated/libghidra.rs` to `OUT_DIR` |
| Java | Gradle `generateProto` task | `compileJava` (inputs/outputs caching) | Uses checked-in Java stubs |
| Python | Manual only | — | Uses checked-in `*_pb2.py` files |

**C++**: Ordinary builds use committed stubs. Set `LIBGHIDRA_REGENERATE_PROTO=ON` to build the pinned protoc and regenerate, or use `regen.py`.

**Rust**: The `build.rs` script attempts prost-build (which uses protoc). Set `PROTOC` env var to point to a protoc binary. If protoc is not available or compilation fails, it copies `generated/libghidra.rs` into `OUT_DIR`.

**Java**: Ordinary builds use committed stubs. Regeneration is opt-in with `-PREGEN_PROTO=true`, requires protoc 29.x, and resolves it through `-PPROTOC`, `PROTOC`, or `PATH`.

**Python**: No build step — continue using `regen.py` for manual regeneration.

## Rules

- `proto3` only.
- Package namespace: `libghidra`.
- RPC requests use typed protobuf messages only.
- The API is intentionally evolving and may introduce breaking changes.
