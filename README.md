# PAYLOADER

```
  shellcode pipeline  ·  C++23 modules  ·  xmake
```

> **Disclaimer** — This project is for educational and research purposes only.
> It explores whether C++23 modules can replace assembly (nasm) for shellcode
> generation. Do not use for anything illegal or unethical.

A research project that compiles position-independent C++23 code into a custom
section, extracts it with `objcopy`, embeds the raw bytes as a generated C++
header, and loads/runs it at runtime.

---

## Structure

```sh
src/
├── core/
│   ├── winstructs.cppm           # PE / PEB structure definitions (DOS_HEADER, NT_HEADERS64, EXPORT_DIRECTORY, PEB, LDR, ...)
│   └── utils.cppm                # PEB walking, FNV-1a hashing, module resolution
├── include/
│   └── macros.hpp                # let/var/expr/func/fold/unless/... language macros
├── payload.cpp                   # Freestanding shellcode (hash-based API lookup)
└── loader.cpp                    # Runner: VirtualAlloc -> copy -> decrypt -> VirtualProtect -> CreateThread

xmake/
├── rules/
│   ├── payload_extract.lua       # objcopy --dump-section + embed_gen header generation
│   ├── embed_cxx.lua             # Embed files as hex arrays, #embed directives or .incbin
│   ├── header_impls.lua          # TUs for single-header implementations
│   ├── headerunit_dirs.lua       # Per-target header-unit BMIs
│   ├── scanner_norm.lua          # Normalize fallback-scanner module names
│   ├── bundle.lua                # Fetch release archives/assets when missing
│   ├── compile_commands.lua      # Regenerate .vscode/compile_commands.json on configure
│   └── tasks.lua                 # Custom tasks (pinfo, setup-perl)
├── modules/
│   ├── embed_gen.lua             # Shared byte-array / #embed / .incbin generator
│   ├── embed_hex.lua             # Hex literal formatting
│   ├── actions.lua               # configure, build, cleanup and run hooks
│   ├── lang/bundle.lua           # bundle.fetch backend (download, extract, verify)
│   └── cfg/
│       ├── triple.lua            # Target triple and compiler detection
│       ├── flags.lua             # Per-toolchain C++23 flag generation
│       └── infobox.lua           # "pinfo" info-box renderer
└── packages/l/lbyte.stx/         # Local package definition for lbyte.stx
```

---

## Flow

```
  payload.cpp + core modules
       |
       |  xmake build (C++23, freestanding, no stdlib)
       v
  payload.exe                     # shellcode lives in the .payload section
       |
       |  llvm-objcopy --dump-section .payload=payload.bin
       v
  payload.bin                     # cropped / stripped / padded by payload_extract
       |
       |  embed_gen.write_file()  (consteval std::array header)
       v
  build/<plat>/<arch>/<mode>/include/payload.hpp
       |
       |  #include "payload.hpp"
       v
  loader.exe
       |
       |  VirtualAlloc -> memcpy -> XOR decrypt in place
       |  -> VirtualProtect(PAGE_EXECUTE_READ)
       v
  CreateThread -> shellcode runs
```

`payload_extract` writes a zero-length placeholder during `xmake f` and replaces
it after the target links, so the LSP never complains about the missing header.
Generated artifacts go to the target directory and are intentionally ignored by
git.

---

## Targets

Both targets are configured in [`xmake.lua`](xmake.lua):

- **`payload`** — non-default, freestanding binary. Enables `payload_extract` and
  `cxx.scanner_norm`, disables stack alignment with `-falign-loops=1
  -falign-functions=1`, and declares the payload output:

  ```lua
  set_values("payload.cfg.payload", {
      mode      = "header",
      section   = ".payload",
      namespace = "payload",
      consteval = true,
  })
  ```

  This produces `namespace payload { consteval auto payload(); }` around the
  extracted bytes.

- **`loader`** — default target. Depends on `payload`, includes `"payload.hpp"`,
  and imports the generated include directory through `actions.configure`.

The project uses a small `set_values` override so nested configuration tables
are stored as data instead of being expanded by xmake's value interpolation.

---

## Rules and modules

### `payload_extract`

Dumps a section (or address range) from a linked binary and emits it through
`embed_gen`.

| Key           | Meaning                                                        |
|---------------|----------------------------------------------------------------|
| `mode`        | `"header"` (default), `"module"` or `"c"`                      |
| `section`     | Section to dump (default `.text`)                              |
| `addr`        | `{ start, end }` byte range inside the dump                    |
| `strip`       | Drop trailing fill bytes                                       |
| `align`       | Pad to this size with `fill_byte`                              |
| `fill_byte`   | Byte used to strip/pad (default `0x00`)                        |
| `only_gen_bin`| Write only the raw `.bin`; pair with `embed_cxx`               |
| `binfile`     | Explicit `.bin` path (default next to the target)              |
| `namespace`   | C++ namespace wrapper (C++ output only)                        |
| `consteval`   | Emit `consteval` accessors instead of arrays (C++ only)        |

### `embed_cxx`

General-purpose file embedder. Each group is configured with
`set_values("embed.<id>", { ... })` and supports:

- `entries = { { "name", "path" }, ... }` (required)
- `mode = "header" | "module" | "c-header"`
- `namespace`, `consteval`, `module`, `output`, `outdir`
- `incbin` (assembler `.incbin`) or `embed_macro` (`#embed`), mutually exclusive

Hex output is content-hashed, so unchanged inputs reuse the existing artifact.
Missing inputs produce placeholders and are regenerated after the producer runs.

### Build helpers

- **`cxx.scanner_norm`** — trims padding from aligned imports such as
  `import std   ;` and treats generated header-impl TUs as plain translation
  units. Also resolves angle-header lookups across targets, dependencies and
  packages before falling back to the toolchain.
- **`cxx.header_impls`** — generates one `.cpp` per single-header implementation
  (`impls = { { header = "foo.h", defines = "FOO_IMPLEMENTATION" } }`).
- **`cxx.headerunit_dirs`** — keeps header-unit BMIs isolated per target when
  targets disagree on `-fexceptions`, `-frtti` and similar options.
- **`bundle.fetch`** — downloads or copies a file/archive into `dest` when its
  `check` files are missing; supports `sha256`, `strip`, `only`, `marker` and
  GitHub auth.
- **`vscode.compile_commands`** — regenerates `.vscode/compile_commands.json`
  after configure, writing to a temporary directory first and replacing the
  previous database only on success. Enabled by default; disable with
  `xmake f --compile-commands=n`.
- **`pinfo`** — `xmake pinfo [target]` prints the cached toolchain, triple,
  `-march`, mode and payload `.bin` path without reconfiguring.

---

## Modules

### `winstructs`

Portable definitions for the Windows structures needed to walk the PEB and
parse PE export tables without any system headers:

- `TEB`, `PEB`, `PEB_LDR_DATA`, `LDR_DATA_TABLE_ENTRY`
- `RTL_USER_PROCESS_PARAMETERS`
- `UNICODE_STRING`, `LIST_ENTRY`
- `DOS_HEADER`, `FILE_HEADER`, `OPTIONAL_HEADER64`, `NT_HEADERS64`
- `EXPORT_DIRECTORY`, `SECTION_HEADER`, `DATA_DIRECTORY`

### `utils`

Helper functions for positioning and API resolution:

- `get_peb<T>()` — reads `gs:[0x60]` to get the PEB
- `ldr_entry()` — casts `LIST_ENTRY` back to `LDR_DATA_TABLE_ENTRY`
- `module_entry<N>()` — returns the Nth entry from `InMemoryOrderModuleList`
- `container_of<T>()` — generic `LIST_ENTRY` back-cast
- `FnvHash` — compile-time and runtime FNV-1a hashing

### `payload.cpp`

The actual shellcode. Freestanding, no CRT, no imports. It:

1. Reads the PEB via `gs:[0x60]`
2. Walks `InMemoryOrderModuleList` to find kernel32
3. Parses its PE headers to reach the export directory
4. Hash-compares exported names to find `WinExec`
5. Calls `WinExec("notepad.exe", 5)` (notepad is used for Wine compatibility)

### `loader.cpp`

A minimal PE runner:

- `VirtualAlloc` with `PAGE_READWRITE`
- Copies the encrypted payload into the allocation
- XOR-decrypts it in place through a `std::span`
- `VirtualProtect` to `PAGE_EXECUTE_READ`
- `CreateThread` pointing at the allocated memory
- `WaitForSingleObject` until completion

> [!NOTE]
> A large part of the generated executable size comes from `<print>`.

---

## Build & Run

Cross-compile from Linux with the `wincross` platform:

```bash
# Configure (also writes .vscode/compile_commands.json)
xmake f -p wincross --compile-commands=y -y

# Build the loader (pulls in the payload target)
xmake -b -y loader

# Run
xmake run loader

# Or run directly
./build/wincross/x86_64/release/loader.exe
```

Use `xmake f -c -p wincross -y` for a clean reconfigure, and `xmake pinfo loader`
to inspect the active toolchain and payload path.

> [!IMPORTANT]
> Do **not** pass `--toolchain=wincross`. On xmake 3.1.3 that leaves the target
> with only the `wincross` toolchain, so the module scanner cannot find the
> `msvc` toolchain and `std.ixx`; configure then warns
> `std and std.compat modules not found` and `compile_commands.json` is not
> generated. The `wincross` platform already attaches the required toolchains.
> If a previous `--toolchain=wincross` configuration is cached, run
> `rm -rf .xmake` and reconfigure with the command above.

On a native Windows host, configure with the default MSVC toolchain:

```bash
xmake f -y
xmake -b -y loader
```

---

## The `auto` Crypt Trick

A single `constexpr` function that works in two modes depending on the type
`auto` deduces:

```cpp
fold func crypt(auto arr, auto key) {
    for ( var &&[byte, mask] : vw::zip(arr, cycle(key)) )
        byte ^= mask;

    return arr;
}
```

`crypt` is a **template** — `auto` parameters are shorthand for
`template<typename T, typename K>`. Each call instantiates a different
specialization.

### Mode 1 — Compile time (`std::array` + `string_view`)

```cpp
expr key       = ct::vstr<"patatas">;
expr shellcode = crypt(payload::payload(), key);
```

- `arr` -> `std::array<u8, N>` (copied by value, NRVO)
- `key` -> `std::string_view` (view over the literal)
- Everything is `constexpr`, so the XOR runs at compile time
- Only `shellcode` (encrypted) is materialized in `.rdata`
- The raw bytes of `payload::payload()` never reach the binary

### Mode 2 — Runtime mutation (`std::span`)

```cpp
crypt( span{ rcast<u8*>(exec_mem.get()), shellcode.size() }, key );
```

- `arr` -> `std::span<u8>` (pointer + length, on the stack)
- `key` -> `std::string_view` (same as before)
- `operator[]` resolves through the span's internal pointer
- XOR mutates `exec_mem` **in-place**, with no extra data copies

### Specializations the compiler generates

| Call                          | `arr` type            | Value copy                           |
|-------------------------------|-----------------------|--------------------------------------|
| `crypt(payload::payload(), key)` | `std::array<u8, N>` | N bytes **constexpr** (folded)       |
| `crypt(std::span{...}, key)`  | `std::span<u8>`       | pointer + length **runtime**         |

One function, two instantiations, zero overhead on the payload bytes.

---

## Dependencies

- **lbyte.stx v0.5.0** — C++23 systems toolbelt (`bit`, `ct`, `endian`, `fn`,
  `io`, `literals`, `mem`, `range`, `time`) — `github.com/zethcxx/stx`

## Requirements

- xmake >= 2.8.0
- C++23 compiler (Clang 21+ / GCC 16+)
- `llvm-objcopy` (or `objcopy` / `gobjcopy`)
- For `-p wincross`: the wincross toolchain and a Wine-compatible runner
