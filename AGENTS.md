# Delta Force Garena - Agent Documentation

> **WARNING**: This project is Windows-only and targets Windows APIs, drivers, and process injection. All development, building, and testing require a Windows environment with the Windows Driver Kit (WDK) installed. It cannot be built or run on macOS or Linux.

## Project Overview

This is a **DLL injection-based game modification framework** targeting the Delta Force game client (Garena distribution). The project is composed of four layers:

1. **Kernel Driver** (`src/driver/`) — A Windows kernel-mode driver intended to bypass Driver Signature Enforcement (DSE) and provide raw virtual memory read/write primitives via IOCTLs.
2. **Injected DLL** (`src/*.cpp`, `src/*.h`) — The main payload that is injected into the game process. It hooks the render loop, reads game state from memory, and provides ESP (Extra-Sensory Perception) overlay and aimbot functionality.
3. **Injector Script** (`injector/inject.py`) — A Python orchestration script that installs the kernel driver, locates the game process, and performs remote DLL injection using `CreateRemoteThread` + `LoadLibraryA`.
4. **Configuration** (`config/`) — JSON files controlling feature toggles, anti-detection levels, memory signatures, and shared memory settings.

## Technology Stack

| Layer | Language | APIs / Frameworks |
|-------|----------|-------------------|
| Driver | C (Kernel) | WDK / DDK (`ntddk.h`, `MmCopyVirtualMemory`, `PsLookupProcessByProcessId`) |
| Payload | C++17 | Win32 API, NTAPI (`ntdll.dll` exports), Windows Threads, `<atomic>`, `<shared_mutex>` |
| Injector | Python 3 | `ctypes`, `subprocess`, standard library |
| Config | JSON | nlohmann/json (v3.11.3 vendored), `json` module (Python) |

## Project Structure

```
delta-force-garena/
├── .github/
│   └── workflows/
│       └── build.yml          # CI: Windows MSVC build, Linux logic tests, Python lint
├── config/
│   ├── settings.json          # Feature toggles, anti-detect level, hooks, shared memory
│   └── signatures.json        # Memory patterns (byte signatures) for game modules
├── injector/
│   ├── inject.py              # Python injection orchestrator
│   ├── requirements.txt       # Python dependencies (std-lib first, pywin32 optional)
│   └── setup.py               # Minimal setuptools entry point
├── src/
│   ├── driver/
│   │   └── delta_force_driver.c   # Kernel driver entry point, IOCTL handlers, dynamic DSE stub
│   ├── anti_detect.cpp/h      # Multi-layer anti-debug, anti-cheat evasion, integrity checks
│   ├── tls_callback.cpp       # TLS callback entry (runs before DllMain)
│   ├── hack_core.cpp/h        # Core cheat loop: render hook, entity queue (thread-safe), aimbot tick
│   ├── memory_utils.cpp/h     # Virtual memory R/W, pattern scanning, module enumeration
│   └── main.cpp               # DLL entry point (DllMain); reads config from JSON
├── tests/
│   ├── CMakeLists.txt         # GTest fetch + test targets
│   ├── test_signature_parser.cpp
│   ├── test_config_loader.cpp
│   └── test_thread_safety.cpp
├── third_party/
│   └── nlohmann/
│       └── json.hpp           # Vendored single-header JSON library (v3.11.3)
└── CMakeLists.txt             # Unified build: DLL + tests + install
```

### Module Descriptions

- **`main.cpp`** — `DllMain` is the entry point. On `DLL_PROCESS_ATTACH`, it loads `AntiDetectConfig` from `config/settings.json`, triggers the TLS callback reference, conditionally patches `LdrLoadDll` in `ntdll.dll` to approximate a DSE bypass in Ring-3, starts `HackCore::Init()`, and spawns a background `AntiDetectWorker` thread that polls evasion checks every ~16 ms.
- **`hack_core.cpp/h`** — Owns the main worker thread. `Init()` loads cached offsets and scans for the render hook address using signatures from `config/signatures.json`. `RenderLoop()` caps itself at a configurable FPS budget, checks whether the player is in-game, and calls `AimbotTick()`. The entity queue is protected by `std::shared_mutex` (`entity_queue_mutex_`).
- **`anti_detect.cpp/h`** — Provides a tiered anti-detection system:
  - **Level 1 (Basic)**: `IsDebuggerPresentAdvanced()` checks `PEB.BeingDebugged`, `PEB.NtGlobalFlag`, `PEB.HeapFlags`, `NtQueryInformationProcess` (DebugPort + DebugFlags).
  - **Level 2 (Standard)**: Adds hardware breakpoint detection (`Dr0-Dr3`/`Dr7`), timing anomaly detection (`RDTSC` vs `QPC` differentials), full-system anti-cheat process scanning (EAC, BE, Vanguard, XignCode, GameGuard, etc.), and DLL load notifications.
  - **Level 3 (Aggressive)**: Adds API hook detection (first-byte fingerprinting of `ntdll` stubs), `.text` section code integrity (FNV-1a hash), and VM/sandbox detection (`CPUID` hypervisor bit + known sandbox process names).
  - **Evasion actions**: `NtSetInformationThread` with `ThreadHideFromDebugger`, polymorphic jitter (LCG-based sleep), and auto-shutdown of `HackCore` on detection.
- **`tls_callback.cpp`** — Registers `AntiDetectManager::TlsCallback` in the `.CRT$XLB` section so it executes **before** `DllMain`. Performs a fast `PEB.BeingDebugged` check to catch debuggers that break on module load.
- **`memory_utils.cpp/h`** — Wraps `NtReadVirtualMemory` and `NtWriteVirtualMemory` for stealthier memory access than standard Win32 APIs. `PatternScan()` iterates committed executable pages of a target module and performs mask/signature matching using correctly parsed space-delimited hex signatures. `FindBaseModule()` uses Toolhelp32 snapshots.
- **`delta_force_driver.c`** — WDK kernel driver. Defines `IOCTL_READ_MEMORY` and `IOCTL_WRITE_MEMORY`. Uses `MmCopyVirtualMemory` for safe cross-process copies. The DSE bypass stub now dynamically resolves `MmVerifyCallbackFunction` (returns `NULL` as a placeholder) instead of using a hardcoded address, preventing immediate BSOD.
- **`inject.py`** — Locates `DeltaForce.exe` via `tasklist`, creates the driver service with `sc create`, loads the driver, and injects `delta_force.dll` via `CreateRemoteThread`.

## Build System

The project now uses **CMake** as its primary build system.

### Prerequisites

- Windows SDK
- MSVC (Visual Studio 2019 or later) or MinGW-w64
- CMake 3.20+
- Python 3.8+ (for injector)
- WDK (only if `BUILD_DRIVER=ON`)

### Build Commands

```powershell
# Configure (Developer PowerShell for VS)
cmake -B build -S . -DBUILD_DRIVER=OFF -DBUILD_TESTS=ON -A x64

# Build DLL + tests
cmake --build build --config Release

# Run tests
ctest --test-dir build -C Release --output-on-failure

# Install (copies DLL, config, and injector script)
cmake --install build --prefix dist
```

### Build Options

| Option | Default | Description |
|--------|---------|-------------|
| `BUILD_DRIVER` | `OFF` | Build the kernel driver (requires WDK environment) |
| `BUILD_TESTS` | `ON` | Build the GoogleTest-based unit tests |
| `ENABLE_SANITIZERS` | `OFF` | Enable AddressSanitizer / UBSan for tests |

### Python Injector Setup

```powershell
cd injector
pip install -r requirements.txt
python inject.py
```

## Configuration

### `config/settings.json`

| Key | Type | Description |
|-----|------|-------------|
| `anti_detect_level` | int | Detection evasion aggressiveness (`0`=off, `1`=basic, `2`=standard, `3`=aggressive) |
| `process_name` | string | Target process name (default: `"DeltaForce.exe"`) |
| `features.esp_enabled` | bool | Toggle ESP overlay |
| `features.aimbot_enabled` | bool | Toggle aimbot |
| `features.wallhack` | bool | Toggle wallhack |
| `features.bypass_dse` | bool | Toggle Ring-3 DSE bypass stub |
| `features.hide_from_debugger` | bool | Toggle `NtSetInformationThread` hide |
| `features.enable_code_integrity` | bool | Toggle `.text` hash verification |
| `features.enable_timing_checks` | bool | Toggle RDTSC/QPC timing anomaly detection |
| `features.enable_vm_check` | bool | Toggle VM/sandbox process detection |
| `anti_cheat.extra_blacklist` | string[] | Additional process names to treat as hostile |
| `anti_cheat.auto_exit_on_detect` | bool | If true, exits process on detection (default: `false` for safety) |
| `hooks.frame_skip_threshold_ms` | float | Frame timing budget (~16.67 ms for 60 FPS) |
| `hooks.polymorphic_seed_offset` | hex | Seed offset for jitter/randomization |
| `hooks.hook_jitter_range_ms` | [int, int] | Jitter range for hook timing |
| `shared_memory.name` | string | Named shared memory section for external sync |
| `shared_memory.size_bytes` | int | Size of shared memory buffer |
| `shared_memory.entity_queue_max` | int | Max entities in the lock-free queue |

### `config/signatures.json`

| Key | Type | Description |
|-----|------|-------------|
| `game_version` | string | Target game version identifier (`"auto"` for runtime detection) |
| `modules.*` | string[] | Arrays of IDA-style byte signatures with `?` wildcards for pattern scanning |
| `offsets.*` | int | Static or cached memory offsets (default: `0`, populated at runtime) |

## Code Style & Conventions

- **Naming**: Classes use `PascalCase` (e.g., `HackCore`, `AntiDetectManager`). Methods use `PascalCase`. Static member variables end with an underscore (e.g., `running_`, `render_hook_addr_`). Global functions use `PascalCase` or `snake_case` depending on context.
- **Headers**: Use `#pragma once` for include guards.
- **Comments**: Sparse; most logic is self-explanatory or abbreviated. Comments in English.
- **Error Handling**: Minimal in injected code (fail-silent). The driver now returns proper NTSTATUS codes and checks buffer sizes.
- **Threading**: The DLL spawns detached `std::thread`s in `HackCore::Init()` and `DllMain`. The entity queue (`std::vector<EntityData>`) is protected by `std::shared_mutex` (`entity_queue_mutex_`). The anti-detect worker polls every ~16 ms.

## Anti-Detect Architecture

```
+-------------------------------------------------+
|  TLS Callback (.CRT$XLB)                        |
|  └── Fast PEB.BeingDebugged check (pre-DllMain) |
+-------------------------------------------------+
                    |
+-------------------------------------------------+
|  DllMain                                        |
|  ├── Init(config)                               |
|  │   ├── HideThreadFromDebugger                 |
|  │   ├── Cache code hash                        |
|  │   └── Register DLL notification              |
|  ├── DSE bypass stub (if clean)                 |
|  ├── HackCore::Init()                           |
|  └── Spawn AntiDetectWorker thread              |
+-------------------------------------------------+
                    |
+-------------------------------------------------+
|  AntiDetectWorker (every ~16 ms)                |
|  ├── ApplyJitter()                              |
|  └── RunAllChecks() every ~300 ticks (~5 s)     |
|      ├── Level 1: Debugger checks               |
|      ├── Level 2: HW BP, Timing, Process scan   |
|      └── Level 3: Hook detect, Integrity, VM    |
+-------------------------------------------------+
```

## Testing

Unit tests are located in `tests/` and use **GoogleTest** (fetched automatically via CMake).

### Test Coverage

- **`test_signature_parser.cpp`** — Validates hex signature parsing, wildcard handling (`?`, `??`), mixed case, and invalid tokens.
- **`test_config_loader.cpp`** — Validates JSON parsing for `settings.json` and `signatures.json`, including missing-key defaults.
- **`test_thread_safety.cpp`** — Validates concurrent read/write behavior of the `shared_mutex`-protected entity queue.

### Running Tests Locally

```powershell
cmake -B build -S . -DBUILD_TESTS=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

## CI / CD

GitHub Actions workflows (`.github/workflows/build.yml`) run on every push/PR:

1. **Windows MSVC** — Builds the DLL and runs tests on `windows-latest`.
2. **Linux Logic Tests** — Compiles and runs portable tests (signature parsing, config, thread safety) on `ubuntu-latest`.
3. **Python Check** — Runs `py_compile` and `pyflakes` on `injector/inject.py`.

## Security & Safety Considerations

1. **Kernel Driver Risks**: The driver operates at Ring 0. A bug will cause a BSOD. The old placeholder address has been removed; the driver now dynamically resolves (or skips) `MmVerifyCallbackFunction` patching.
2. **DSE Bypass**: The code attempts to disable Driver Signature Enforcement and patch `MmVerifyCallbackFunction`. This is a security boundary violation and will be flagged by anti-virus and anti-cheat software.
3. **Process Injection**: `CreateRemoteThread` + `LoadLibraryA` injection is a well-known technique used by malware. Windows Defender and EDR solutions will aggressively detect the Python injector.
4. **Privilege Requirements**: Installing a service and opening handles to other processes with `PROCESS_VM_WRITE` / `PROCESS_VM_OPERATION` requires Administrator privileges.
5. **Anti-Cheat Detection**: The code checks for EasyAntiCheat, BattlEye, Vanguard, XignCode, GameGuard, and others, but does not implement comprehensive evasion. Running this against a protected game will likely result in an account ban.
6. **Anti-Detect Limitations**: 
   - `CheckCodeIntegrity()` only hashes the host executable's `.text` section, not the injected DLL itself.
   - `DetectTimingAnomaly()` uses heuristic thresholds that may false-positive on heavily loaded or virtualized systems.
   - API hook detection only checks the first few bytes of a small whitelist of `ntdll` exports.
   - The TLS callback is visible in the PE header and can be neutralized by a determined reverse engineer.

## Known Issues & Limitations

- **Driver DSE bypass is inactive by default**: `ResolveMmVerifyCallbackFunction()` returns `NULL`, so the patch is skipped. A real implementation requires kernel-space signature scanning.
- **Pattern scan requires live process**: Tests mock the parser but cannot test `VirtualQueryEx` iteration without a Windows runtime.
- **Hardcoded fallback signatures**: If `config/signatures.json` is missing or malformed, `HackCore::Init()` falls back to a built-in list.
- **No obfuscation**: The compiled DLL contains plaintext strings (config paths, module names) that are trivially detectable.
- **Anti-detect worker is visible**: A dedicated thread running evasion checks is itself a detection vector for behavior-based anti-cheats.

## Development Workflow

1. Edit C++ sources in `src/`.
2. Build with CMake (`cmake -B build -S . && cmake --build build`).
3. Build the driver with WDK if modifying `src/driver/` (or use the `BUILD_DRIVER=ON` CMake option in a WDK environment).
4. Copy `build/bin/Release/delta_force.dll` (and `DeltaForceDrv.sys` if applicable) to the target Windows machine.
5. Run `python injector/inject.py` as Administrator.
6. Verify injection via debug output or attached debugger.
