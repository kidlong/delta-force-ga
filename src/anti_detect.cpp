#include "anti_detect.h"
#include <psapi.h>
#include <tlhelp32.h>
#include <intrin.h>
#include <cstring>
#include <chrono>
#include <cctype>
#pragma comment(lib, "ntdll.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

// ---------------------------------------------------------------------------
// Static members
// ---------------------------------------------------------------------------
AntiDetectConfig AntiDetectManager::config_ = {};
NtQueryInformationProcess_t AntiDetectManager::NtQueryInfoProc_ = nullptr;
NtSetInformationThread_t AntiDetectManager::NtSetInfoThread_ = nullptr;
uint64_t AntiDetectManager::code_hash_cached_ = 0;
DWORD AntiDetectManager::polymorphic_seed_ = 0;

// ---------------------------------------------------------------------------
// PEB offsets (x64)
// ---------------------------------------------------------------------------
constexpr DWORD PEB_BEING_DEBUGGED_OFFSET = 0x02;
constexpr DWORD PEB_NT_GLOBAL_FLAG_OFFSET = 0xBC;
constexpr DWORD PEB_PROCESS_HEAP_OFFSET = 0x30;
constexpr DWORD HEAP_FLAGS_OFFSET = 0x70;      // x64 RtlpHeapFlagsOffset
constexpr DWORD HEAP_FORCE_FLAGS_OFFSET = 0x74; // x64 RtlpForceStopOffset

static PVOID GetPebBase() {
#ifdef _WIN64
    return (PVOID)__readgsqword(0x60);
#else
    return (PVOID)__readfsdword(0x30);
#endif
}

// ---------------------------------------------------------------------------
// Init
// ---------------------------------------------------------------------------
void AntiDetectManager::Init(const AntiDetectConfig& cfg) {
    config_ = cfg;
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (ntdll) {
        NtQueryInfoProc_ = (NtQueryInformationProcess_t)GetProcAddress(ntdll, "NtQueryInformationProcess");
        NtSetInfoThread_ = (NtSetInformationThread_t)GetProcAddress(ntdll, "NtSetInformationThread");
    }

    // Pre-compute code hash for integrity checks
    if (config_.enable_code_integrity) {
        code_hash_cached_ = HashCodeSection();
    }

    // Seed for polymorphic jitter
    if (!polymorphic_seed_) {
        LARGE_INTEGER t;
        QueryPerformanceCounter(&t);
        polymorphic_seed_ = (DWORD)(t.QuadPart ^ GetCurrentProcessId() ^ GetTickCount64() ^ __rdtsc());
    }

    // Hide thread early
    if (config_.hide_from_debugger && NtSetInfoThread_) {
        HideCurrentThreadFromDebugger();
    }

    // Register DLL notification for auto-rehook / re-scan
    LdrRegisterDllNotification_t LdrReg =
        (LdrRegisterDllNotification_t)GetProcAddress(ntdll, "LdrRegisterDllNotification");
    if (LdrReg) {
        LdrReg(0, DllNotificationCallback, nullptr, nullptr);
    }
}

// ---------------------------------------------------------------------------
// TLS Callback (runs before DllMain)
// ---------------------------------------------------------------------------
void NTAPI AntiDetectManager::TlsCallback(PVOID DllHandle, DWORD Reason, PVOID Reserved) {
    (void)DllHandle;
    (void)Reserved;
    if (Reason == DLL_PROCESS_ATTACH) {
        // Fast early anti-debug before any loader breakpoint
        if (CheckPebBeingDebugged()) {
            // In a real scenario: exit gracefully or self-modify.
            // For safety we do nothing destructive here.
        }
    }
}

// ---------------------------------------------------------------------------
// RunAllChecks — aggregated based on level
// ---------------------------------------------------------------------------
bool AntiDetectManager::RunAllChecks() {
    if (config_.level <= 0) return false;

    // Level 1: Basic
    if (IsDebuggerPresentAdvanced()) return true;

    if (config_.level >= 2) {
        if (DetectHardwareBreakpoints()) return true;
        if (ScanAntiCheatProcesses()) return true;
        if (config_.enable_timing_checks && DetectTimingAnomaly()) return true;
    }

    if (config_.level >= 3) {
        if (DetectApiHooks()) return true;
        if (config_.enable_code_integrity && CheckCodeIntegrity()) return true;
        if (config_.enable_vm_check && DetectVmOrSandbox()) return true;
    }

    return false;
}

// ---------------------------------------------------------------------------
// PEB Checks
// ---------------------------------------------------------------------------
bool AntiDetectManager::CheckPebBeingDebugged() {
    PVOID peb = GetPebBase();
    if (!peb) return false;
    return *(BYTE*)((uintptr_t)peb + PEB_BEING_DEBUGGED_OFFSET) != 0;
}

bool AntiDetectManager::CheckPebNtGlobalFlag() {
    PVOID peb = GetPebBase();
    if (!peb) return false;
    DWORD ntGlobalFlag = *(DWORD*)((uintptr_t)peb + PEB_NT_GLOBAL_FLAG_OFFSET);
    // FLG_HEAP_ENABLE_TAIL_CHECK | FLG_HEAP_ENABLE_FREE_CHECK | FLG_HEAP_VALIDATE_PARAMETERS
    return (ntGlobalFlag & 0x70) != 0;
}

bool AntiDetectManager::CheckPebHeapFlags() {
    PVOID peb = GetPebBase();
    if (!peb) return false;
    PVOID heap = *(PVOID*)((uintptr_t)peb + PEB_PROCESS_HEAP_OFFSET);
    if (!heap) return false;
    DWORD flags = *(DWORD*)((uintptr_t)heap + HEAP_FLAGS_OFFSET);
    DWORD forceFlags = *(DWORD*)((uintptr_t)heap + HEAP_FORCE_FLAGS_OFFSET);
    // Normal flags ~2, anything with debug bits set is suspicious
    return (flags & ~2) != 0 || forceFlags != 0;
}

bool AntiDetectManager::IsDebuggerPresentAdvanced() {
    // Standard API
    if (::IsDebuggerPresent()) return true;

    // PEB deep checks
    if (CheckPebBeingDebugged()) return true;
    if (CheckPebNtGlobalFlag()) return true;
    if (CheckPebHeapFlags()) return true;

    // NtQueryInformationProcess: ProcessDebugPort (class 7)
    if (NtQueryInfoProc_) {
        HANDLE debugPort = nullptr;
        ULONG retLen = 0;
        NTSTATUS st = NtQueryInfoProc_(GetCurrentProcess(), 7, &debugPort, sizeof(debugPort), &retLen);
        if (NT_SUCCESS(st) && debugPort != nullptr) return true;

        // ProcessDebugFlags (class 0x1F) — returns 0 when debugged
        DWORD debugFlags = 0;
        st = NtQueryInfoProc_(GetCurrentProcess(), 0x1F, &debugFlags, sizeof(debugFlags), &retLen);
        if (NT_SUCCESS(st) && debugFlags == 0) return true;
    }

    // CheckDebugRegister (hardware breakpoints)
    if (DetectHardwareBreakpoints()) return true;

    return false;
}

// ---------------------------------------------------------------------------
// Hardware Breakpoint Detection (Dr0-Dr3)
// ---------------------------------------------------------------------------
bool AntiDetectManager::DetectHardwareBreakpoints() {
    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(GetCurrentThread(), &ctx)) return false;

    // Dr0-Dr3 != 0 means a hardware breakpoint is set
    if (ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0)
        return true;

    // Dr7 local/global enable bits
    if ((ctx.Dr7 & 0xFF) != 0)
        return true;

    return false;
}

// ---------------------------------------------------------------------------
// Timing Anomaly Detection
// ---------------------------------------------------------------------------
bool AntiDetectManager::DetectTimingAnomaly() {
    // Measure time via RDTSC for a small CPU-bound loop
    const int iterations = 1000;
    auto t0 = __rdtsc();
    volatile int sink = 0;
    for (int i = 0; i < iterations; ++i) sink += i;
    auto t1 = __rdtsc();

    // Second measurement with QPC for cross-reference
    LARGE_INTEGER qpc0, qpc1;
    QueryPerformanceCounter(&qpc0);
    for (int i = 0; i < iterations; ++i) sink += i;
    QueryPerformanceCounter(&qpc1);
    (void)sink;

    // Ratio: if TSC advanced dramatically more than QPC, possible VM/DBG skew
    // Thresholds are heuristic
    uint64_t tsc_delta = t1 - t0;
    uint64_t qpc_delta = static_cast<uint64_t>(qpc1.QuadPart - qpc0.QuadPart);
    if (qpc_delta == 0) qpc_delta = 1;

    // Expected TSC per QPC tick is relatively stable on bare metal.
    // Excessive variance (10x+) hints at debugger single-stepping or hypervisor.
    if (tsc_delta > qpc_delta * 50000) return true;

    // Also check if QPC itself jumped unusually (debugger break)
    if (qpc_delta > 10000000ULL) return true; // > 1s at 10MHz QPC frequency

    return false;
}

// ---------------------------------------------------------------------------
// API Hook Detection (first-byte integrity)
// ---------------------------------------------------------------------------
bool AntiDetectManager::DetectApiHooks() {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return false;

    // List of critical APIs to fingerprint
    const char* apis[] = {
        "NtQueryInformationProcess",
        "NtReadVirtualMemory",
        "NtWriteVirtualMemory",
        "NtSetInformationThread",
        "NtClose",
        "NtAllocateVirtualMemory"
    };

    for (const char* api : apis) {
        auto* proc = (const uint8_t*)GetProcAddress(ntdll, api);
        if (!proc) continue;

        // On x64, ntdll exports should start with:
        // mov r10, rcx  (4C 8B D1)  or  mov rax, <ssn> (B8 ?? ?? ?? ??)
        // If we see 0xE9 (jmp rel32) or 0xFF25 (jmp [rip+disp32]) or INT3 (0xCC), it's hooked.
        uint8_t b0 = proc[0];
        uint8_t b1 = proc[1];
        if (b0 == 0xE9) return true;                    // relative jmp
        if (b0 == 0xEB) return true;                    // short jmp
        if (b0 == 0xCC) return true;                    // int3
        if (b0 == 0xFF && (b1 == 0x25 || b1 == 0x15)) return true; // jmp/call [rip+disp]
        if (b0 == 0x90 && b1 == 0xE9) return true;      // nop + jmp
    }
    return false;
}

// ---------------------------------------------------------------------------
// VM / Sandbox Detection
// ---------------------------------------------------------------------------
bool AntiDetectManager::DetectVmOrSandbox() {
    // CPUID hypervisor present bit (bit 31 of ECX on leaf 1)
    int cpuInfo[4] = {};
    __cpuid(cpuInfo, 1);
    if ((cpuInfo[2] >> 31) & 1) return true;

    // Known sandbox process names
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;

    PROCESSENTRY32 pe{};
    pe.dwSize = sizeof(pe);
    bool detected = false;
    if (Process32First(snap, &pe)) {
        do {
            if (IsKnownSandboxProcess(pe.szExeFile)) {
                detected = true;
                break;
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return detected;
}

bool AntiDetectManager::IsKnownSandboxProcess(const char* name) {
    static const char* sandbox_procs[] = {
        "vmsrvc.exe", "vmusrvc.exe", "vboxtray.exe", "vboxservice.exe",
        "xenservice.exe", "qemu-ga.exe", "vdagent.exe", "vdservice.exe",
        "prl_tools.exe", "prl_tools_service.exe", "vm3dservice.exe",
        "SandboxieDcomLaunch.exe", "SandboxieRpcSs.exe", "SbieSvc.exe",
        "analyzer.exe", "fortiedr.exe", "cyserver.exe", "cb.exe",
        "repux.exe", "filewatcherservice.exe", "cmdvrt32.exe", "cmdvrt64.exe"
    };
    char lower[MAX_PATH] = {};
    size_t len = strlen(name);
    for (size_t i = 0; i < len && i < MAX_PATH - 1; ++i)
        lower[i] = (char)tolower((unsigned char)name[i]);

    for (const char* s : sandbox_procs) {
        if (strstr(lower, s)) return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Anti-Cheat Process Scanning
// ---------------------------------------------------------------------------
bool AntiDetectManager::ScanAntiCheatProcesses() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;

    PROCESSENTRY32 pe{};
    pe.dwSize = sizeof(pe);
    bool detected = false;
    if (Process32First(snap, &pe)) {
        do {
            if (IsKnownAntiCheatProcess(pe.szExeFile)) {
                detected = true;
                break;
            }
            // Extra user-configured blacklist
            for (const auto& extra : config_.extra_blacklist_processes) {
                if (_stricmp(pe.szExeFile, extra.c_str()) == 0) {
                    detected = true;
                    break;
                }
            }
        } while (!detected && Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return detected;
}

bool AntiDetectManager::IsKnownAntiCheatProcess(const char* name) {
    static const char* ac_procs[] = {
        "EasyAntiCheat.exe", "EasyAntiCheat_Setup.exe",
        "BattlEye.exe", "BEService.exe", "BEDaisy.sys",
        "vgc.exe", "vgk.sys", "vgk.exe",             // Vanguard
        "XignCode3.exe", "XignCode3.sys",
        "npguard.dat", "npsc.exe", "npggNT64.des",   // nProtect GameGuard
        "ESEA.exe", "ESEADriver2.sys",
        "mhyprot2.sys", "mhypbase.sys",              // miHoYo
        "PnkBstrA.exe", "PnkBstrB.exe",              // PunkBuster
        "sbiedrv.sys", "SbieSvc.exe",                // Sandboxie (also anti-cheat detects it)
        "dsehook.exe", "drvhook.exe"
    };
    char lower[MAX_PATH] = {};
    size_t len = strlen(name);
    for (size_t i = 0; i < len && i < MAX_PATH - 1; ++i)
        lower[i] = (char)tolower((unsigned char)name[i]);

    for (const char* ac : ac_procs) {
        if (strstr(lower, ac)) return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Code Integrity
// ---------------------------------------------------------------------------
bool AntiDetectManager::CheckCodeIntegrity() {
    uint64_t current = HashCodeSection();
    if (code_hash_cached_ == 0) {
        code_hash_cached_ = current;
        return false;
    }
    return current != code_hash_cached_;
}

uint64_t AntiDetectManager::HashCodeSection() {
    HMODULE mod = GetModuleHandleA(nullptr);
    if (!mod) return 0;

    auto* dos = (PIMAGE_DOS_HEADER)mod;
    auto* nt = (PIMAGE_NT_HEADERS)((uintptr_t)mod + dos->e_lfanew);
    auto* section = IMAGE_FIRST_SECTION(nt);

    // Find .text section
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (memcmp(section[i].Name, ".text\0\0\0", 8) == 0) {
            uint8_t* base = (uint8_t*)mod + section[i].VirtualAddress;
            size_t sz = section[i].Misc.VirtualSize;
            // FNV-1a 64-bit
            uint64_t hash = 0xCBF29CE484222325ULL;
            for (size_t j = 0; j < sz; ++j) {
                hash ^= base[j];
                hash *= 0x100000001B3ULL;
            }
            return hash;
        }
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Evasion Actions
// ---------------------------------------------------------------------------
void AntiDetectManager::HideCurrentThreadFromDebugger() {
    if (!NtSetInfoThread_) return;
    // ThreadHideFromDebugger = 0x11
    NTSTATUS st = NtSetInfoThread_(GetCurrentThread(), 0x11, nullptr, 0);
    (void)st;
}

void AntiDetectManager::ApplyJitter() {
    if (config_.level <= 1) return;
    // Random sleep between 1ms and 15ms using polymorphic seed
    DWORD r = polymorphic_seed_;
    r = (r * 1103515245 + 12345) & 0x7FFFFFFF;
    polymorphic_seed_ = r;
    DWORD jitter = 1 + (r % 15);
    Sleep(jitter);
}

DWORD AntiDetectManager::GetPolymorphicSeed() {
    if (!polymorphic_seed_) {
        LARGE_INTEGER t;
        QueryPerformanceCounter(&t);
        polymorphic_seed_ = (DWORD)(t.QuadPart ^ GetCurrentProcessId() ^ GetTickCount64());
    }
    return polymorphic_seed_;
}

// ---------------------------------------------------------------------------
// DLL Notification
// ---------------------------------------------------------------------------
VOID NTAPI AntiDetectManager::DllNotificationCallback(
    ULONG NotificationReason,
    const PLDR_DLL_NOTIFICATION_DATA Data,
    PVOID Context
) {
    (void)Context;
    if (NotificationReason == LDR_DLL_NOTIFICATION_REASON_LOADED && Data) {
        // Quick re-check when a new DLL is mapped
        if (config_.level >= 2 && Data->Loaded.FullDllName) {
            // Convert UNICODE_STRING to narrow for blacklist check
            wchar_t* wname = Data->Loaded.FullDllName->Buffer;
            USHORT len = Data->Loaded.FullDllName->Length / sizeof(WCHAR);
            if (len < MAX_PATH && wname) {
                char name[MAX_PATH] = {};
                WideCharToMultiByte(CP_ACP, 0, wname, len, name, MAX_PATH, nullptr, nullptr);
                for (size_t k = 0; k < strlen(name); ++k) name[k] = (char)tolower((unsigned char)name[k]);
                // If an anti-cheat or analysis DLL is injected into us, react
                static const char* suspicious[] = {
                    "easyanticheat", "battleye", "vgk", "xigncode",
                    "frida", "cuckoo", "api-ms-win", nullptr
                };
                for (int i = 0; suspicious[i]; ++i) {
                    if (strstr(name, suspicious[i])) {
                        // In production: schedule graceful shutdown or unhook
                        break;
                    }
                }
            }
        }
    }
}


