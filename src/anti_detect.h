#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include <cstdint>

// ---------------------------------------------------------------------------
// NTAPI Typedefs
// ---------------------------------------------------------------------------
typedef NTSTATUS(NTAPI* NtQueryInformationProcess_t)(
    HANDLE ProcessHandle,
    UINT ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength
);

typedef NTSTATUS(NTAPI* NtSetInformationThread_t)(
    HANDLE ThreadHandle,
    UINT ThreadInformationClass,
    PVOID ThreadInformation,
    ULONG ThreadInformationLength
);

typedef NTSTATUS(NTAPI* LdrRegisterDllNotification_t)(
    ULONG Flags,
    PVOID NotificationFunction,
    PVOID Context,
    PHANDLE Cookie
);

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------
struct AntiDetectConfig {
    int level = 2;                // 0=off, 1=basic, 2=standard, 3=aggressive
    bool bypass_dse = true;
    bool hide_from_debugger = true;
    bool enable_code_integrity = true;
    bool enable_timing_checks = true;
    bool enable_vm_check = true;
    std::string proc_filter = "DeltaForce.exe";
    std::vector<std::string> extra_blacklist_processes;
};

// ---------------------------------------------------------------------------
// Anti-Detect Manager
// ---------------------------------------------------------------------------
class AntiDetectManager {
public:
    static void Init(const AntiDetectConfig& cfg);

    // Core checks (called periodically from worker thread)
    static bool RunAllChecks();

    // Individual checks
    static bool IsDebuggerPresentAdvanced();
    static bool DetectHardwareBreakpoints();
    static bool DetectTimingAnomaly();
    static bool DetectApiHooks();
    static bool DetectVmOrSandbox();
    static bool ScanAntiCheatProcesses();
    static bool CheckCodeIntegrity();

    // Evasion actions
    static void HideCurrentThreadFromDebugger();
    static void ApplyJitter();
    static DWORD GetPolymorphicSeed();

    // TLS callback entry (runs before DllMain)
    static void NTAPI TlsCallback(PVOID DllHandle, DWORD Reason, PVOID Reserved);

    // DLL load notification
    static VOID NTAPI DllNotificationCallback(
        ULONG NotificationReason,
        const PLDR_DLL_NOTIFICATION_DATA Data,
        PVOID Context
    );

private:
    static AntiDetectConfig config_;
    static NtQueryInformationProcess_t NtQueryInfoProc_;
    static NtSetInformationThread_t NtSetInfoThread_;
    static uint64_t code_hash_cached_;
    static DWORD polymorphic_seed_;

    // PEB helpers
    static bool CheckPebBeingDebugged();
    static bool CheckPebNtGlobalFlag();
    static bool CheckPebHeapFlags();

    // Internal helpers
    static uint64_t HashCodeSection();
    static bool IsKnownSandboxProcess(const char* name);
    static bool IsKnownAntiCheatProcess(const char* name);
};

// ---------------------------------------------------------------------------
// TLS Callback linker directive
// ---------------------------------------------------------------------------
#ifdef _MSC_VER
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:tls_callback_func")
#endif
