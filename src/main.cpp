#include "anti_detect.h"
#include "memory_utils.h"
#include "hack_core.h"
#include <nlohmann/json.hpp>
#include <fstream>
#include <string>
#include <thread>
#include <atomic>

// Forward declare the TLS callback reference helper (prevents linker discard)
extern "C" void ForceTlsCallbackReference();

static AntiDetectConfig LoadAntiDetectConfig() {
    AntiDetectConfig cfg{};
    cfg.level = 2;
    cfg.bypass_dse = true;
    cfg.hide_from_debugger = true;
    cfg.enable_code_integrity = true;
    cfg.enable_timing_checks = true;
    cfg.enable_vm_check = true;
    cfg.proc_filter = "DeltaForce.exe";

    try {
        std::ifstream f("config/settings.json");
        if (!f.is_open()) return cfg;
        nlohmann::json j; f >> j;

        cfg.level = j.value("anti_detect_level", 2);
        cfg.bypass_dse = j.value("features", nlohmann::json{}).value("bypass_dse", true);
        cfg.hide_from_debugger = j.value("features", nlohmann::json{}).value("hide_from_debugger", true);
        cfg.enable_code_integrity = j.value("features", nlohmann::json{}).value("enable_code_integrity", true);
        cfg.enable_timing_checks = j.value("features", nlohmann::json{}).value("enable_timing_checks", true);
        cfg.enable_vm_check = j.value("features", nlohmann::json{}).value("enable_vm_check", true);
        cfg.proc_filter = j.value("process_name", "DeltaForce.exe");

        auto blacklist = j.value("anti_cheat", nlohmann::json{}).value("extra_blacklist", nlohmann::json::array());
        for (const auto& item : blacklist) {
            if (item.is_string()) cfg.extra_blacklist_processes.push_back(item.get<std::string>());
        }
    } catch (...) {}
    return cfg;
}

// ---------------------------------------------------------------------------
// Anti-Detect Worker Thread
// Periodically re-evaluates evasion and integrity checks.
// ---------------------------------------------------------------------------
static void AntiDetectWorker(std::atomic<bool>* running) {
    int tick = 0;
    while (running->load(std::memory_order_acquire)) {
        // Apply timing jitter to desynchronize scan intervals
        AntiDetectManager::ApplyJitter();

        // Run full check suite every ~5 seconds (jittered)
        if (++tick >= 300) {
            tick = 0;
            if (AntiDetectManager::RunAllChecks()) {
                // Detection response: stop cheat logic but remain mapped
                HackCore::running_.store(false, std::memory_order_release);
            }
        }
        Sleep(16); // ~60Hz polling
    }
}

// ---------------------------------------------------------------------------
// DllMain
// ---------------------------------------------------------------------------
BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);

        // Force linker to keep TLS callback section
        ForceTlsCallbackReference();

        AntiDetectConfig cfg = LoadAntiDetectConfig();
        AntiDetectManager::Init(cfg);

        // Early integrity check
        if (cfg.enable_code_integrity && AntiDetectManager::CheckCodeIntegrity()) {
            // First-run hash mismatch is expected (sets baseline); no action.
        }

        // DSE Bypass Stub (Ring-3 approximation via LdrLoadDll patch)
        if (cfg.bypass_dse && !AntiDetectManager::IsDebuggerPresentAdvanced()) {
            auto ntdll = GetModuleHandleA("ntdll.dll");
            if (ntdll) {
                auto NtLdrLoadDll = GetProcAddress(ntdll, "LdrLoadDll");
                auto RtlDecodePtr = GetProcAddress(ntdll, "RtlDecodePointer");
                if (NtLdrLoadDll && RtlDecodePtr) {
                    uint8_t jmp[] = {0xE9, 0x00, 0x00, 0x00, 0x00};
                    DWORD old = 0;
                    if (VirtualProtect(NtLdrLoadDll, 5, PAGE_EXECUTE_READWRITE, &old)) {
                        intptr_t rel = (intptr_t)RtlDecodePtr - ((intptr_t)NtLdrLoadDll + 5);
                        memcpy(jmp + 1, &rel, 4);
                        memcpy(NtLdrLoadDll, jmp, 5);
                        VirtualProtect(NtLdrLoadDll, 5, old, &old);
                    }
                }
            }
        }

        // Start cheat core
        HackCore::Init();

        // Spawn anti-detect background worker
        static std::atomic<bool> ad_running{true};
        std::thread(AntiDetectWorker, &ad_running).detach();

    } else if (reason == DLL_PROCESS_DETACH) {
        HackCore::running_.store(false, std::memory_order_release);
    }
    return TRUE;
}
