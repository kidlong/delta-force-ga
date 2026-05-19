#include "memory_utils.h"
#include <tlhelp32.h>
#include <fstream>
#include <sstream>
#include <nlohmann/json.hpp>
using json = nlohmann::json;

#ifndef ST_SUCCESS
#define ST_SUCCESS(st) ((st) >= 0)
#endif

HMODULE MemoryUtils::GetNtdllHandle() { return GetModuleHandleA("ntdll.dll"); }

bool MemoryUtils::Read(DWORD pid, uintptr_t addr, void* buf, size_t len) {
    static auto NtRVM = (decltype(&NtReadVirtualMemory))GetProcAddress(GetNtdllHandle(), "NtReadVirtualMemory");
    if (!NtRVM) return false;
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h) return false;
    NTSTATUS st = NtRVM(h, (void*)addr, buf, len, nullptr);
    CloseHandle(h);
    return ST_SUCCESS(st);
}

bool MemoryUtils::Write(DWORD pid, uintptr_t addr, const void* buf, size_t len) {
    static auto NtWVM = (decltype(&NtWriteVirtualMemory))GetProcAddress(GetNtdllHandle(), "NtWriteVirtualMemory");
    if (!NtWVM) return false;
    HANDLE h = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pid);
    if (!h) return false;
    NTSTATUS st = NtWVM(h, (void*)addr, buf, len, nullptr);
    CloseHandle(h);
    return ST_SUCCESS(st);
}

// Parse space-delimited hex string into byte vector with mask.
// e.g. "48 8B ? ? ? ? ? E8" -> bytes={0x48,0x8B,...}, mask="xx?????x"
static bool ParseSignature(const std::string& raw_sig, std::vector<uint8_t>& bytes, std::string& mask) {
    bytes.clear();
    mask.clear();
    std::istringstream iss(raw_sig);
    std::string tok;
    while (iss >> tok) {
        if (tok == "?" || tok == "??") {
            bytes.push_back(0);
            mask.push_back('?');
        } else {
            try {
                size_t idx = 0;
                int val = std::stoi(tok, &idx, 16);
                if (idx != tok.size()) return false;
                bytes.push_back(static_cast<uint8_t>(val));
                mask.push_back('x');
            } catch (...) {
                return false;
            }
        }
    }
    return !bytes.empty();
}

uintptr_t MemoryUtils::PatternScan(const std::string& module_name, const std::vector<std::string>& raw_signatures) {
    uintptr_t base = FindBaseModule(module_name);
    if (!base) return 0;

    // Pre-parse all signatures
    struct ParsedSig { std::vector<uint8_t> bytes; std::string mask; };
    std::vector<ParsedSig> sigs;
    for (const auto& rs : raw_signatures) {
        ParsedSig ps;
        if (!ParseSignature(rs, ps.bytes, ps.mask)) continue;
        sigs.push_back(std::move(ps));
    }
    if (sigs.empty()) return 0;

    MEMORY_BASIC_INFORMATION mbi;
    HANDLE hProc = GetCurrentProcess();
    for (uintptr_t cur = base;
         VirtualQueryEx(hProc, (LPCVOID)cur, &mbi, sizeof(mbi)) == sizeof(mbi);
         cur += mbi.RegionSize) {
        // Scan committed executable pages (RX or RWX)
        if (mbi.State != MEM_COMMIT) continue;
        if (!(mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) continue;

        std::vector<uint8_t> region(static_cast<size_t>(mbi.RegionSize));
        SIZE_T read = 0;
        if (!ReadProcessMemory(hProc, mbi.BaseAddress, region.data(), region.size(), &read) || read == 0)
            continue;
        const size_t scan_len = read;

        for (const auto& sig : sigs) {
            const size_t sig_len = sig.bytes.size();
            if (sig_len == 0 || sig_len > scan_len) continue;

            for (size_t offset = 0; offset <= scan_len - sig_len; ++offset) {
                bool found = true;
                for (size_t i = 0; i < sig_len; ++i) {
                    if (sig.mask[i] == 'x' && region[offset + i] != sig.bytes[i]) {
                        found = false;
                        break;
                    }
                }
                if (found) {
                    return (uintptr_t)mbi.BaseAddress + offset;
                }
            }
        }
    }
    return 0;
}

uintptr_t MemoryUtils::FindBaseModule(const std::string& name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return 0;
    MODULEENTRY32 me{}; me.dwSize = sizeof(me);
    uintptr_t result = 0;
    if (Module32First(snap, &me)) {
        do {
            if (_stricmp(me.szModule, name.c_str()) == 0 || strstr(me.szModule, name.c_str())) {
                result = (uintptr_t)me.modBaseAddr;
                break;
            }
        } while (Module32Next(snap, &me));
    }
    CloseHandle(snap);
    return result;
}

bool MemoryUtils::LoadCacheOffsets() {
    std::ifstream f("config/cache.json");
    if (!f.is_open()) return false;
    try {
        json j; f >> j;
        // Apply cached offsets to globals/statics in hack_core
        // TODO: populate HackCore::cached_offsets_ from j
        return true;
    } catch (...) {
        return false;
    }
}
