#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include <cstdint>

class MemoryUtils {
public:
    static bool Read(DWORD pid, uintptr_t addr, void* buf, size_t len);
    static bool Write(DWORD pid, uintptr_t addr, const void* buf, size_t len);
    // Accepts raw space-delimited hex signatures (e.g. "48 8B ? ? ? ? ? E8")
    static uintptr_t PatternScan(const std::string& module_name, const std::vector<std::string>& raw_signatures);
    static uintptr_t FindBaseModule(const std::string& name);
    static bool LoadCacheOffsets();
private:
    static HMODULE GetNtdllHandle();
};
