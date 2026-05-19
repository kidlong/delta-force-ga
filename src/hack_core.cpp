#include "hack_core.h"
#include "memory_utils.h"
#include "anti_detect.h"
#include <thread>
#include <chrono>
#include <nlohmann/json.hpp>
#include <fstream>

std::atomic<bool> HackCore::running_{false};
std::vector<EntityData> HackCore::entity_queue_;
std::shared_mutex HackCore::entity_queue_mutex_;
uintptr_t HackCore::render_hook_addr_ = 0;
bool HackCore::is_in_game_ = false;

static float GetConfigFrameBudget() {
    try {
        std::ifstream f("config/settings.json");
        if (!f.is_open()) return 16.67f;
        nlohmann::json j; f >> j;
        return j.value("hooks", nlohmann::json{}).value("frame_skip_threshold_ms", 16.67f);
    } catch (...) {
        return 16.67f;
    }
}

static std::vector<std::string> LoadSignaturesFromConfig() {
    std::vector<std::string> sigs;
    try {
        std::ifstream f("config/signatures.json");
        if (!f.is_open()) return sigs;
        nlohmann::json j; f >> j;
        auto render_hooks = j.value("modules", nlohmann::json{}).value("render_hook", nlohmann::json::array());
        for (const auto& item : render_hooks) {
            if (item.is_string()) sigs.push_back(item.get<std::string>());
        }
    } catch (...) {}
    return sigs;
}

void HackCore::Init() {
    // Load signatures & cache
    MemoryUtils::LoadCacheOffsets();

    auto sigs = LoadSignaturesFromConfig();
    if (sigs.empty()) {
        // Fallback defaults
        sigs = {
            "48 8B ? ? ? ? ? E8",
            "48 89 5C 24 ? 48 89 74 24 ? 57 48 83 EC ? 41 8B F0",
            "E8 ? ? ? ? 48 8D 0D ? ? ? ? E8"
        };
    }
    render_hook_addr_ = MemoryUtils::PatternScan("DeltaForceEngine.dll", sigs);

    running_ = true;
    std::thread([] {
        while (running_.load(std::memory_order_acquire)) {
            RenderLoop();
        }
    }).detach();
}

void HackCore::RenderLoop() {
    auto last_time = std::chrono::steady_clock::now();
    const float frame_budget_ms = GetConfigFrameBudget();

    while (running_.load(std::memory_order_acquire)) {
        auto now = std::chrono::steady_clock::now();
        float dt_ms = std::chrono::duration<float, std::milli>(now - last_time).count();
        last_time = now;

        // State machine guard
        bool in_game_temp = false;
        if (render_hook_addr_) {
            MemoryUtils::Read(GetCurrentProcessId(), render_hook_addr_ + 0x2A, &in_game_temp, sizeof(bool));
        }
        is_in_game_ = in_game_temp;

        if (is_in_game_) {
            AimbotTick(dt_ms * 0.001f);
            // Read entities -> push to queue (writer lock)
            // ESP draw would take reader lock
        }

        // Frame cap
        auto elapsed = std::chrono::duration<float, std::milli>(std::chrono::steady_clock::now() - now).count();
        if (elapsed < frame_budget_ms) {
            std::this_thread::sleep_for(std::chrono::milliseconds(static_cast<int>(frame_budget_ms - elapsed)));
        }
    }
}

void HackCore::AimbotTick(float dt) {
    std::shared_lock<std::shared_mutex> lock(entity_queue_mutex_);
    if (!entity_queue_.empty()) {
        EntityData target = entity_queue_[0]; // Simplified: pick first valid
        (void)dt;
        // Apply aim angles via memory write or input simulation
    }
}


