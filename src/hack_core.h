#pragma once
#include <windows.h>
#include <atomic>
#include <vector>
#include <mutex>
#include <shared_mutex>

struct EntityData {
    float pos[3];
    float rot[3];
    int health;
    bool visible;
};

class HackCore {
public:
    static void Init();
    static void RenderLoop();
    static void AimbotTick(float dt);

    static std::atomic<bool> running_;
private:
    static std::vector<EntityData> entity_queue_;
    static std::shared_mutex entity_queue_mutex_; // reader-writer lock
    static uintptr_t render_hook_addr_;
    static bool is_in_game_;
};
