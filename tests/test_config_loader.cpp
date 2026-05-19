#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>

using json = nlohmann::json;

TEST(ConfigLoader, ParseSettingsJson) {
    const char* raw = R"({
        "anti_detect_level": 2,
        "features": {
            "esp_enabled": true,
            "aimbot_enabled": false,
            "wallhack": true
        },
        "hooks": {
            "frame_skip_threshold_ms": 16.67,
            "polymorphic_seed_offset": 18988,
            "hook_jitter_range_ms": [5, 15]
        }
    })";

    std::istringstream iss(raw);
    json j; iss >> j;

    EXPECT_EQ(j["anti_detect_level"], 2);
    EXPECT_TRUE(j["features"]["esp_enabled"]);
    EXPECT_FALSE(j["features"]["aimbot_enabled"]);
    EXPECT_DOUBLE_EQ(j["hooks"]["frame_skip_threshold_ms"], 16.67);
    EXPECT_EQ(j["hooks"]["hook_jitter_range_ms"][0], 5);
    EXPECT_EQ(j["hooks"]["hook_jitter_range_ms"][1], 15);
}

TEST(ConfigLoader, ParseSignaturesJson) {
    const char* raw = R"({
        "game_version": "auto",
        "modules": {
            "engine_base": [
                "48 8B 05 ? ? ? ? 48 89 43 ?"
            ]
        },
        "offsets": {
            "local_player": 0,
            "camera_matrix": 0
        }
    })";

    std::istringstream iss(raw);
    json j; iss >> j;

    EXPECT_EQ(j["game_version"], "auto");
    ASSERT_TRUE(j["modules"]["engine_base"].is_array());
    EXPECT_EQ(j["modules"]["engine_base"].size(), 1u);
    EXPECT_EQ(j["offsets"]["local_player"], 0);
}

TEST(ConfigLoader, MissingKeyDefaults) {
    json j = json::parse(R"({"anti_detect_level": 1})");
    EXPECT_EQ(j.value("missing_key", 42), 42);
    EXPECT_EQ(j.value("anti_detect_level", 42), 1);
}
