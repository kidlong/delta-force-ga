#include <gtest/gtest.h>
#include <string>
#include <vector>
#include <cstdint>
#include <sstream>

// Replicate the parser logic from memory_utils.cpp for unit testing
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

TEST(SignatureParser, BasicHex) {
    std::vector<uint8_t> bytes;
    std::string mask;
    ASSERT_TRUE(ParseSignature("48 8B 05", bytes, mask));
    ASSERT_EQ(bytes.size(), 3u);
    EXPECT_EQ(bytes[0], 0x48);
    EXPECT_EQ(bytes[1], 0x8B);
    EXPECT_EQ(bytes[2], 0x05);
    EXPECT_EQ(mask, "xxx");
}

TEST(SignatureParser, WithWildcards) {
    std::vector<uint8_t> bytes;
    std::string mask;
    ASSERT_TRUE(ParseSignature("48 8B ? ? ? ? ? E8", bytes, mask));
    ASSERT_EQ(bytes.size(), 8u);
    EXPECT_EQ(bytes[0], 0x48);
    EXPECT_EQ(bytes[1], 0x8B);
    EXPECT_EQ(mask, "xx?????x");
}

TEST(SignatureParser, DoubleQuestionWildcard) {
    std::vector<uint8_t> bytes;
    std::string mask;
    ASSERT_TRUE(ParseSignature("FF ?? 90", bytes, mask));
    ASSERT_EQ(bytes.size(), 3u);
    EXPECT_EQ(bytes[0], 0xFF);
    EXPECT_EQ(bytes[2], 0x90);
    EXPECT_EQ(mask, "x?x");
}

TEST(SignatureParser, MixedCase) {
    std::vector<uint8_t> bytes;
    std::string mask;
    ASSERT_TRUE(ParseSignature("aB Cd", bytes, mask));
    ASSERT_EQ(bytes.size(), 2u);
    EXPECT_EQ(bytes[0], 0xAB);
    EXPECT_EQ(bytes[1], 0xCD);
}

TEST(SignatureParser, InvalidToken) {
    std::vector<uint8_t> bytes;
    std::string mask;
    EXPECT_FALSE(ParseSignature("48 GG 05", bytes, mask));
}

TEST(SignatureParser, EmptyString) {
    std::vector<uint8_t> bytes;
    std::string mask;
    EXPECT_FALSE(ParseSignature("", bytes, mask));
}

TEST(SignatureParser, SingleByte) {
    std::vector<uint8_t> bytes;
    std::string mask;
    ASSERT_TRUE(ParseSignature("E9", bytes, mask));
    ASSERT_EQ(bytes.size(), 1u);
    EXPECT_EQ(bytes[0], 0xE9);
    EXPECT_EQ(mask, "x");
}
