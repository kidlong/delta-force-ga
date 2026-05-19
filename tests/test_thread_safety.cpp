#include <gtest/gtest.h>
#include <vector>
#include <shared_mutex>
#include <thread>
#include <atomic>
#include <chrono>

struct EntityData {
    float pos[3];
    float rot[3];
    int health;
    bool visible;
};

class MockEntityQueue {
public:
    void Update(const std::vector<EntityData>& new_entities) {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        queue_ = new_entities;
    }

    std::vector<EntityData> Read() {
        std::shared_lock<std::shared_mutex> lock(mutex_);
        return queue_;
    }

    size_t Size() {
        std::shared_lock<std::shared_mutex> lock(mutex_);
        return queue_.size();
    }

private:
    std::vector<EntityData> queue_;
    std::shared_mutex mutex_;
};

TEST(ThreadSafety, ConcurrentReadWrite) {
    MockEntityQueue queue;
    std::atomic<int> writer_count{0};
    std::atomic<int> reader_count{0};
    std::atomic<bool> stop{false};

    std::thread writer([&]() {
        for (int i = 0; i < 1000; ++i) {
            std::vector<EntityData> batch(10);
            for (auto& e : batch) e.health = i;
            queue.Update(batch);
            writer_count++;
            std::this_thread::sleep_for(std::chrono::microseconds(10));
        }
        stop = true;
    });

    std::thread reader([&]() {
        while (!stop.load(std::memory_order_acquire)) {
            auto data = queue.Read();
            reader_count++;
            (void)data;
        }
    });

    writer.join();
    reader.join();

    EXPECT_EQ(writer_count.load(), 1000);
    EXPECT_GE(reader_count.load(), 0);
    EXPECT_EQ(queue.Size(), 10u);
}

TEST(ThreadSafety, MultipleReaders) {
    MockEntityQueue queue;
    queue.Update(std::vector<EntityData>(5));

    std::atomic<int> reads{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&]() {
            for (int i = 0; i < 500; ++i) {
                auto data = queue.Read();
                EXPECT_EQ(data.size(), 5u);
                reads++;
            }
        });
    }
    for (auto& th : threads) th.join();
    EXPECT_EQ(reads.load(), 4 * 500);
}
