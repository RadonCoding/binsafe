
#include <cstdint>
#include <cstdio>
#include "../../../api/binsafe.hpp"

#define BUILD_TIMESTAMP (           \
    (uint64_t)(__TIME__[0]) |       \
    (uint64_t)(__TIME__[1]) << 8 |  \
    (uint64_t)(__TIME__[3]) << 16 | \
    (uint64_t)(__TIME__[4]) << 24 | \
    (uint64_t)(__TIME__[6]) << 32 | \
    (uint64_t)(__TIME__[7]) << 40 | \
    (uint64_t)(__DATE__[4]) << 48 | \
    (uint64_t)(__DATE__[5]) << 56)

constexpr uint64_t derive(uint64_t x)
{
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ull;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBull;
    x ^= x >> 31;
    return x;
}

#define BUILD_RANDOM(n) derive(BUILD_TIMESTAMP + (uint64_t)(n) * 0x9E3779B97F4A7C15ull)

constexpr uint64_t C1 = BUILD_RANDOM(1) | 1ull;
constexpr uint64_t C2 = BUILD_RANDOM(2);
constexpr uint64_t C3 = BUILD_RANDOM(3) | 1ull;
constexpr uint64_t C4 = BUILD_RANDOM(4);
constexpr unsigned R1 = (BUILD_RANDOM(5) % 63) + 1;
constexpr unsigned R2 = (BUILD_RANDOM(6) % 63) + 1;

constexpr uint64_t INPUTS[] = {
    BUILD_RANDOM(10),
    BUILD_RANDOM(11),
    BUILD_RANDOM(12),
    BUILD_RANDOM(13),
    BUILD_RANDOM(14)};

BINSAFE uint64_t mix(uint64_t x)
{
    x ^= x >> 33;
    x *= C1;
    x ^= x >> 29;
    x += C2;
    x *= C3;
    x = (x << R1) | (x >> (64 - R1));
    x ^= x >> 32;
    x -= C4;
    x = (x << R2) | (x >> (64 - R2));
    return x;
}

int main()
{
    for (uint64_t x : INPUTS)
    {
        printf("%016llX -> %016llX\n",
               (unsigned long long)x,
               (unsigned long long)mix(x));
    }

    return 0;
}
