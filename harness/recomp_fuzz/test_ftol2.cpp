// The conversion inline_ftol writes (x87_ftol2) against the CRT's _ftol2 followed step by step (x87_ftol2_frame), for
// every rounding and precision control: the edges of the 32 and 64-bit ranges, halves, subnormals, NaN and infinities,
// and a run of random bit patterns and magnitudes.
#include <cstdio>
#include <memory>
#include <vector>

#include "cpu/x86_ops.h"

int main() {
    std::unique_ptr<uint8_t[]> memory(new uint8_t[4096]());
    uint8_t* base = memory.get();
    std::vector<double> values = {0.0, 0.25, 0.5, 0.75, 1.0, 1.5, 2.5, 5e-324, 1e-310, 1e-46, 1e-40, 16777216.5, 4503599627370495.5,
                                  std::numeric_limits<double>::infinity(), std::numeric_limits<double>::quiet_NaN(),
                                  std::numeric_limits<double>::max()};
    for (int e : {23, 24, 31, 32, 52, 53, 62, 63, 64}) {
        const double p = std::ldexp(1.0, e);
        for (double v : {p, p - 1, p + 1, p - 0.5, p + 0.5, std::nextafter(p, 0.0), std::nextafter(p, 1e300)}) values.push_back(v);
    }
    uint64_t x = 88172645463325252ull;
    for (int i = 0; i < 2000000; i++) {
        x ^= x << 13, x ^= x >> 7, x ^= x << 17;
        uint64_t bits = x;
        if (i & 1) bits = (bits & 0x800FFFFFFFFFFFFFull) | uint64_t(1023 - 30 + int(x >> 20 & 0x7F)) << 52;  // 2^-30 to 2^97
        double v;
        std::memcpy(&v, &bits, 8);
        values.push_back(v);
        if (i % 4 == 0) values.push_back(double(float(v)));
    }
    size_t trials = 0, bad = 0;
    for (double magnitude : values)
        for (double v : {magnitude, -magnitude})
            for (int cw = 0; cw < 16; cw++) {
                double st0 = v, slot = 0;
                uint32_t ecx = 0;
                const uint16_t fcw = uint16_t(0x7F | cw << 8);
                const uint64_t want = x87_ftol2_frame(base, 2048, 0, 0, ecx, fcw, st0, slot), got = x87_ftol2(v);
                trials++;
                if (want != got && bad++ < 20)
                    std::printf("%a cw %04X: %016llX, _ftol2 %016llX\n", v, fcw, (unsigned long long)got, (unsigned long long)want);
            }
    std::printf("ftol2: %zu trials, %zu differ\n", trials, bad);
    return bad != 0;
}
