#include "kernel/crypto.h"

#include <cstdlib>
#include <algorithm>
#include <cstring>
#include <utility>

#if defined(__aarch64__) && (defined(__ARM_FEATURE_SHA2) || defined(__ARM_FEATURE_CRYPTO))
#include <arm_neon.h>
#define XBE_SHA1_INSTRUCTIONS 1
#endif

namespace crypto {

namespace {

struct Sha {
    uint32_t h[5];
    uint64_t bytes;
    uint8_t buf[64];
};
static_assert(sizeof(Sha) <= 116, "must fit the console's SHA context");

uint32_t Rol(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }

void BlockC(Sha& s, const uint8_t* p) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) w[i] = uint32_t(p[i * 4]) << 24 | uint32_t(p[i * 4 + 1]) << 16 | uint32_t(p[i * 4 + 2]) << 8 | p[i * 4 + 3];
    for (int i = 16; i < 80; i++) w[i] = Rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = s.h[0], b = s.h[1], c = s.h[2], d = s.h[3], e = s.h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) f = (b & c) | (~b & d), k = 0x5A827999;
        else if (i < 40) f = b ^ c ^ d, k = 0x6ED9EBA1;
        else if (i < 60) f = (b & c) | (b & d) | (c & d), k = 0x8F1BBCDC;
        else f = b ^ c ^ d, k = 0xCA62C1D6;
        uint32_t t = Rol(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = Rol(b, 30);
        b = a;
        a = t;
    }
    s.h[0] += a;
    s.h[1] += b;
    s.h[2] += c;
    s.h[3] += d;
    s.h[4] += e;
}

#ifdef XBE_SHA1_INSTRUCTIONS
// the A57's SHA1 instructions: four rounds each, the message schedule two more (a mission start autosave signs
// 2.5 MB, about 70 ms by the C rounds on the console)
void BlockArm(Sha& s, const uint8_t* p) {
    uint32x4_t abcd = vld1q_u32(s.h), abcd_in = abcd;
    uint32_t e = s.h[4], e_in = e;
    uint32x4_t m[4];
    for (int i = 0; i < 4; i++) m[i] = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 16 * i)));
    static const uint32_t kK[4] = {0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6};
    // group g: rounds 4g to 4g+3 with W[4g..4g+3] in m[g % 4], which then takes W[4g+16..4g+19]
    for (int g = 0; g < 20; g++) {
        const uint32x4_t wk = vaddq_u32(m[g % 4], vdupq_n_u32(kK[g / 5]));
        const uint32_t e_next = vsha1h_u32(vgetq_lane_u32(abcd, 0));
        if (g < 5) abcd = vsha1cq_u32(abcd, e, wk);
        else if (g < 10 || g >= 15) abcd = vsha1pq_u32(abcd, e, wk);
        else abcd = vsha1mq_u32(abcd, e, wk);
        e = e_next;
        if (g < 16) m[g % 4] = vsha1su1q_u32(vsha1su0q_u32(m[g % 4], m[(g + 1) % 4], m[(g + 2) % 4]), m[(g + 3) % 4]);
    }
    vst1q_u32(s.h, vaddq_u32(abcd, abcd_in));
    s.h[4] = e + e_in;
}

// the instructions unless XBE_SHA_INSTRUCTIONS=0, after they gave the C rounds' result for two blocks
bool UseArm() {
    static const bool use = [] {
        const char* env = std::getenv("XBE_SHA_INSTRUCTIONS");
        if (env && *env == '0') return false;
        Sha a{}, b{};
        uint8_t block[128];
        for (int i = 0; i < 128; i++) block[i] = uint8_t(i * 37 + 11);
        const uint32_t h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
        std::memcpy(a.h, h, sizeof h);
        std::memcpy(b.h, h, sizeof h);
        for (int i = 0; i < 2; i++) {
            BlockC(a, block + 64 * i);
            BlockArm(b, block + 64 * i);
        }
        return std::memcmp(a.h, b.h, sizeof a.h) == 0;
    }();
    return use;
}
#endif

void Block(Sha& s, const uint8_t* p) {
#ifdef XBE_SHA1_INSTRUCTIONS
    if (UseArm()) return BlockArm(s, p);
#endif
    BlockC(s, p);
}

}  // namespace

void ShaInit(void* ctx) {
    Sha s{};
    s.h[0] = 0x67452301;
    s.h[1] = 0xEFCDAB89;
    s.h[2] = 0x98BADCFE;
    s.h[3] = 0x10325476;
    s.h[4] = 0xC3D2E1F0;
    std::memcpy(ctx, &s, sizeof(s));
}

// whole blocks straight from the data, the rest through the context's buffer
void ShaUpdate(void* ctx, const uint8_t* data, size_t len) {
    Sha s;
    std::memcpy(&s, ctx, sizeof(s));
    size_t have = size_t(s.bytes % 64);
    s.bytes += len;
    if (have) {
        size_t n = std::min(64 - have, len);
        std::memcpy(s.buf + have, data, n);
        data += n;
        len -= n;
        if (have + n == 64) Block(s, s.buf);
    }
    for (; len >= 64; data += 64, len -= 64) Block(s, data);
    if (len) std::memcpy(s.buf, data, len);
    std::memcpy(ctx, &s, sizeof(s));
}

void ShaFinal(void* ctx, uint8_t digest[20]) {
    Sha s;
    std::memcpy(&s, ctx, sizeof(s));
    uint64_t bits = s.bytes * 8;
    uint8_t pad = 0x80;
    ShaUpdate(&s, &pad, 1);
    uint8_t zero = 0;
    while (s.bytes % 64 != 56) ShaUpdate(&s, &zero, 1);
    uint8_t len[8];
    for (int i = 0; i < 8; i++) len[i] = uint8_t(bits >> (56 - i * 8));
    ShaUpdate(&s, len, 8);
    for (int i = 0; i < 5; i++)
        for (int j = 0; j < 4; j++) digest[i * 4 + j] = uint8_t(s.h[i] >> (24 - j * 8));
    std::memcpy(ctx, &s, sizeof(s));
}

void Hmac(const uint8_t* key, size_t key_len, const uint8_t* a, size_t a_len, const uint8_t* b, size_t b_len,
          uint8_t digest[20]) {
    uint8_t k[64] = {};
    Sha s;
    if (key_len > 64) {
        ShaInit(&s);
        ShaUpdate(&s, key, key_len);
        ShaFinal(&s, k);
    } else {
        std::memcpy(k, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5C;
    }
    uint8_t inner[20];
    ShaInit(&s);
    ShaUpdate(&s, ipad, 64);
    if (a) ShaUpdate(&s, a, a_len);
    if (b) ShaUpdate(&s, b, b_len);
    ShaFinal(&s, inner);
    ShaInit(&s);
    ShaUpdate(&s, opad, 64);
    ShaUpdate(&s, inner, 20);
    ShaFinal(&s, digest);
}

void Rc4Key(void* ks, const uint8_t* key, size_t len) {
    auto* s = static_cast<uint8_t*>(ks);
    for (int i = 0; i < 256; i++) s[i] = uint8_t(i);
    uint8_t j = 0;
    for (int i = 0; i < 256; i++) {
        j = uint8_t(j + s[i] + key[i % len]);
        std::swap(s[i], s[j]);
    }
    s[256] = 0;  // the i and j indices live after the table
    s[257] = 0;
}

void Rc4Crypt(void* ks, uint8_t* data, size_t len) {
    auto* s = static_cast<uint8_t*>(ks);
    uint8_t i = s[256], j = s[257];
    for (size_t n = 0; n < len; n++) {
        i++;
        j = uint8_t(j + s[i]);
        std::swap(s[i], s[j]);
        data[n] ^= s[uint8_t(s[i] + s[j])];
    }
    s[256] = i;
    s[257] = j;
}

}  // namespace crypto
