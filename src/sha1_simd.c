#include <stdint.h>
#include <wasm_simd128.h>

static const uint32_t H0 = 0x67452301u;
static const uint32_t H1 = 0xEFCDAB89u;
static const uint32_t H2 = 0x98BADCFEu;
static const uint32_t H3 = 0x10325476u;
static const uint32_t H4 = 0xC3D2E1F0u;

static const uint32_t K0 = 0x5A827999u;
static const uint32_t K1 = 0x6ED9EBA1u;
static const uint32_t K2 = 0x8F1BBCDCu;
static const uint32_t K3 = 0xCA62C1D6u;

static inline uint32_t rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32u - n));
}

static inline v128_t vrotl5(v128_t x) {
    return wasm_v128_or(wasm_i32x4_shl(x, 5), wasm_u32x4_shr(x, 27));
}

static inline v128_t vrotl30(v128_t x) {
    return wasm_v128_or(wasm_i32x4_shl(x, 30), wasm_u32x4_shr(x, 2));
}

static inline v128_t vrotl1(v128_t x) {
    return wasm_v128_or(wasm_i32x4_shl(x, 1), wasm_u32x4_shr(x, 31));
}

static uint8_t g_prefix[40];
static uint32_t g_expected[5];

static uint32_t g_W[80];
static uint32_t g_r10[5];
static uint32_t g_target[5];
static uint32_t g_reqA76;

static uint32_t g_deltas[10][5][66];
static uint8_t g_deltas_init = 0;

static const uint8_t INC_DELTA_IDX[10] = { 0, 1, 0, 2, 0, 1, 0, 3, 0, 4 };
static const uint32_t DELTA_VALS[5] = { 1u, 3u, 7u, 15u, 9u };

static void init_deltas(void) {
    if (g_deltas_init) return;
    g_deltas_init = 1;
    uint32_t w[76];
    for (int pos = 0; pos < 10; pos++) {
        int wordIdx = 10 + (pos >> 2);
        int shift = (3 - (pos & 3)) * 8;
        for (int di = 0; di < 5; di++) {
            for (int t = 0; t < 16; t++) w[t] = 0;
            w[wordIdx] = DELTA_VALS[di] << shift;
            for (int t = 16; t < 76; t++) {
                w[t] = rotl32(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1);
            }
            for (int t = 10; t < 76; t++) {
                g_deltas[pos][di][t - 10] = w[t];
            }
        }
    }
}

__attribute__((export_name("get_prefix_ptr")))
uint8_t* get_prefix_ptr(void) {
    return g_prefix;
}

__attribute__((export_name("get_expected_ptr")))
uint32_t* get_expected_ptr(void) {
    return g_expected;
}

__attribute__((export_name("prepare_job")))
void prepare_job(void) {
    init_deltas();
    for (int t = 0; t < 10; t++) {
        int i = t * 4;
        g_W[t] = ((uint32_t)g_prefix[i] << 24) |
                 ((uint32_t)g_prefix[i + 1] << 16) |
                 ((uint32_t)g_prefix[i + 2] << 8) |
                 (uint32_t)g_prefix[i + 3];
    }
    g_W[13] = 0;
    g_W[14] = 0;

    uint32_t a = H0, b = H1, c = H2, d = H3, e = H4;
    for (int t = 0; t < 10; t++) {
        uint32_t tmp = rotl32(a, 5) + (d ^ (b & (c ^ d))) + e + K0 + g_W[t];
        e = d; d = c; c = rotl32(b, 30); b = a; a = tmp;
    }
    g_r10[0] = a; g_r10[1] = b; g_r10[2] = c; g_r10[3] = d; g_r10[4] = e;

    g_target[0] = g_expected[0] - H0;
    g_target[1] = g_expected[1] - H1;
    g_target[2] = g_expected[2] - H2;
    g_target[3] = g_expected[3] - H3;
    g_target[4] = g_expected[4] - H4;
    g_reqA76 = rotl32(g_target[4], 2);
}

static inline int digit_len(uint32_t n) {
    if (n < 10u) return 1;
    if (n < 100u) return 2;
    if (n < 1000u) return 3;
    if (n < 10000u) return 4;
    if (n < 100000u) return 5;
    if (n < 1000000u) return 6;
    if (n < 10000000u) return 7;
    if (n < 100000000u) return 8;
    if (n < 1000000000u) return 9;
    return 10;
}

static void pack_nonce_words(uint32_t n, int len, uint32_t *w10, uint32_t *w11, uint32_t *w12) {
    uint8_t s[12] = {0,0,0,0,0,0,0,0,0,0,0,0};
    for (int i = len - 1; i >= 0; i--) {
        s[i] = (uint8_t)('0' + (n % 10u));
        n /= 10u;
    }
    s[len] = 0x80;
    *w10 = ((uint32_t)s[0] << 24) | ((uint32_t)s[1] << 16) | ((uint32_t)s[2] << 8) | s[3];
    *w11 = ((uint32_t)s[4] << 24) | ((uint32_t)s[5] << 16) | ((uint32_t)s[6] << 8) | s[7];
    *w12 = ((uint32_t)s[8] << 24) | ((uint32_t)s[9] << 16) | ((uint32_t)s[10] << 8) | s[11];
}

static int verify_scalar(uint32_t n) {
    int len = digit_len(n);
    uint32_t W[80];
    for (int t = 0; t < 10; t++) W[t] = g_W[t];
    pack_nonce_words(n, len, &W[10], &W[11], &W[12]);
    W[13] = 0;
    W[14] = 0;
    W[15] = (uint32_t)(40 + len) << 3;
    for (int t = 16; t < 80; t++) {
        W[t] = rotl32(W[t - 3] ^ W[t - 8] ^ W[t - 14] ^ W[t - 16], 1);
    }

    uint32_t a = g_r10[0], b = g_r10[1], c = g_r10[2], d = g_r10[3], e = g_r10[4];
    for (int t = 10; t < 20; t++) {
        uint32_t tmp = rotl32(a, 5) + (d ^ (b & (c ^ d))) + e + K0 + W[t];
        e = d; d = c; c = rotl32(b, 30); b = a; a = tmp;
    }
    for (int t = 20; t < 40; t++) {
        uint32_t tmp = rotl32(a, 5) + (b ^ c ^ d) + e + K1 + W[t];
        e = d; d = c; c = rotl32(b, 30); b = a; a = tmp;
    }
    for (int t = 40; t < 60; t++) {
        uint32_t tmp = rotl32(a, 5) + ((b & c) | (d & (b | c))) + e + K2 + W[t];
        e = d; d = c; c = rotl32(b, 30); b = a; a = tmp;
    }
    for (int t = 60; t < 80; t++) {
        uint32_t tmp = rotl32(a, 5) + (b ^ c ^ d) + e + K3 + W[t];
        e = d; d = c; c = rotl32(b, 30); b = a; a = tmp;
    }
    return a == g_target[0] && b == g_target[1] && c == g_target[2] && d == g_target[3] && e == g_target[4];
}

#define VR0(a,b,c,d,e,w) do { \
    e = wasm_i32x4_add(e, wasm_i32x4_add(wasm_i32x4_add(vrotl5(a), wasm_v128_bitselect(c, d, b)), wasm_i32x4_add(vK0, (w)))); \
    b = vrotl30(b); \
} while(0)

#define VR1(a,b,c,d,e,w) do { \
    e = wasm_i32x4_add(e, wasm_i32x4_add(wasm_i32x4_add(vrotl5(a), wasm_v128_xor(wasm_v128_xor(b, c), d)), wasm_i32x4_add(vK1, (w)))); \
    b = vrotl30(b); \
} while(0)

#define VR2(a,b,c,d,e,w) do { \
    e = wasm_i32x4_add(e, wasm_i32x4_add(wasm_i32x4_add(vrotl5(a), wasm_v128_or(wasm_v128_and(b, c), wasm_v128_and(d, wasm_v128_or(b, c)))), wasm_i32x4_add(vK2, (w)))); \
    b = vrotl30(b); \
} while(0)

#define VR3(a,b,c,d,e,w) do { \
    e = wasm_i32x4_add(e, wasm_i32x4_add(wasm_i32x4_add(vrotl5(a), wasm_v128_xor(wasm_v128_xor(b, c), d)), wasm_i32x4_add(vK3, (w)))); \
    b = vrotl30(b); \
} while(0)

__attribute__((export_name("mine_range")))
int32_t mine_range(uint32_t start, uint32_t count) {
    uint32_t n = start;
    uint32_t end = start + count;

    const v128_t vK0 = wasm_i32x4_splat((int32_t)K0);
    const v128_t vK1 = wasm_i32x4_splat((int32_t)K1);
    const v128_t vK2 = wasm_i32x4_splat((int32_t)K2);
    const v128_t vK3 = wasm_i32x4_splat((int32_t)K3);
    const v128_t vR10_0 = wasm_i32x4_splat((int32_t)g_r10[0]);
    const v128_t vR10_1 = wasm_i32x4_splat((int32_t)g_r10[1]);
    const v128_t vR10_2 = wasm_i32x4_splat((int32_t)g_r10[2]);
    const v128_t vR10_3 = wasm_i32x4_splat((int32_t)g_r10[3]);
    const v128_t vR10_4 = wasm_i32x4_splat((int32_t)g_r10[4]);
    const v128_t vReqA76 = wasm_i32x4_splat((int32_t)g_reqA76);

    v128_t vW[76];
    for (int t = 0; t < 10; t++) vW[t] = wasm_i32x4_splat((int32_t)g_W[t]);
    vW[13] = wasm_i32x4_splat(0);
    vW[14] = wasm_i32x4_splat(0);

    while (n < end) {
        int len = digit_len(n);
        if ((n % 10u) == 0u && (end - n) >= 40u && digit_len(n + 39u) == len) {
            uint32_t w10_0, w11_0, w12_0;
            uint32_t w10_1, w11_1, w12_1;
            uint32_t w10_2, w11_2, w12_2;
            uint32_t w10_3, w11_3, w12_3;
            pack_nonce_words(n,       len, &w10_0, &w11_0, &w12_0);
            pack_nonce_words(n + 10u, len, &w10_1, &w11_1, &w12_1);
            pack_nonce_words(n + 20u, len, &w10_2, &w11_2, &w12_2);
            pack_nonce_words(n + 30u, len, &w10_3, &w11_3, &w12_3);

            vW[10] = wasm_i32x4_make((int32_t)w10_0, (int32_t)w10_1, (int32_t)w10_2, (int32_t)w10_3);
            vW[11] = wasm_i32x4_make((int32_t)w11_0, (int32_t)w11_1, (int32_t)w11_2, (int32_t)w11_3);
            vW[12] = wasm_i32x4_make((int32_t)w12_0, (int32_t)w12_1, (int32_t)w12_2, (int32_t)w12_3);
            vW[15] = wasm_i32x4_splat((int32_t)((40 + len) << 3));

            for (int t = 16; t < 76; t++) {
                v128_t x = wasm_v128_xor(wasm_v128_xor(vW[t - 3], vW[t - 8]),
                                         wasm_v128_xor(vW[t - 14], vW[t - 16]));
                vW[t] = vrotl1(x);
            }

            int lastPos = len - 1;
            for (int d = 0; d < 10; d++) {
                v128_t a = vR10_0, b = vR10_1, c = vR10_2, vd = vR10_3, e = vR10_4;

                VR0(a,b,c,vd,e,vW[10]); VR0(e,a,b,c,vd,vW[11]); VR0(vd,e,a,b,c,vW[12]); VR0(c,vd,e,a,b,vW[13]); VR0(b,c,vd,e,a,vW[14]);
                VR0(a,b,c,vd,e,vW[15]); VR0(e,a,b,c,vd,vW[16]); VR0(vd,e,a,b,c,vW[17]); VR0(c,vd,e,a,b,vW[18]); VR0(b,c,vd,e,a,vW[19]);

                for (int t = 20; t < 40; t += 5) {
                    VR1(a,b,c,vd,e,vW[t]);
                    VR1(e,a,b,c,vd,vW[t+1]);
                    VR1(vd,e,a,b,c,vW[t+2]);
                    VR1(c,vd,e,a,b,vW[t+3]);
                    VR1(b,c,vd,e,a,vW[t+4]);
                }

                for (int t = 40; t < 60; t += 5) {
                    VR2(a,b,c,vd,e,vW[t]);
                    VR2(e,a,b,c,vd,vW[t+1]);
                    VR2(vd,e,a,b,c,vW[t+2]);
                    VR2(c,vd,e,a,b,vW[t+3]);
                    VR2(b,c,vd,e,a,vW[t+4]);
                }

                for (int t = 60; t < 75; t += 5) {
                    VR3(a,b,c,vd,e,vW[t]);
                    VR3(e,a,b,c,vd,vW[t+1]);
                    VR3(vd,e,a,b,c,vW[t+2]);
                    VR3(c,vd,e,a,b,vW[t+3]);
                    VR3(b,c,vd,e,a,vW[t+4]);
                }
                VR3(a,b,c,vd,e,vW[75]);

                if (__builtin_expect(wasm_v128_any_true(wasm_i32x4_eq(e, vReqA76)), 0)) {
                    for (uint32_t lane = 0; lane < 4; lane++) {
                        uint32_t cand = n + lane * 10u + (uint32_t)d;
                        if (verify_scalar(cand)) return (int32_t)cand;
                    }
                }

                if (d < 9) {
                    const uint32_t *mask = g_deltas[lastPos][INC_DELTA_IDX[d]];
                    for (int k = 0; k < 66; k++) {
                        vW[10 + k] = wasm_v128_xor(vW[10 + k], wasm_i32x4_splat((int32_t)mask[k]));
                    }
                }
            }
            n += 40u;
        } else {
            if (verify_scalar(n)) return (int32_t)n;
            n++;
        }
    }
    return -1;
}
