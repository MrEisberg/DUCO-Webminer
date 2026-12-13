#include <stdint.h>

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

// Shared linear memory buffers accessed from JS
static uint8_t g_prefix[40];
static uint32_t g_expected[5];

// Precomputed per-job state
static uint32_t g_W[80];
static uint32_t g_r10[5];
static uint32_t g_target[5];
static uint32_t g_reqA76;

// Precomputed XOR schedule deltas: 10 digit positions x 5 deltas (1,3,7,15,9) x 66 words (W[10..75])
static uint32_t g_deltas[10][5][66];
static uint8_t g_deltas_init = 0;

// Map digit d (0..9) -> delta_idx for transition d -> (d+1)%10
// 0->1:1(0), 1->2:3(1), 2->3:1(0), 3->4:7(2), 4->5:1(0), 5->6:3(1), 6->7:1(0), 7->8:15(3), 8->9:1(0), 9->0:9(4)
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

static int u32_to_digits(uint32_t n, uint8_t *out) {
    uint8_t tmp[12];
    int len = 0;
    do {
        tmp[len++] = (uint8_t)('0' + (n % 10u));
        n /= 10u;
    } while (n > 0);
    for (int i = 0; i < len; i++) {
        out[i] = tmp[len - 1 - i];
    }
    return len;
}

static void rebuild_schedule(uint32_t *W, const uint8_t *digits, int len) {
    uint8_t s[12] = {0,0,0,0,0,0,0,0,0,0,0,0};
    for (int i = 0; i < len; i++) s[i] = digits[i];
    s[len] = 0x80;
    W[10] = ((uint32_t)s[0] << 24) | ((uint32_t)s[1] << 16) | ((uint32_t)s[2] << 8) | s[3];
    W[11] = ((uint32_t)s[4] << 24) | ((uint32_t)s[5] << 16) | ((uint32_t)s[6] << 8) | s[7];
    W[12] = ((uint32_t)s[8] << 24) | ((uint32_t)s[9] << 16) | ((uint32_t)s[10] << 8) | s[11];
    W[15] = (uint32_t)(40 + len) << 3;
    for (int t = 16; t < 76; t++) {
        W[t] = rotl32(W[t - 3] ^ W[t - 8] ^ W[t - 14] ^ W[t - 16], 1);
    }
}

#define R0(a,b,c,d,e,w) do { e += rotl32(a, 5) + (d ^ (b & (c ^ d))) + K0 + (w); b = rotl32(b, 30); } while(0)
#define R1(a,b,c,d,e,w) do { e += rotl32(a, 5) + (b ^ c ^ d) + K1 + (w); b = rotl32(b, 30); } while(0)
#define R2(a,b,c,d,e,w) do { e += rotl32(a, 5) + ((b & c) | (d & (b | c))) + K2 + (w); b = rotl32(b, 30); } while(0)
#define R3(a,b,c,d,e,w) do { e += rotl32(a, 5) + (b ^ c ^ d) + K3 + (w); b = rotl32(b, 30); } while(0)

static inline int check_schedule(uint32_t *W) {
    uint32_t a = g_r10[0], b = g_r10[1], c = g_r10[2], d = g_r10[3], e = g_r10[4];

    R0(a,b,c,d,e,W[10]); R0(e,a,b,c,d,W[11]); R0(d,e,a,b,c,W[12]); R0(c,d,e,a,b,W[13]); R0(b,c,d,e,a,W[14]);
    R0(a,b,c,d,e,W[15]); R0(e,a,b,c,d,W[16]); R0(d,e,a,b,c,W[17]); R0(c,d,e,a,b,W[18]); R0(b,c,d,e,a,W[19]);

    for (int t = 20; t < 40; t += 5) {
        R1(a,b,c,d,e,W[t]);
        R1(e,a,b,c,d,W[t+1]);
        R1(d,e,a,b,c,W[t+2]);
        R1(c,d,e,a,b,W[t+3]);
        R1(b,c,d,e,a,W[t+4]);
    }

    for (int t = 40; t < 60; t += 5) {
        R2(a,b,c,d,e,W[t]);
        R2(e,a,b,c,d,W[t+1]);
        R2(d,e,a,b,c,W[t+2]);
        R2(c,d,e,a,b,W[t+3]);
        R2(b,c,d,e,a,W[t+4]);
    }

    for (int t = 60; t < 75; t += 5) {
        R3(a,b,c,d,e,W[t]);
        R3(e,a,b,c,d,W[t+1]);
        R3(d,e,a,b,c,W[t+2]);
        R3(c,d,e,a,b,W[t+3]);
        R3(b,c,d,e,a,W[t+4]);
    }
    R3(a,b,c,d,e,W[75]);

    if (__builtin_expect(e != g_reqA76, 1)) return 0;

    W[76] = rotl32(W[73] ^ W[68] ^ W[62] ^ W[60], 1);
    W[77] = rotl32(W[74] ^ W[69] ^ W[63] ^ W[61], 1);
    W[78] = rotl32(W[75] ^ W[70] ^ W[64] ^ W[62], 1);
    W[79] = rotl32(W[76] ^ W[71] ^ W[65] ^ W[63], 1);

    R3(e,a,b,c,d,W[76]);
    R3(d,e,a,b,c,W[77]);
    R3(c,d,e,a,b,W[78]);
    R3(b,c,d,e,a,W[79]);

    return a == g_target[0] && b == g_target[1] && c == g_target[2] && d == g_target[3] && e == g_target[4];
}

__attribute__((export_name("mine_range")))
int32_t mine_range(uint32_t start, uint32_t count) {
    if (count == 0) return -1;
    uint32_t *W = g_W;
    uint8_t digits[12];
    int len = u32_to_digits(start, digits);
    rebuild_schedule(W, digits, len);

    for (uint32_t i = 0; i < count; i++) {
        if (check_schedule(W)) {
            return (int32_t)(start + i);
        }
        if (i + 1 == count) break;

        int pos = len - 1;
        while (pos >= 0) {
            uint8_t d = (uint8_t)(digits[pos] - '0');
            const uint32_t *mask = g_deltas[pos][INC_DELTA_IDX[d]];
            if (d < 9) {
                digits[pos] = (uint8_t)('0' + d + 1);
                for (int k = 0; k < 66; k++) W[10 + k] ^= mask[k];
                break;
            } else {
                digits[pos] = '0';
                for (int k = 0; k < 66; k++) W[10 + k] ^= mask[k];
                pos--;
            }
        }
        if (pos < 0) {
            len = u32_to_digits(start + i + 1, digits);
            rebuild_schedule(W, digits, len);
        }
    }
    return -1;
}
