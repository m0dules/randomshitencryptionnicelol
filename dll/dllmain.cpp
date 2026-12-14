#include "pch.h"
#define LUNA_EXPORTS
#include "LunaEncrypt.h"
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#define ASCII_MIN 32
#define ASCII_RANGE 95
#ifdef _WIN32
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#else
#include <fcntl.h>
#include <unistd.h>
#endif

static int os_random_bytes(uint8_t* buf, size_t len) {
#ifdef _WIN32
    return (BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0) ? 0 : -1;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t total = 0;
    while (total < len) {
        ssize_t n = read(fd, buf + total, len - total);
        if (n <= 0) { close(fd); return -1; }
        total += (size_t)n;
    }
    close(fd);
    return 0;
#endif
}

#define NUM_VARS 16
#define FP_SHIFT 16
#define FP_ONE   (1LL << FP_SHIFT) /* 65536 */

static int generate_random_salt(char salt_out[LUNA_SALT_LEN]) {
    uint8_t raw[LUNA_SALT_LEN];
    if (os_random_bytes(raw, LUNA_SALT_LEN) != 0) {
        return -5;
    }
    for (int i = 0; i < LUNA_SALT_LEN; i++) {
        salt_out[i] = (char)(ASCII_MIN + (raw[i] % ASCII_RANGE));
    }
    LUNA_secure_zero(raw, sizeof(raw));
    return 0;
}


typedef struct {
    int64_t v[NUM_VARS];   /* 16 fixed-point Q16.16 chaotic state variables */
    uint64_t arx[NUM_VARS]; /* 16 parallel 64-bit integer diffusion lanes */
    uint64_t step;
} LunaFixedChaos16;

static uint64_t rotl64(uint64_t x, int r) {
    r &= 63;
    return (r == 0) ? x : ((x << r) | (x >> (64 - r)));
}

static uint64_t isqrt64_ct(uint64_t n) {
    uint64_t root = 0;
    uint64_t bit = 1ULL << 62;
    for (int i = 0; i < 32; i++) {
        uint64_t trial = root + bit;
        uint64_t mask = (uint64_t)(-(int64_t)(n >= trial));
        n -= (trial & mask);
        root = (root >> 1) + (bit & mask);
        bit >>= 2;
    }
    return root;
}

/* Fixed-point Q16.16 sine approximation (Bhaskara / parabolic harmonic) */
static int64_t fp_sin(int64_t x) {
    /* Wrap x into [-32768, 32768] representing [-pi, pi] */
    const int64_t HALF_PERIOD = 32768;
    const int64_t FULL_PERIOD = 65536;
    x %= FULL_PERIOD;
    if (x > HALF_PERIOD)  x -= FULL_PERIOD;
    if (x < -HALF_PERIOD) x += FULL_PERIOD;

    /* Parabolic sine: 4*x*(HALF_PERIOD - |x|) / HALF_PERIOD^2, scaled to Q16.16 */
    int64_t abs_x = (x < 0) ? -x : x;
    int64_t num = 4 * x * (HALF_PERIOD - abs_x);
    int64_t y = (num << FP_SHIFT) / (HALF_PERIOD * HALF_PERIOD);
    /* Second-order precision refinement: 0.225 * (y*|y| - y) */
    int64_t abs_y = (y < 0) ? -y : y;
    int64_t refine = (((y * abs_y) >> FP_SHIFT) - y);
    return y + ((refine * 14746) >> FP_SHIFT);
}

static int64_t fp_cos(int64_t x) {
    return fp_sin(x + 16384); /* + pi/2 */
}

/* Fixed-point Q16.16 atan2(y, x) returning angle in [-32768, 32768] */
static int64_t fp_atan2(int64_t y, int64_t x) {
    if (x == 0 && y == 0) return 0;
    int64_t abs_y = (y < 0) ? -y : y;
    abs_y += 1; /* Prevent zero division */
    int64_t angle;
    if (x >= 0) {
        int64_t r = ((x - abs_y) << FP_SHIFT) / (x + abs_y);
        angle = 8192 - ((8192 * r) >> FP_SHIFT);
    }
    else {
        int64_t r = ((x + abs_y) << FP_SHIFT) / (abs_y - x);
        angle = 24576 - ((8192 * r) >> FP_SHIFT);
    }
    return (y < 0) ? -angle : angle;
}

/* Fixed-point Q16.16 natural log approximation for positive u */
static int64_t fp_log(uint64_t u) {
    if (u == 0) return 0;
    int bit = 63;
    while (bit > 0 && ((u >> bit) & 1ULL) == 0) bit--;
    /* Mantissa normalized to [65536, 131071] */
    uint64_t m = (bit >= FP_SHIFT) ? (u >> (bit - FP_SHIFT)) : (u << (FP_SHIFT - bit));
    int64_t d = (int64_t)m - FP_ONE;
    /* ln(2) in Q16.16 = 45426 */
    return (int64_t)(bit - FP_SHIFT) * 45426LL + d - ((d * d) >> (FP_SHIFT + 1));
}

static void init_luna_fixed16(LunaFixedChaos16* st, const char* key, const char salt[LUNA_SALT_LEN]) {
    size_t klen = strlen(key);

    /* Irrational constants scaled to Q16.16 */
    const int64_t seeds[NUM_VARS] = {
        -471604,  338061,  205887, -178145,
         106039,  -92682,  146543, -173392,
          37828,  -86817,  306001, -164030,
          78778,  -45426,  150902, -113512
    };

    const uint64_t arx_iv[NUM_VARS] = {
        0x243F6A8885A308D3ULL, 0x13198A2E03707344ULL, 0xA4093822299F31D0ULL, 0x082EFA98EC4E6C89ULL,
        0x452821E638D01377ULL, 0xBE5466CF34E90C6CULL, 0xC0AC29B7C97C50DDULL, 0x3F84D5B5B5470917ULL,
        0x9216D5D98979FB1BULL, 0xD1310BA698DFB5ACULL, 0x2FFD72DBD01ADFB7ULL, 0xB8E1AFED6A267E96ULL,
        0xBA7C9045F12C7F99ULL, 0x24A19947B3916CF7ULL, 0x0801F2E2858EFC16ULL, 0x636920D871574E69ULL
    };

    for (int i = 0; i < NUM_VARS; i++) {
        st->v[i] = seeds[i];
        st->arx[i] = arx_iv[i];
    }

    size_t total_len = klen + LUNA_SALT_LEN;
    for (size_t pass = 0; pass < 4; pass++) {
        for (size_t idx = 0; idx < total_len; idx++) {
            uint64_t ch = (idx < klen) ? (uint8_t)key[idx] : (uint8_t)salt[idx - klen];
            uint64_t lane = (idx + pass * 3) % NUM_VARS;

            st->arx[lane] ^= (ch + (pass * 131ULL) + (idx * 17ULL)) * 0x9E3779B97F4A7C15ULL;
            st->arx[lane] = rotl64(st->arx[lane] + st->arx[(lane + 7) % NUM_VARS], 23);

            int64_t byte_angle = (int64_t)((ch * 2437 + (idx + 1) * 106039) & 0xFFFF);
            int64_t mix_pulse = (fp_sin(byte_angle) * fp_cos((int64_t)(st->arx[lane] & 0xFFFF))) >> FP_SHIFT;

            for (int j = 0; j < NUM_VARS; j++) {
                int64_t prev = st->v[(j + NUM_VARS - 1) % NUM_VARS];
                int64_t next = st->v[(j + 1) % NUM_VARS];
                int64_t cross = st->v[(j + 7) % NUM_VARS];

                int64_t abs_prev = (prev < 0) ? -prev : prev;
                uint64_t prod = (uint64_t)((next < 0 ? -next : next) * (cross < 0 ? -cross : cross)) >> FP_SHIFT;

                int64_t term1 = fp_atan2(st->v[j] + mix_pulse, abs_prev + 16384);
                int64_t term2 = fp_log(prod + FP_ONE) * ((st->arx[j] & (1ULL << (pass + 4))) ? 1 : -1);
                int64_t term3 = (fp_sin(byte_angle * (j + 1) + prev) * (int64_t)isqrt64_ct((prod + FP_ONE) << FP_SHIFT)) >> FP_SHIFT;

                int64_t combined = st->v[j] + ((term1 * 3 + term2 * 2 + term3) >> 1);
                st->v[j] = combined % (32LL * FP_ONE);
                st->arx[j] ^= rotl64((uint64_t)st->v[j] * 1099511628211ULL, (j * 5 + 3) & 63);
            }
        }
    }

    st->step = 1;
}

/* Pure Integer Fixed-Point Evaluation of Expanded Monster Equation + 16D Coupling */
static uint64_t step_monster_fixed16(LunaFixedChaos16* st) {
    int idx = (int)(st->step % NUM_VARS);
    int64_t a = st->v[idx] + fp_sin(st->v[(idx + 3) % NUM_VARS]);
    int64_t b = st->v[(idx + 1) % NUM_VARS] + fp_cos(st->v[(idx + 5) % NUM_VARS]);
    int64_t c = st->v[(idx + 2) % NUM_VARS];
    int64_t d = st->v[(idx + 4) % NUM_VARS];
    int64_t e = st->v[(idx + 6) % NUM_VARS];
    int64_t f = st->v[(idx + 8) % NUM_VARS];

    /* Magnitude squared r2 in Q16.16 (clamped safely) */
    uint64_t a2 = (uint64_t)((a * a) >> FP_SHIFT);
    uint64_t b2 = (uint64_t)((b * b) >> FP_SHIFT);
    uint64_t r2 = a2 + b2 + 16;

    /* Nested radical components X and Y from expanded sec^-1(z) */
    int64_t poly = (int64_t)((r2 * r2) >> FP_SHIFT) - (int64_t)a2 + (int64_t)b2;
    uint64_t abs_poly = (poly < 0) ? (uint64_t)(-poly) : (uint64_t)poly;
    uint64_t inner_sq = ((abs_poly >> 8) * (abs_poly >> 8)) + (((a2 >> 6) * (b2 >> 6)) >> 2);
    uint64_t inner_sqrt = isqrt64_ct(inner_sq) << 8;

    int64_t sgn_ab = ((a ^ b) >= 0) ? 1 : -1;
    uint64_t denom = (2 * ((r2 >> 8) * (r2 >> 8))) + 1;

    uint64_t term_x_num = (inner_sqrt > (uint64_t)poly) ? (inner_sqrt - (uint64_t)poly) : ((uint64_t)poly - inner_sqrt);
    uint64_t term_y_num = inner_sqrt + abs_poly;

    int64_t X = ((a << FP_SHIFT) / (int64_t)r2) - sgn_ab * (int64_t)isqrt64_ct((term_x_num << FP_SHIFT) / denom);
    int64_t Y = (int64_t)isqrt64_ct((term_y_num << FP_SHIFT) / denom) - ((b << FP_SHIFT) / (int64_t)r2);

    /* Left-hand side: z^(2/3) * sec^-1(z) */
    int64_t theta = fp_atan2(b, a);
    int64_t r_cbrt = (int64_t)isqrt64_ct(r2 << FP_SHIFT);
    int64_t atan_YX = fp_atan2(Y, X);
    uint64_t xy_mag = (uint64_t)(((X * X) >> FP_SHIFT) + ((Y * Y) >> FP_SHIFT)) + FP_ONE;
    int64_t half_ln = fp_log(xy_mag) >> 1;

    int64_t two_thirds_theta = (2 * theta) / 3;
    int64_t cos_t = fp_cos(two_thirds_theta);
    int64_t sin_t = fp_sin(two_thirds_theta);

    int64_t lhs_real = (r_cbrt * (((cos_t * atan_YX) >> FP_SHIFT) + ((sin_t * half_ln) >> FP_SHIFT))) >> FP_SHIFT;
    int64_t lhs_imag = (r_cbrt * (((sin_t * atan_YX) >> FP_SHIFT) - ((cos_t * half_ln) >> FP_SHIFT))) >> FP_SHIFT;

    /* Right-hand side: |z|^2 * e^(z/3) */
    int64_t rhs_real = ((int64_t)r2 * fp_cos(b / 3 + c)) >> FP_SHIFT;
    int64_t rhs_imag = ((int64_t)r2 * fp_sin(b / 3 + d)) >> FP_SHIFT;

    int64_t diff_real = lhs_real - rhs_real;
    int64_t diff_imag = lhs_imag - rhs_imag;

    /* Mutate all 16 fixed-point variables + 16 ARX 64-bit lanes */
    uint64_t out_entropy = 0;
    for (int i = 0; i < NUM_VARS; i++) {
        int prev_i = (i + NUM_VARS - 1) % NUM_VARS;
        int opp_i = (i + 8) % NUM_VARS;

        int64_t delta = fp_sin(st->v[i] + diff_real + (i * 2731))
            + fp_cos(st->v[prev_i] + diff_imag + e)
            - fp_atan2(st->v[opp_i], ((st->v[i] < 0) ? -st->v[i] : st->v[i]) + f + 16384);

        st->v[i] = (st->v[i] + delta) % (40LL * FP_ONE);

        /* Cross-couple fixed-point residual into 64-bit ARX state */
        st->arx[i] += (uint64_t)(st->v[i] ^ delta) * 0x9E3779B97F4A7C15ULL;
        st->arx[i] = rotl64(st->arx[i] ^ st->arx[opp_i], (i * 7 + 11) & 63);
        st->arx[prev_i] += st->arx[i];

        out_entropy ^= rotl64(st->arx[i], (i * 13 + 5) & 63);
    }

    st->step++;
    out_entropy ^= st->step * 0xBF58476D1CE4E5B9ULL;
    out_entropy ^= out_entropy >> 30;
    out_entropy *= 0xBF58476D1CE4E5B9ULL;
    out_entropy ^= out_entropy >> 27;
    out_entropy *= 0x94D049BB133111EBULL;
    out_entropy ^= out_entropy >> 31;

    return out_entropy;
}

static void inject_ciphertext_feedback(LunaFixedChaos16* st, const char* cipher_chunk, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint8_t)cipher_chunk[i];
        h *= 1099511628211ULL;
    }

    for (int i = 0; i < NUM_VARS; i++) {
        uint64_t mix = rotl64(h, (i * 11 + 3) & 63);
        st->arx[i] ^= mix;
        st->v[i] = (st->v[i] + (int64_t)(mix & 0xFFFF) - 32768) % (40LL * FP_ONE);
    }
}

static void compute_integrity_tag(
    const char* key,
    const char salt[LUNA_SALT_LEN],
    const char* payload,
    size_t payload_len,
    char tag_out[LUNA_TAG_LEN]
) {
    LunaFixedChaos16 mac_state;
    init_luna_fixed16(&mac_state, key, salt);
    for (int i = 0; i < NUM_VARS; i++) {
        mac_state.arx[i] ^= 0xD6E8FEB86659FD93ULL + (uint64_t)i * 0xA5A5A5A5A5A5A5A5ULL;
    }

    for (size_t i = 0; i < payload_len; i++) {
        int lane = (int)(i % NUM_VARS);
        mac_state.arx[lane] ^= ((uint64_t)(uint8_t)payload[i] + (i * 31ULL)) * 1099511628211ULL;
        mac_state.arx[lane] = rotl64(mac_state.arx[lane], 19);
        if ((i & 7) == 7) {
            (void)step_monster_fixed16(&mac_state);
        }
    }

    (void)step_monster_fixed16(&mac_state);
    (void)step_monster_fixed16(&mac_state);

    for (int i = 0; i < LUNA_TAG_LEN; i++) {
        uint64_t r = step_monster_fixed16(&mac_state);
        tag_out[i] = (char)(ASCII_MIN + (r % ASCII_RANGE));
    }
}

static int constant_time_compare(const char* a, const char* b, size_t len) {
    unsigned char diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (unsigned char)a[i] ^ (unsigned char)b[i];
    }
    return (diff == 0);
}


static char shift_printable95(char ch, int shift) {
    if (ch < ASCII_MIN || ch > 126) return ch;
    int offset = (ch - ASCII_MIN + shift) % ASCII_RANGE;
    if (offset < 0) offset += ASCII_RANGE;
    return (char)(ASCII_MIN + offset);
}

static void reverse_chunk(char* buf, size_t len) {
    for (size_t i = 0; i < len / 2; i++) {
        char tmp = buf[i];
        buf[i] = buf[len - 1 - i];
        buf[len - 1 - i] = tmp;
    }
}

static void build_sbox95_ct(uint8_t sbox[ASCII_RANGE], uint8_t inv_sbox[ASCII_RANGE], uint64_t seed) {
    uint64_t keys[ASCII_RANGE];
    uint64_t s = seed ^ 0x9E3779B97F4A7C15ULL;

    for (int i = 0; i < ASCII_RANGE; i++) {
        s ^= s >> 12; s ^= s << 25; s ^= s >> 27;
        keys[i] = (s * 2685821657736338717ULL);
        sbox[i] = (uint8_t)i;
    }

    for (int i = 0; i < ASCII_RANGE; i++) {
        for (int j = 0; j < ASCII_RANGE - 1; j++) {
            uint8_t swap = (uint8_t)(keys[j] > keys[j + 1]);
            uint64_t mask64 = 0ULL - (uint64_t)swap;
            uint8_t mask8 = (uint8_t)(0U - (uint32_t)swap);

            uint64_t diff_k = (keys[j] ^ keys[j + 1]) & mask64;
            keys[j] ^= diff_k;
            keys[j + 1] ^= diff_k;

            uint8_t diff_s = (sbox[j] ^ sbox[j + 1]) & mask8;
            sbox[j] ^= diff_s;
            sbox[j + 1] ^= diff_s;
        }
    }

    for (int i = 0; i < ASCII_RANGE; i++) {
        inv_sbox[i] = 0;
        for (int j = 0; j < ASCII_RANGE; j++) {
            uint8_t eq = (uint8_t)(sbox[j] == (uint8_t)i);
            inv_sbox[i] |= ((uint8_t)j & (uint8_t)(-eq));
        }
    }
    LUNA_secure_zero(keys, sizeof(keys));
}

static void apply_sbox_layer_ct(char* chunk, size_t len, const uint8_t box[ASCII_RANGE]) {
    for (size_t i = 0; i < len; i++) {
        if (chunk[i] >= ASCII_MIN && chunk[i] <= 126) {
            uint8_t target = (uint8_t)(chunk[i] - ASCII_MIN);
            uint8_t out_val = 0;
            for (int k = 0; k < ASCII_RANGE; k++) {
                uint8_t eq = (uint8_t)(target == (uint8_t)k);
                out_val |= box[k] & (uint8_t)(-eq);
            }
            chunk[i] = (char)(ASCII_MIN + out_val);
        }
    }
}


static void apply_stealth_mode24(char* chunk, size_t len, uint32_t mode, uint64_t seed, int decrypt) {
    if (len == 0) return;

    /* Build dynamic non-linear S-Box for this chunk and apply pre-substitution on encrypt */
    uint8_t sbox[ASCII_RANGE], inv_sbox[ASCII_RANGE];
    build_sbox95_ct(sbox, inv_sbox, seed);
    if (!decrypt) {
        apply_sbox_layer_ct(chunk, len, sbox);
    }

    int base_k1 = (int)(seed & 0x3F) + 1;
    int base_k2 = (int)((seed >> 12) & 0x3F) + 3;
    int step_slope = (int)((seed >> 24) & 0x1F) + 5;

    switch (mode) {
    case 0: case 1: case 2: case 3: case 4: case 5: {
        int dir = decrypt ? -1 : 1;
        for (size_t i = 0; i < len; i++) {
            int s = dir * (base_k1 + (int)((i + 1) * (step_slope + mode * 3)));
            chunk[i] = shift_printable95(chunk[i], s);
        }
        break;
    }

    case 6: case 7: case 8: case 9: {
        if (!decrypt) {
            reverse_chunk(chunk, len);
            for (size_t i = 0; i < len; i++) {
                int s = base_k2 + (int)((i * i + i + 1) * (mode + 2));
                chunk[i] = shift_printable95(chunk[i], s);
            }
        }
        else {
            for (size_t i = 0; i < len; i++) {
                int s = base_k2 + (int)((i * i + i + 1) * (mode + 2));
                chunk[i] = shift_printable95(chunk[i], -s);
            }
            reverse_chunk(chunk, len);
        }
        break;
    }

    case 10: case 11: case 12: case 13: {
        int dir = decrypt ? -1 : 1;
        for (size_t i = 0; i < len; i++) {
            int sign = (i % 2 == 0) ? 1 : -1;
            int s = dir * sign * (base_k1 + (int)((i + 1) * (base_k2 + mode)));
            chunk[i] = shift_printable95(chunk[i], s);
        }
        break;
    }

    case 14: case 15: case 16: case 17: {
        for (size_t i = 0; i < len; i++) {
            if (chunk[i] >= ASCII_MIN && chunk[i] <= 126) {
                int offset = (base_k1 + (int)((i + 1) * (step_slope + mode))) % ASCII_RANGE;
                if (!decrypt) {
                    int refl = (ASCII_RANGE - 1) - (chunk[i] - ASCII_MIN);
                    chunk[i] = (char)(ASCII_MIN + (refl + offset) % ASCII_RANGE);
                }
                else {
                    int unshifted = (chunk[i] - ASCII_MIN - offset) % ASCII_RANGE;
                    if (unshifted < 0) unshifted += ASCII_RANGE;
                    chunk[i] = (char)(ASCII_MIN + (ASCII_RANGE - 1) - unshifted);
                }
            }
        }
        break;
    }

    case 18: case 19: case 20: {
        if (!decrypt) {
            for (size_t i = 0; i + 1 < len; i += 2) {
                char t = chunk[i]; chunk[i] = chunk[i + 1]; chunk[i + 1] = t;
            }
            for (size_t i = 0; i < len; i++) {
                int s = base_k2 + (int)((i + 1) * (base_k1 + mode * 5));
                chunk[i] = shift_printable95(chunk[i], s);
            }
        }
        else {
            for (size_t i = 0; i < len; i++) {
                int s = base_k2 + (int)((i + 1) * (base_k1 + mode * 5));
                chunk[i] = shift_printable95(chunk[i], -s);
            }
            for (size_t i = 0; i + 1 < len; i += 2) {
                char t = chunk[i]; chunk[i] = chunk[i + 1]; chunk[i + 1] = t;
            }
        }
        break;
    }

    case 21: case 22: case 23: {
        const int mults[3] = { 3, 7, 11 };
        const int invs[3] = { 32, 68, 26 };
        int idx = mode - 21;
        int a_mul = mults[idx];
        int a_inv = invs[idx];

        for (size_t i = 0; i < len; i++) {
            if (chunk[i] >= ASCII_MIN && chunk[i] <= 126) {
                int b_add = (base_k1 + (int)((i + 1) * step_slope)) % ASCII_RANGE;
                int x = chunk[i] - ASCII_MIN;
                if (!decrypt) {
                    chunk[i] = (char)(ASCII_MIN + (a_mul * x + b_add) % ASCII_RANGE);
                }
                else {
                    int val = (a_inv * (x - b_add)) % ASCII_RANGE;
                    if (val < 0) val += ASCII_RANGE;
                    chunk[i] = (char)(ASCII_MIN + val);
                }
            }
        }
        break;
    }
    }

    /* Apply inverse non-linear S-Box post-substitution on decrypt */
    if (decrypt) {
        apply_sbox_layer_ct(chunk, len, inv_sbox);
    }
}




LUNA_API int LUNA_process_text(
    const char* input,
    const char* key,
    char* output,
    size_t out_size,
    int decrypt
) {
    if (!input || !key || !output || strlen(key) == 0) return -1;

    size_t in_len = strlen(input);
    char salt[LUNA_SALT_LEN];
    char* payload_ptr = NULL;
    size_t payload_len = 0;

    if (!decrypt) {
        /* PKCS#7-style printable padding to the next multiple of LUNA_BLOCK_PAD (32) */
        size_t pad_len = LUNA_BLOCK_PAD - (in_len % LUNA_BLOCK_PAD); /* 1..32 chars */
        payload_len = in_len + pad_len;

        /* Format: [16-char Salt][Padded Encrypted Payload][12-char Auth Tag]['\0'] */
        if (out_size < payload_len + LUNA_SALT_LEN + LUNA_TAG_LEN + 1) return -2;

        if (generate_random_salt(salt) != 0) return -5;
        memcpy(output, salt, LUNA_SALT_LEN);
        memcpy(output + LUNA_SALT_LEN, input, in_len);

        for (size_t p = 0; p < pad_len; p++) {
            output[LUNA_SALT_LEN + in_len + p] = (char)(ASCII_MIN + pad_len);
        }

        payload_ptr = output + LUNA_SALT_LEN;
    }
    else {
        /* Minimum valid ciphertext: 16-byte salt + 32-byte padded block + 12-byte tag = 60 bytes */
        if (in_len < LUNA_OVERHEAD) return -3;
        payload_len = in_len - (LUNA_SALT_LEN + LUNA_TAG_LEN);
        if ((payload_len % LUNA_BLOCK_PAD) != 0) return -3;
        if (out_size < payload_len + 1) return -2;

        memcpy(salt, input, LUNA_SALT_LEN);
        const char* encrypted_payload = input + LUNA_SALT_LEN;
        const char* received_tag = input + LUNA_SALT_LEN + payload_len;

        /* Verify integrity tag BEFORE decrypting (Encrypt-then-MAC) */
        char expected_tag[LUNA_TAG_LEN];
        compute_integrity_tag(key, salt, encrypted_payload, payload_len, expected_tag);
        if (!constant_time_compare(received_tag, expected_tag, LUNA_TAG_LEN)) {
            output[0] = '\0';
            return -4; /* TAMPER DETECTED! */
        }

        memcpy(output, encrypted_payload, payload_len);
        output[payload_len] = '\0';
        payload_ptr = output;
    }

    LunaFixedChaos16 state;
    init_luna_fixed16(&state, key, salt);

    size_t pos = 0;
    while (pos < payload_len) {
        uint64_t rng_val = step_monster_fixed16(&state);
        uint32_t selector = (uint32_t)(rng_val % 24);

        size_t chunk_len = (size_t)((rng_val >> 16) % 9) + 3;
        if (pos + chunk_len > payload_len) {
            chunk_len = payload_len - pos;
        }

        if (!decrypt) {
            apply_stealth_mode24(&payload_ptr[pos], chunk_len, selector, rng_val, 0);
            inject_ciphertext_feedback(&state, &payload_ptr[pos], chunk_len);
        }
        else {
            char cipher_copy[32];
            memcpy(cipher_copy, &payload_ptr[pos], chunk_len);

            apply_stealth_mode24(&payload_ptr[pos], chunk_len, selector, rng_val, 1);
            inject_ciphertext_feedback(&state, cipher_copy, chunk_len);
        }

        pos += chunk_len;
    }

    if (!decrypt) {
        char tag[LUNA_TAG_LEN];
        compute_integrity_tag(key, salt, payload_ptr, payload_len, tag);
        memcpy(output + LUNA_SALT_LEN + payload_len, tag, LUNA_TAG_LEN);
        output[LUNA_SALT_LEN + payload_len + LUNA_TAG_LEN] = '\0';
    }
    else {
        /* Validate and strip PKCS#7-style printable padding */
        size_t pad_len = (size_t)((uint8_t)output[payload_len - 1] - ASCII_MIN);
        if (pad_len == 0 || pad_len > LUNA_BLOCK_PAD || pad_len > payload_len) {
            output[0] = '\0';
            return -4;
        }
        for (size_t p = 0; p < pad_len; p++) {
            if ((size_t)((uint8_t)output[payload_len - 1 - p] - ASCII_MIN) != pad_len) {
                output[0] = '\0';
                return -4;
            }
        }
        output[payload_len - pad_len] = '\0';
    }

    return 0;
}

LUNA_API int LUNA_audit_modes(
    const char* key,
    uint32_t* modes_out,
    size_t steps
) {
    if (!key || !modes_out || strlen(key) == 0) return -1;
    const char fixed_salt[LUNA_SALT_LEN] = {
        'L','U','N','A','_','S','A','L','T','_','2','0','2','6','!','#'
    };
    LunaFixedChaos16 state;
    init_luna_fixed16(&state, key, fixed_salt);
    for (size_t i = 0; i < steps; i++) {
        uint64_t r = step_monster_fixed16(&state);
        modes_out[i] = (uint32_t)(r % 24);
    }
    return 0;
}



static void build_sbox256_ct(uint8_t sbox[256], uint8_t inv_sbox[256], uint64_t seed) {
    uint64_t keys[256];
    uint64_t s = seed ^ 0x9E3779B97F4A7C15ULL;

    for (int i = 0; i < 256; i++) {
        s ^= s >> 12; s ^= s << 25; s ^= s >> 27;
        keys[i] = (s * 2685821657736338717ULL);
        sbox[i] = (uint8_t)i;
    }

    for (int i = 0; i < 256; i++) {
        for (int j = 0; j < 255; j++) {
            uint8_t swap = (uint8_t)(keys[j] > keys[j + 1]);
            uint64_t mask64 = 0ULL - (uint64_t)swap;
            uint8_t mask8 = (uint8_t)(0U - (uint32_t)swap);

            uint64_t diff_k = (keys[j] ^ keys[j + 1]) & mask64;
            keys[j] ^= diff_k;
            keys[j + 1] ^= diff_k;

            uint8_t diff_s = (sbox[j] ^ sbox[j + 1]) & mask8;
            sbox[j] ^= diff_s;
            sbox[j + 1] ^= diff_s;
        }
    }

    for (int i = 0; i < 256; i++) {
        inv_sbox[i] = 0;
        for (int j = 0; j < 256; j++) {
            uint8_t eq = (uint8_t)(sbox[j] == (uint8_t)i);
            inv_sbox[i] |= ((uint8_t)j & (uint8_t)(-eq));
        }
    }
    LUNA_secure_zero(keys, sizeof(keys));
}

static uint8_t sbox256_lookup_ct(const uint8_t box[256], uint8_t idx) {
    uint8_t out = 0;
    for (int k = 0; k < 256; k++) {
        uint8_t eq = (uint8_t)(idx == (uint8_t)k);
        out |= box[k] & (uint8_t)(-eq);
    }
    return out;
}

static void apply_binary_mode24(uint8_t* chunk, size_t len, uint32_t mode, uint64_t seed, int decrypt) {
    if (len == 0) return;

    uint8_t sbox[256], inv_sbox[256];
    build_sbox256_ct(sbox, inv_sbox, seed);
    if (!decrypt) {
        for (size_t i = 0; i < len; i++) chunk[i] = sbox256_lookup_ct(sbox, chunk[i]);
    }

    uint8_t k1 = (uint8_t)((seed & 0xFF) | 1);
    uint8_t k2 = (uint8_t)(((seed >> 12) & 0xFF) | 1);
    uint8_t slope = (uint8_t)(((seed >> 24) & 0x7F) | 1);

    switch (mode) {
        /* Modes 0-5: Running-Key Addition + XOR Stream */
    case 0: case 1: case 2: case 3: case 4: case 5: {
        for (size_t i = 0; i < len; i++) {
            uint8_t ks = (uint8_t)(k1 + (i + 1) * (slope + mode * 7));
            uint8_t xm = (uint8_t)((seed >> ((i * 5) % 48)) ^ (mode * 37));
            if (!decrypt) {
                chunk[i] = (uint8_t)((chunk[i] + ks) ^ xm);
            }
            else {
                chunk[i] = (uint8_t)((chunk[i] ^ xm) - ks);
            }
        }
        break;
    }

          /* Modes 6-9: Chunk Byte Reversal + Quadratic Mask */
    case 6: case 7: case 8: case 9: {
        if (!decrypt) {
            for (size_t i = 0; i < len / 2; i++) {
                uint8_t t = chunk[i]; chunk[i] = chunk[len - 1 - i]; chunk[len - 1 - i] = t;
            }
            for (size_t i = 0; i < len; i++) {
                chunk[i] = (uint8_t)(chunk[i] + k2 + (i * i + i + 1) * (mode + 3));
            }
        }
        else {
            for (size_t i = 0; i < len; i++) {
                chunk[i] = (uint8_t)(chunk[i] - (k2 + (i * i + i + 1) * (mode + 3)));
            }
            for (size_t i = 0; i < len / 2; i++) {
                uint8_t t = chunk[i]; chunk[i] = chunk[len - 1 - i]; chunk[len - 1 - i] = t;
            }
        }
        break;
    }

          /* Modes 10-13: Bitwise Rotation + Alternating Add/Sub */
    case 10: case 11: case 12: case 13: {
        int rot = (int)((mode + k1) % 7) + 1;
        for (size_t i = 0; i < len; i++) {
            uint8_t delta = (uint8_t)(k1 + (i + 1) * (k2 + mode));
            if (!decrypt) {
                uint8_t v = (i % 2 == 0) ? (uint8_t)(chunk[i] + delta) : (uint8_t)(chunk[i] - delta);
                chunk[i] = (uint8_t)((v << rot) | (v >> (8 - rot)));
            }
            else {
                uint8_t v = (uint8_t)((chunk[i] >> rot) | (chunk[i] << (8 - rot)));
                chunk[i] = (i % 2 == 0) ? (uint8_t)(v - delta) : (uint8_t)(v + delta);
            }
        }
        break;
    }

           /* Modes 14-17: Bitwise NOT Reflection + Running Offset */
    case 14: case 15: case 16: case 17: {
        for (size_t i = 0; i < len; i++) {
            uint8_t off = (uint8_t)(k1 + (i + 1) * (slope + mode));
            if (!decrypt) {
                chunk[i] = (uint8_t)((~chunk[i]) + off);
            }
            else {
                chunk[i] = (uint8_t)(~(chunk[i] - off));
            }
        }
        break;
    }

           /* Modes 18-20: Adjacent Byte Swap + Keystream XOR */
    case 18: case 19: case 20: {
        if (!decrypt) {
            for (size_t i = 0; i + 1 < len; i += 2) {
                uint8_t t = chunk[i]; chunk[i] = chunk[i + 1]; chunk[i + 1] = t;
            }
            for (size_t i = 0; i < len; i++) {
                chunk[i] ^= (uint8_t)(k2 + (i + 1) * (k1 + mode * 11));
            }
        }
        else {
            for (size_t i = 0; i < len; i++) {
                chunk[i] ^= (uint8_t)(k2 + (i + 1) * (k1 + mode * 11));
            }
            for (size_t i = 0; i + 1 < len; i += 2) {
                uint8_t t = chunk[i]; chunk[i] = chunk[i + 1]; chunk[i + 1] = t;
            }
        }
        break;
    }

           /* Modes 21-23: Affine Cipher over Z_256 (Odd multipliers 3, 5, 7) */
    case 21: case 22: case 23: {
        const uint8_t mults[3] = { 3, 5, 7 };
        const uint8_t invs[3] = { 171, 205, 183 }; /* Modular inverses mod 256 */
        int idx = mode - 21;
        uint8_t a_mul = mults[idx];
        uint8_t a_inv = invs[idx];

        for (size_t i = 0; i < len; i++) {
            uint8_t b_add = (uint8_t)(k1 + (i + 1) * slope);
            if (!decrypt) {
                chunk[i] = (uint8_t)(a_mul * chunk[i] + b_add);
            }
            else {
                chunk[i] = (uint8_t)(a_inv * (chunk[i] - b_add));
            }
        }
        break;
    }
    }

    if (decrypt) {
        for (size_t i = 0; i < len; i++) chunk[i] = inv_sbox[chunk[i]];
    }
}

static void run_cipher_pass(
    LunaFixedChaos16* state,
    uint8_t* buf,
    size_t len,
    int reverse_dir,
    int decrypt
) {
    size_t pos = 0;
    while (pos < len) {
        uint64_t rng_val = step_monster_fixed16(state);
        uint32_t selector = (uint32_t)(rng_val % 24);

        size_t chunk_len = (size_t)((rng_val >> 16) % 9) + 3;
        if (pos + chunk_len > len) {
            chunk_len = len - pos;
        }

        size_t idx = reverse_dir ? (len - pos - chunk_len) : pos;

        if (!decrypt) {
            apply_binary_mode24(&buf[idx], chunk_len, selector, rng_val, 0);
            inject_ciphertext_feedback(state, (const char*)&buf[idx], chunk_len);
        }
        else {
            uint8_t cipher_copy[32];
            memcpy(cipher_copy, &buf[idx], chunk_len);
            apply_binary_mode24(&buf[idx], chunk_len, selector, rng_val, 1);
            inject_ciphertext_feedback(state, (const char*)cipher_copy, chunk_len);
            LUNA_secure_zero(cipher_copy, sizeof(cipher_copy));
        }
        pos += chunk_len;
    }
}

LUNA_API int LUNA_process_bytes(
    const uint8_t* input,
    size_t in_len,
    const char* key,
    uint8_t* output,
    size_t out_capacity,
    size_t* out_len,
    int decrypt
) {
    if (!input || !key || !output || !out_len || strlen(key) == 0) return -1;

    char salt[LUNA_SALT_LEN];
    uint8_t* payload_ptr = NULL;
    size_t payload_len = 0;

    if (!decrypt) {
        size_t pad_len = LUNA_BLOCK_PAD - (in_len % LUNA_BLOCK_PAD);
        payload_len = in_len + pad_len;
        size_t total_out = LUNA_SALT_LEN + payload_len + LUNA_TAG_LEN;
        if (out_capacity < total_out) return -2;

        if (generate_random_salt(salt) != 0) return -5;
        memcpy(output, salt, LUNA_SALT_LEN);
        memcpy(output + LUNA_SALT_LEN, input, in_len);
        memset(output + LUNA_SALT_LEN + in_len, (uint8_t)pad_len, pad_len);

        payload_ptr = output + LUNA_SALT_LEN;
        *out_len = total_out;
    }
    else {
        if (in_len < LUNA_OVERHEAD) return -3;
        payload_len = in_len - (LUNA_SALT_LEN + LUNA_TAG_LEN);
        if ((payload_len % LUNA_BLOCK_PAD) != 0) return -3;
        if (out_capacity < payload_len) return -2;

        memcpy(salt, input, LUNA_SALT_LEN);
        const uint8_t* enc_payload = input + LUNA_SALT_LEN;
        const char* received_tag = (const char*)(input + LUNA_SALT_LEN + payload_len);

        char expected_tag[LUNA_TAG_LEN];
        compute_integrity_tag(key, salt, (const char*)enc_payload, payload_len, expected_tag);
        if (!constant_time_compare(received_tag, expected_tag, LUNA_TAG_LEN)) {
            LUNA_secure_zero(salt, sizeof(salt));
            *out_len = 0;
            return -4;
        } // i am embarassed to write such horrid code.

        memcpy(output, enc_payload, payload_len);
        payload_ptr = output;
    }

    LunaFixedChaos16 state1, state2;
    init_luna_fixed16(&state1, key, salt);
    init_luna_fixed16(&state2, key, salt);
    for (int i = 0; i < NUM_VARS; i++) {
        state2.arx[i] ^= 0x50415353325F444FULL + (uint64_t)i * 0x9E3779B97F4A7C15ULL;
    }

    if (!decrypt) {
        run_cipher_pass(&state1, payload_ptr, payload_len, 0, 0); /* Pass 1: Forward */
        run_cipher_pass(&state2, payload_ptr, payload_len, 1, 0); /* Pass 2: Backward */

        char tag[LUNA_TAG_LEN];
        compute_integrity_tag(key, salt, (const char*)payload_ptr, payload_len, tag);
        memcpy(output + LUNA_SALT_LEN + payload_len, tag, LUNA_TAG_LEN);
        LUNA_secure_zero(tag, sizeof(tag));
    }
    else {
        run_cipher_pass(&state2, payload_ptr, payload_len, 1, 1); /* Undo Pass 2: Backward */
        run_cipher_pass(&state1, payload_ptr, payload_len, 0, 1); /* Undo Pass 1: Forward */

        uint8_t pad_len = output[payload_len - 1];
        if (pad_len == 0 || pad_len > LUNA_BLOCK_PAD || pad_len > payload_len) {
            LUNA_secure_zero(&state1, sizeof(state1));
            LUNA_secure_zero(&state2, sizeof(state2));
            LUNA_secure_zero(salt, sizeof(salt));
            *out_len = 0;
            return -4;
        }
        for (size_t p = 0; p < pad_len; p++) {
            if (output[payload_len - 1 - p] != pad_len) {
                LUNA_secure_zero(&state1, sizeof(state1));
                LUNA_secure_zero(&state2, sizeof(state2));
                LUNA_secure_zero(salt, sizeof(salt));
                *out_len = 0;
                return -4;
            }
        }
        *out_len = payload_len - pad_len;
    }

    LUNA_secure_zero(&state1, sizeof(state1));
    LUNA_secure_zero(&state2, sizeof(state2));
    LUNA_secure_zero(salt, sizeof(salt));
    return 0;
}


 LUNA_API int LUNA_derive_key(
     const char* password,
     const uint8_t* salt,
     size_t salt_len,
     uint32_t iterations,
     char* out_key,
     size_t out_key_len
 ) {
     if (!password || !out_key || strlen(password) == 0 || out_key_len == 0) return -1;
     if (iterations == 0) iterations = 1;

     char init_salt[LUNA_SALT_LEN];
     for (int i = 0; i < LUNA_SALT_LEN; i++) {
         init_salt[i] = (salt && salt_len > 0)
             ? (char)(ASCII_MIN + (salt[i % salt_len] % ASCII_RANGE))
             : (char)(ASCII_MIN + ((i * 19 + 7) % ASCII_RANGE));
     }

     LunaFixedChaos16 kdf_state;
     init_luna_fixed16(&kdf_state, password, init_salt);

     /* Absorb full salt buffer into all 16 ARX lanes */
     if (salt && salt_len > 0) {
         for (size_t i = 0; i < salt_len; i++) {
             int lane = (int)(i % NUM_VARS);
             kdf_state.arx[lane] ^= ((uint64_t)salt[i] + (i * 131ULL)) * 1099511628211ULL;
             (void)step_monster_fixed16(&kdf_state);
         }
     }

     /* Key-stretching work loop */
     for (uint32_t iter = 0; iter < iterations; iter++) {
         uint64_t r = step_monster_fixed16(&kdf_state);
         int lane = (int)(iter % NUM_VARS);
         kdf_state.arx[lane] ^= rotl64(r + iter, (int)(iter % 61) + 1);
     }

     /* Squeeze printable derived key characters */
     for (size_t i = 0; i < out_key_len; i++) {
         uint64_t r = step_monster_fixed16(&kdf_state);
         out_key[i] = (char)(ASCII_MIN + (r % ASCII_RANGE));
     }
     out_key[out_key_len] = '\0';

     return 0;
 }


 static void compute_aead_tag(
     const char* key,
     const char salt[LUNA_SALT_LEN],
     const uint8_t* ad,
     size_t ad_len,
     const uint8_t* payload,
     size_t payload_len,
     char tag_out[LUNA_TAG_LEN]
 ) {
     LunaFixedChaos16 mac_state;
     init_luna_fixed16(&mac_state, key, salt);
     for (int i = 0; i < NUM_VARS; i++) {
         mac_state.arx[i] ^= 0xA24BAED4963EE407ULL + (uint64_t)i * 0x517CC1B727220A95ULL;
     }

     /* 1. Absorb Associated Data (unencrypted metadata) */
     if (ad && ad_len > 0) {
         for (size_t i = 0; i < ad_len; i++) {
             int lane = (int)(i % NUM_VARS);
             mac_state.arx[lane] ^= ((uint64_t)ad[i] + (i * 29ULL)) * 1099511628211ULL;
             (void)step_monster_fixed16(&mac_state);
         }
     }
     mac_state.arx[0] ^= (uint64_t)ad_len * 0xBF58476D1CE4E5B9ULL;
     (void)step_monster_fixed16(&mac_state);

     /* 2. Absorb Encrypted Payload */
     for (size_t i = 0; i < payload_len; i++) {
         int lane = (int)(i % NUM_VARS);
         mac_state.arx[lane] ^= ((uint64_t)payload[i] + (i * 31ULL)) * 1099511628211ULL;
         (void)step_monster_fixed16(&mac_state);
     }
     mac_state.arx[1] ^= (uint64_t)payload_len * 0x94D049BB133111EBULL;

     /* 3. Final squeeze rounds */
     (void)step_monster_fixed16(&mac_state);
     (void)step_monster_fixed16(&mac_state);

     for (int i = 0; i < LUNA_TAG_LEN; i++) {
         uint64_t r = step_monster_fixed16(&mac_state);
         tag_out[i] = (char)(ASCII_MIN + (r % ASCII_RANGE));
     }
 }

 LUNA_API int LUNA_process_aead(
     const uint8_t* input,
     size_t in_len,
     const uint8_t* ad,
     size_t ad_len,
     const char* key,
     uint8_t* output,
     size_t out_capacity,
     size_t* out_len,
     int decrypt
 ) {
     if (!input || !key || !output || !out_len || strlen(key) == 0) return -1;

     char salt[LUNA_SALT_LEN];
     uint8_t* payload_ptr = NULL;
     size_t payload_len = 0;

     if (!decrypt) {
         size_t pad_len = LUNA_BLOCK_PAD - (in_len % LUNA_BLOCK_PAD);
         payload_len = in_len + pad_len;
         size_t total_out = LUNA_SALT_LEN + payload_len + LUNA_TAG_LEN;
         if (out_capacity < total_out) return -2;

         if (generate_random_salt(salt) != 0) return -5;
         memcpy(output, salt, LUNA_SALT_LEN);
         memcpy(output + LUNA_SALT_LEN, input, in_len);
         memset(output + LUNA_SALT_LEN + in_len, (uint8_t)pad_len, pad_len);

         payload_ptr = output + LUNA_SALT_LEN;
         *out_len = total_out;
     }
     else {
         if (in_len < LUNA_OVERHEAD) return -3;
         payload_len = in_len - (LUNA_SALT_LEN + LUNA_TAG_LEN);
         if ((payload_len % LUNA_BLOCK_PAD) != 0) return -3;
         if (out_capacity < payload_len) return -2;

         memcpy(salt, input, LUNA_SALT_LEN);
         const uint8_t* enc_payload = input + LUNA_SALT_LEN;
         const char* received_tag = (const char*)(input + LUNA_SALT_LEN + payload_len);

         char expected_tag[LUNA_TAG_LEN];
         compute_aead_tag(key, salt, ad, ad_len, enc_payload, payload_len, expected_tag);
         if (!constant_time_compare(received_tag, expected_tag, LUNA_TAG_LEN)) {
             *out_len = 0;
             return -4; /* TAMPER DETECTED in ciphertext OR associated data! */
         }

         memcpy(output, enc_payload, payload_len);
         payload_ptr = output;
     }

     LunaFixedChaos16 state;
     init_luna_fixed16(&state, key, salt);

     size_t pos = 0;
     while (pos < payload_len) {
         uint64_t rng_val = step_monster_fixed16(&state);
         uint32_t selector = (uint32_t)(rng_val % 24);

         size_t chunk_len = (size_t)((rng_val >> 16) % 9) + 3;
         if (pos + chunk_len > payload_len) {
             chunk_len = payload_len - pos;
         }

         if (!decrypt) {
             apply_binary_mode24(&payload_ptr[pos], chunk_len, selector, rng_val, 0);
             inject_ciphertext_feedback(&state, (const char*)&payload_ptr[pos], chunk_len);
         }
         else {
             uint8_t cipher_copy[32];
             memcpy(cipher_copy, &payload_ptr[pos], chunk_len);

             apply_binary_mode24(&payload_ptr[pos], chunk_len, selector, rng_val, 1);
             inject_ciphertext_feedback(&state, (const char*)cipher_copy, chunk_len);
         }

         pos += chunk_len;
     }

     if (!decrypt) {
         char tag[LUNA_TAG_LEN];
         compute_aead_tag(key, salt, ad, ad_len, payload_ptr, payload_len, tag);
         memcpy(output + LUNA_SALT_LEN + payload_len, tag, LUNA_TAG_LEN);
     }
     else {
         uint8_t pad_len = output[payload_len - 1];
         if (pad_len == 0 || pad_len > LUNA_BLOCK_PAD || pad_len > payload_len) {
             *out_len = 0;
             return -4;
         }
         for (size_t p = 0; p < pad_len; p++) {
             if (output[payload_len - 1 - p] != pad_len) {
                 *out_len = 0;
                 return -4;
             }
         }
         *out_len = payload_len - pad_len;
     }

     return 0;
 }


 struct LunaStreamCtx {
     LunaFixedChaos16 cipher_state;
     LunaFixedChaos16 mac_state;
     uint8_t          carry_buf[LUNA_BLOCK_PAD];
     size_t           carry_len;
     uint64_t         total_payload_bytes;
     int              decrypt;
     int              initialized;
 };

 LUNA_API LunaStreamCtx* LUNA_stream_create(void) {
     return (LunaStreamCtx*)calloc(1, sizeof(LunaStreamCtx));
 }

 LUNA_API void LUNA_stream_destroy(LunaStreamCtx* ctx) {
     if (ctx) {
         /* Wipe sensitive key states from RAM before freeing */
         volatile uint8_t* p = (volatile uint8_t*)ctx;
         for (size_t i = 0; i < sizeof(LunaStreamCtx); i++) p[i] = 0;
         free(ctx);
     }
 }

 /* Internal helper: processes one full 32-byte aligned block in stream mode */
 static void stream_process_block32(LunaStreamCtx* ctx, uint8_t block[LUNA_BLOCK_PAD]) {
     if (!ctx->decrypt) {
         size_t pos = 0;
         while (pos < LUNA_BLOCK_PAD) {
             uint64_t rng_val = step_monster_fixed16(&ctx->cipher_state);
             uint32_t selector = (uint32_t)(rng_val % 24);
             size_t chunk_len = (size_t)((rng_val >> 16) % 9) + 3;
             if (pos + chunk_len > LUNA_BLOCK_PAD) chunk_len = LUNA_BLOCK_PAD - pos;

             apply_binary_mode24(&block[pos], chunk_len, selector, rng_val, 0);
             inject_ciphertext_feedback(&ctx->cipher_state, (const char*)&block[pos], chunk_len);
             pos += chunk_len;
         }
         /* Absorb encrypted block into running MAC sponge */
         for (size_t i = 0; i < LUNA_BLOCK_PAD; i++) {
             int lane = (int)(i % NUM_VARS);
             ctx->mac_state.arx[lane] ^= ((uint64_t)block[i] + ((ctx->total_payload_bytes + i) * 31ULL)) * 1099511628211ULL;
             (void)step_monster_fixed16(&ctx->mac_state);
         }
     }
     else {
         /* Absorb encrypted block into running MAC sponge BEFORE decrypting */
         for (size_t i = 0; i < LUNA_BLOCK_PAD; i++) {
             int lane = (int)(i % NUM_VARS);
             ctx->mac_state.arx[lane] ^= ((uint64_t)block[i] + ((ctx->total_payload_bytes + i) * 31ULL)) * 1099511628211ULL;
             (void)step_monster_fixed16(&ctx->mac_state);
         }
         size_t pos = 0;
         while (pos < LUNA_BLOCK_PAD) {
             uint64_t rng_val = step_monster_fixed16(&ctx->cipher_state);
             uint32_t selector = (uint32_t)(rng_val % 24);
             size_t chunk_len = (size_t)((rng_val >> 16) % 9) + 3;
             if (pos + chunk_len > LUNA_BLOCK_PAD) chunk_len = LUNA_BLOCK_PAD - pos;

             uint8_t cipher_copy[32];
             memcpy(cipher_copy, &block[pos], chunk_len);

             apply_binary_mode24(&block[pos], chunk_len, selector, rng_val, 1);
             inject_ciphertext_feedback(&ctx->cipher_state, (const char*)cipher_copy, chunk_len);
             pos += chunk_len;
         }
     }
     ctx->total_payload_bytes += LUNA_BLOCK_PAD;
 }

 LUNA_API int LUNA_stream_init(
     LunaStreamCtx* ctx,
     const char* key,
     const uint8_t* ad,
     size_t ad_len,
     uint8_t* salt_io,
     int decrypt
 ) {
     if (!ctx || !key || !salt_io || strlen(key) == 0) return -1;

     char salt[LUNA_SALT_LEN];
     if (!decrypt) {
         if (generate_random_salt(salt) != 0) return -5;
         memcpy(salt_io, salt, LUNA_SALT_LEN);
     }
     else {
         memcpy(salt, salt_io, LUNA_SALT_LEN);
     }

     init_luna_fixed16(&ctx->cipher_state, key, salt);
     init_luna_fixed16(&ctx->mac_state, key, salt);
     for (int i = 0; i < NUM_VARS; i++) {
         ctx->mac_state.arx[i] ^= 0xA24BAED4963EE407ULL + (uint64_t)i * 0x517CC1B727220A95ULL;
     }

     if (ad && ad_len > 0) {
         for (size_t i = 0; i < ad_len; i++) {
             int lane = (int)(i % NUM_VARS);
             ctx->mac_state.arx[lane] ^= ((uint64_t)ad[i] + (i * 29ULL)) * 1099511628211ULL;
             (void)step_monster_fixed16(&ctx->mac_state);
         }
     }
     ctx->mac_state.arx[0] ^= (uint64_t)ad_len * 0xBF58476D1CE4E5B9ULL;
     (void)step_monster_fixed16(&ctx->mac_state);

     ctx->carry_len = 0;
     ctx->total_payload_bytes = 0;
     ctx->decrypt = decrypt ? 1 : 0;
     ctx->initialized = 1;
     return 0;
 }

 LUNA_API int LUNA_stream_update(
     LunaStreamCtx* ctx,
     const uint8_t* in_buf,
     size_t in_len,
     uint8_t* out_buf,
     size_t out_capacity,
     size_t* out_written
 ) {
     if (!ctx || !ctx->initialized || !out_written) return -1;
     *out_written = 0;
     if (in_len == 0 || !in_buf) return 0;

     /* On decrypt, always hold back the final 32 bytes in carry_buf so LUNA_stream_final can unpad */
     size_t total_avail = ctx->carry_len + in_len;
     size_t bytes_to_emit = 0;

     if (!ctx->decrypt) {
         bytes_to_emit = (total_avail / LUNA_BLOCK_PAD) * LUNA_BLOCK_PAD;
     }
     else {
         if (total_avail > LUNA_BLOCK_PAD) {
             size_t blocks = (total_avail - 1) / LUNA_BLOCK_PAD;
             bytes_to_emit = blocks * LUNA_BLOCK_PAD;
         }
     }

     if (out_capacity < bytes_to_emit) return -2;

     size_t in_offset = 0;
     size_t out_offset = 0;

     while (out_offset < bytes_to_emit) {
         uint8_t block[LUNA_BLOCK_PAD];
         size_t need = LUNA_BLOCK_PAD - ctx->carry_len;

         if (ctx->carry_len > 0) {
             memcpy(block, ctx->carry_buf, ctx->carry_len);
             ctx->carry_len = 0;
         }
         memcpy(block + (LUNA_BLOCK_PAD - need), in_buf + in_offset, need);
         in_offset += need;

         stream_process_block32(ctx, block);
         memcpy(out_buf + out_offset, block, LUNA_BLOCK_PAD);
         out_offset += LUNA_BLOCK_PAD;
     }

     size_t rem = in_len - in_offset;
     if (rem > 0) {
         memcpy(ctx->carry_buf + ctx->carry_len, in_buf + in_offset, rem);
         ctx->carry_len += rem;
     }

     *out_written = out_offset;
     return 0;
 }

 LUNA_API int LUNA_stream_final(
     LunaStreamCtx* ctx,
     const uint8_t* tag_in,
     uint8_t* out_buf,
     size_t out_capacity,
     size_t* out_written
 ) {
     if (!ctx || !ctx->initialized || !out_buf || !out_written) return -1;
     *out_written = 0;

     if (!ctx->decrypt) {
         if (out_capacity < LUNA_BLOCK_PAD + LUNA_TAG_LEN) return -2;

         uint8_t pad_len = (uint8_t)(LUNA_BLOCK_PAD - ctx->carry_len); /* 1..32 */
         uint8_t final_block[LUNA_BLOCK_PAD];
         if (ctx->carry_len > 0) memcpy(final_block, ctx->carry_buf, ctx->carry_len);
         memset(final_block + ctx->carry_len, pad_len, pad_len);

         stream_process_block32(ctx, final_block);

         /* Finalize MAC tag */
         ctx->mac_state.arx[1] ^= ctx->total_payload_bytes * 0x94D049BB133111EBULL;
         (void)step_monster_fixed16(&ctx->mac_state);
         (void)step_monster_fixed16(&ctx->mac_state);

         char tag[LUNA_TAG_LEN];
         for (int i = 0; i < LUNA_TAG_LEN; i++) {
             uint64_t r = step_monster_fixed16(&ctx->mac_state);
             tag[i] = (char)(ASCII_MIN + (r % ASCII_RANGE));
         }

         memcpy(out_buf, final_block, LUNA_BLOCK_PAD);
         memcpy(out_buf + LUNA_BLOCK_PAD, tag, LUNA_TAG_LEN);
         *out_written = LUNA_BLOCK_PAD + LUNA_TAG_LEN;
     }
     else {
         if (!tag_in || ctx->carry_len != LUNA_BLOCK_PAD) return -3;
         if (out_capacity < LUNA_BLOCK_PAD) return -2;

         uint8_t final_block[LUNA_BLOCK_PAD];
         memcpy(final_block, ctx->carry_buf, LUNA_BLOCK_PAD);
         stream_process_block32(ctx, final_block);

         ctx->mac_state.arx[1] ^= ctx->total_payload_bytes * 0x94D049BB133111EBULL;
         (void)step_monster_fixed16(&ctx->mac_state);
         (void)step_monster_fixed16(&ctx->mac_state);

         char expected_tag[LUNA_TAG_LEN];
         for (int i = 0; i < LUNA_TAG_LEN; i++) {
             uint64_t r = step_monster_fixed16(&ctx->mac_state);
             expected_tag[i] = (char)(ASCII_MIN + (r % ASCII_RANGE));
         }

         if (!constant_time_compare((const char*)tag_in, expected_tag, LUNA_TAG_LEN)) {
             ctx->initialized = 0;
             return -4; /* TAMPER DETECTED! */
         }

         uint8_t pad_len = final_block[LUNA_BLOCK_PAD - 1];
         if (pad_len == 0 || pad_len > LUNA_BLOCK_PAD) {
             ctx->initialized = 0;
             return -4;
         }
         for (size_t p = 0; p < pad_len; p++) {
             if (final_block[LUNA_BLOCK_PAD - 1 - p] != pad_len) {
                 ctx->initialized = 0;
                 return -4;
             }
         }

         size_t unpadded = LUNA_BLOCK_PAD - pad_len;
         if (unpadded > 0) memcpy(out_buf, final_block, unpadded);
         *out_written = unpadded;
     }

     ctx->initialized = 0;
     return 0;
 }

 LUNA_API void LUNA_secure_zero(void* ptr, size_t len) {
     if (!ptr || len == 0) return;
#ifdef _WIN32
     SecureZeroMemory(ptr, len);
#else
     volatile uint8_t* p = (volatile uint8_t*)ptr;
     while (len--) *p++ = 0;
#endif
 }


 LUNA_API int LUNA_hash(
     const uint8_t* input,
     size_t in_len,
     uint8_t* digest_out,
     size_t out_len,
     char* hex_out
 ) {
     if ((!input && in_len > 0) || (!digest_out && !hex_out) || out_len == 0) return -1;

     const char hash_salt[LUNA_SALT_LEN] = {
         'L','U','N','A','_','H','A','S','H','_','X','O','F','_','v','7'
     };
     LunaFixedChaos16 st;
     init_luna_fixed16(&st, "LUNA_SPONGE_DOMAIN_HASH", hash_salt);

     /* Absorb input bytes into all 16 lanes */
     for (size_t i = 0; i < in_len; i++) {
         int lane = (int)(i % NUM_VARS);
         st.arx[lane] ^= ((uint64_t)input[i] + (i * 37ULL) + 1ULL) * 1099511628211ULL;
         st.arx[lane] = rotl64(st.arx[lane], (int)((i + lane) % 61) + 1);
         if ((i & 3) == 3) {
             (void)step_monster_fixed16(&st);
         }
     }

     /* Domain padding + total bit-length absorption (prevents length-extension) */
     st.arx[0] ^= 0x8000000000000001ULL;
     st.arx[1] ^= (uint64_t)in_len * 0xBF58476D1CE4E5B9ULL;
     (void)step_monster_fixed16(&st);
     (void)step_monster_fixed16(&st);
     (void)step_monster_fixed16(&st);

     const char hex_chars[] = "0123456789abcdef";
     for (size_t i = 0; i < out_len; i++) {
         uint64_t r = step_monster_fixed16(&st);
         uint8_t b = (uint8_t)((r ^ (r >> 32)) & 0xFF);
         if (digest_out) digest_out[i] = b;
         if (hex_out) {
             hex_out[i * 2] = hex_chars[(b >> 4) & 0x0F];
             hex_out[i * 2 + 1] = hex_chars[b & 0x0F];
         }
     }
     if (hex_out) hex_out[out_len * 2] = '\0';

     LUNA_secure_zero(&st, sizeof(st));
     return 0;
 }

 LUNA_API int LUNA_ratchet_key(
     const char* current_key,
     char* next_key_out,
     char* message_key_out,
     size_t key_len
 ) {
     if (!current_key || !next_key_out || !message_key_out || strlen(current_key) == 0 || key_len < 16) {
         return -1;
     }

     const char ratchet_salt[LUNA_SALT_LEN] = {
         'R','A','T','C','H','E','T','_','F','W','D','_','S','E','C','!'
     };
     LunaFixedChaos16 st;
     init_luna_fixed16(&st, current_key, ratchet_salt);

     /* One-way nonlinear compression rounds */
     for (int r = 0; r < 16; r++) {
         uint64_t mix = step_monster_fixed16(&st);
         st.arx[r] ^= rotl64(mix, (r * 7 + 3) & 63);
     }

     /* Squeeze single-use Message Key (domain tag 0x01) */
     st.arx[0] ^= 0x0101010101010101ULL;
     for (size_t i = 0; i < key_len; i++) {
         uint64_t r = step_monster_fixed16(&st);
         message_key_out[i] = (char)(ASCII_MIN + (r % ASCII_RANGE));
     }
     message_key_out[key_len] = '\0';

     /* Squeeze Next Chain Key (domain tag 0x02) */
     st.arx[0] ^= 0x0303030303030303ULL;
     for (size_t i = 0; i < key_len; i++) {
         uint64_t r = step_monster_fixed16(&st);
         next_key_out[i] = (char)(ASCII_MIN + (r % ASCII_RANGE));
     }
     next_key_out[key_len] = '\0';

     LUNA_secure_zero(&st, sizeof(st));
     return 0;
 }

#define MULTI_FEK_LEN  48
#define MULTI_SLOT_LEN (LUNA_SALT_LEN + 64 + LUNA_TAG_LEN) /* 100 bytes */

 LUNA_API int LUNA_encrypt_multi(
     const uint8_t* input,
     size_t in_len,
     const char* const* recipient_keys,
     size_t num_recipients,
     uint8_t* output,
     size_t out_capacity,
     size_t* out_len
 ) {
     if (!input || !recipient_keys || !output || !out_len || num_recipients == 0 || num_recipients > 256) {
         return -1;
     }

     size_t header_len = 6 + (num_recipients * MULTI_SLOT_LEN);
     size_t max_needed = header_len + in_len + LUNA_OVERHEAD;
     if (out_capacity < max_needed) return -2;

     /* 1. Generate a one-time random 48-char File Encryption Key (FEK) */
     uint8_t raw_fek[MULTI_FEK_LEN];
     char fek_str[MULTI_FEK_LEN + 1];
     if (os_random_bytes(raw_fek, MULTI_FEK_LEN) != 0) return -5;
     for (int i = 0; i < MULTI_FEK_LEN; i++) {
         fek_str[i] = (char)(ASCII_MIN + (raw_fek[i] % ASCII_RANGE));
     }
     fek_str[MULTI_FEK_LEN] = '\0';

     /* 2. Write header magic & recipient count */
     memcpy(output, "LNQ7", 4);
     output[4] = (uint8_t)((num_recipients >> 8) & 0xFF);
     output[5] = (uint8_t)(num_recipients & 0xFF);

     /* 3. Wrap FEK individually for each recipient */
     for (size_t r = 0; r < num_recipients; r++) {
         if (!recipient_keys[r] || strlen(recipient_keys[r]) == 0) {
             LUNA_secure_zero(fek_str, sizeof(fek_str));
             return -1;
         }
         size_t slot_written = 0;
         int st = LUNA_process_bytes(
             (const uint8_t*)fek_str, MULTI_FEK_LEN,
             recipient_keys[r],
             output + 6 + (r * MULTI_SLOT_LEN), MULTI_SLOT_LEN,
             &slot_written, 0
         );
         if (st != 0 || slot_written != MULTI_SLOT_LEN) {
             LUNA_secure_zero(fek_str, sizeof(fek_str));
             return st;
         }
     }

     /* 4. Encrypt actual payload once using the FEK (authenticating header as AEAD AD!) */
     size_t body_written = 0;
     int body_st = LUNA_process_aead(
         input, in_len,
         output, header_len, /* Header bound into payload MAC! */
         fek_str,
         output + header_len, out_capacity - header_len,
         &body_written, 0
     );

     LUNA_secure_zero(fek_str, sizeof(fek_str));
     LUNA_secure_zero(raw_fek, sizeof(raw_fek));

     if (body_st != 0) return body_st;
     *out_len = header_len + body_written;
     return 0;
 }

 LUNA_API int LUNA_decrypt_multi(
     const uint8_t* input,
     size_t in_len,
     const char* recipient_key,
     uint8_t* output,
     size_t out_capacity,
     size_t* out_len
 ) {
     if (!input || !recipient_key || !output || !out_len || in_len < 6 + MULTI_SLOT_LEN + LUNA_OVERHEAD) {
         return -1;
     }
     if (memcmp(input, "LNQ7", 4) != 0) return -3;

     size_t num_recipients = ((size_t)input[4] << 8) | (size_t)input[5];
     size_t header_len = 6 + (num_recipients * MULTI_SLOT_LEN);
     if (num_recipients == 0 || in_len < header_len + LUNA_OVERHEAD) return -3;

     /* Try unwrapping each slot until one passes its 12-byte MAC check */
     char fek_str[MULTI_FEK_LEN + 1];
     int unlocked = 0;

     for (size_t r = 0; r < num_recipients; r++) {
         uint8_t unwrapped[MULTI_SLOT_LEN];
         size_t unwrapped_len = 0;
         int st = LUNA_process_bytes(
             input + 6 + (r * MULTI_SLOT_LEN), MULTI_SLOT_LEN,
             recipient_key,
             unwrapped, sizeof(unwrapped),
             &unwrapped_len, 1
         );
         if (st == 0 && unwrapped_len == MULTI_FEK_LEN) {
             memcpy(fek_str, unwrapped, MULTI_FEK_LEN);
             fek_str[MULTI_FEK_LEN] = '\0';
             LUNA_secure_zero(unwrapped, sizeof(unwrapped));
             unlocked = 1;
             break;
         }
         LUNA_secure_zero(unwrapped, sizeof(unwrapped));
     }

     if (!unlocked) return -4; /* Key matched none of the recipient slots */

     int body_st = LUNA_process_aead(
         input + header_len, in_len - header_len,
         input, header_len,
         fek_str,
         output, out_capacity,
         out_len, 1
     );

     LUNA_secure_zero(fek_str, sizeof(fek_str));
     return body_st;
 }


 static uint8_t gf256_mul(uint8_t a, uint8_t b) {
     uint8_t p = 0;
     for (int i = 0; i < 8; i++) {
         if (b & 1) p ^= a;
         uint8_t hi = a & 0x80;
         a <<= 1;
         if (hi) a ^= 0x1B; /* x^8 + x^4 + x^3 + x + 1 */
         b >>= 1;
     }
     return p;
 } // id rather be hunted by fucking interpol than write more header file code.

 static uint8_t gf256_inv(uint8_t a) {
     if (a == 0) return 0;
     /* Fermat's Little Theorem in GF(256): a^-1 = a^254 */
     uint8_t res = 1;
     uint8_t base = a;
     uint8_t exp = 254;
     while (exp > 0) {
         if (exp & 1) res = gf256_mul(res, base);
         base = gf256_mul(base, base);
         exp >>= 1;
     }
     return res;
 }

 LUNA_API int LUNA_split_key(
     const uint8_t* secret,
     size_t secret_len,
     uint8_t threshold,
     uint8_t total_shares,
     uint8_t** shares_out,
     size_t share_capacity
 ) {
     if (!secret || !shares_out || secret_len == 0 || threshold < 2 || threshold > total_shares || total_shares > 16) {
         return -1;
     }
     if (share_capacity < secret_len + 2) return -2;

     uint8_t coeffs[16];
     for (uint8_t s = 0; s < total_shares; s++) {
         if (!shares_out[s]) return -1;
         shares_out[s][0] = (uint8_t)(s + 1);
         shares_out[s][1] = threshold;
     }

     for (size_t byte_idx = 0; byte_idx < secret_len; byte_idx++) {
         coeffs[0] = secret[byte_idx];
         if (os_random_bytes(&coeffs[1], (size_t)(threshold - 1)) != 0) {
             LUNA_secure_zero(coeffs, sizeof(coeffs));
             return -5;
         }

         for (uint8_t s = 0; s < total_shares; s++) {
             uint8_t x = shares_out[s][0];
             uint8_t y = 0;
             for (int d = (int)threshold - 1; d >= 0; d--) {
                 y = gf256_mul(y, x) ^ coeffs[d];
             }
             shares_out[s][2 + byte_idx] = y;
         }
     }

     LUNA_secure_zero(coeffs, sizeof(coeffs));
     return 0;
 }

 LUNA_API int LUNA_combine_key(
     const uint8_t* const* shares_in,
     size_t num_shares,
     size_t secret_len,
     uint8_t* secret_out
 ) {
     if (!shares_in || !secret_out || num_shares < 2 || num_shares > 16 || secret_len == 0) {
         return -1;
     }

     uint8_t k = shares_in[0][1];
     if (num_shares < k) return -3; /* Not enough shares to meet threshold K */

     /* Check for duplicate X-coordinates */
     for (size_t i = 0; i < k; i++) {
         if (shares_in[i][0] == 0) return -1;
         for (size_t j = i + 1; j < k; j++) {
             if (shares_in[i][0] == shares_in[j][0]) return -1;
         }
     }

     /* Lagrange interpolation at x = 0 over GF(256) */
     for (size_t byte_idx = 0; byte_idx < secret_len; byte_idx++) {
         uint8_t acc = 0;
         for (size_t i = 0; i < k; i++) {
             uint8_t xi = shares_in[i][0];
             uint8_t yi = shares_in[i][2 + byte_idx];
             uint8_t num = 1;
             uint8_t den = 1;

             for (size_t j = 0; j < k; j++) {
                 if (i == j) continue;
                 uint8_t xj = shares_in[j][0];
                 num = gf256_mul(num, xj);        /* 0 ^ xj == xj in GF(2^8) */
                 den = gf256_mul(den, xi ^ xj);   /* xi - xj == xi ^ xj in GF(2^8) */
             }

             uint8_t basis = gf256_mul(num, gf256_inv(den));
             acc ^= gf256_mul(yi, basis);
         }
         secret_out[byte_idx] = acc;
     }

     return 0;
 }

 LUNA_API int LUNA_derive_key_memhard(
     const char* password,
     const uint8_t* salt,
     size_t salt_len,
     uint32_t memory_kb,
     uint32_t passes,
     char* out_key,
     size_t out_key_len
 ) {
     if (!password || !out_key || strlen(password) == 0 || out_key_len == 0) return -1;
     if (memory_kb < 64) memory_kb = 64;       /* Minimum 64 KB */
     if (memory_kb > 262144) memory_kb = 262144; /* Cap at 256 MB */
     if (passes == 0) passes = 1;

     size_t num_words = ((size_t)memory_kb * 1024) / sizeof(uint64_t);
     uint64_t* mem = (uint64_t*)malloc(num_words * sizeof(uint64_t));
     if (!mem) return -5;

     char init_salt[LUNA_SALT_LEN];
     for (int i = 0; i < LUNA_SALT_LEN; i++) {
         init_salt[i] = (salt && salt_len > 0)
             ? (char)(ASCII_MIN + (salt[i % salt_len] % ASCII_RANGE))
             : (char)(ASCII_MIN + ((i * 23 + 11) % ASCII_RANGE));
     }

     LunaFixedChaos16 st;
     init_luna_fixed16(&st, password, init_salt);

     if (salt && salt_len > 0) {
         for (size_t i = 0; i < salt_len; i++) {
             int lane = (int)(i % NUM_VARS);
             st.arx[lane] ^= ((uint64_t)salt[i] + (i * 131ULL)) * 1099511628211ULL;
             (void)step_monster_fixed16(&st);
         }
     }

     /* Phase 1: Fill entire RAM scratchpad sequentially */
     for (size_t i = 0; i < num_words; i++) {
         if ((i & 7) == 0) {
             mem[i] = step_monster_fixed16(&st);
         }
         else {
             uint64_t prev = mem[i - 1];
             mem[i] = rotl64(prev ^ st.arx[i % NUM_VARS], (int)((prev ^ i) & 63)) + (i * 0x9E3779B97F4A7C15ULL);
         }
     }

     /* Phase 2: Data-dependent random memory jumps across the scratchpad */
     uint64_t cursor = step_monster_fixed16(&st);
     for (uint32_t p = 0; p < passes; p++) {
         for (size_t step = 0; step < num_words; step += 4) {
             size_t rand_idx = (size_t)(cursor % num_words);
             uint64_t fetched = mem[rand_idx];

             int lane = (int)(step % NUM_VARS);
             st.arx[lane] ^= fetched;
             uint64_t chaos = step_monster_fixed16(&st);

             mem[rand_idx] = rotl64(fetched + chaos, (int)(fetched & 63)) ^ cursor;
             cursor = chaos ^ mem[(rand_idx + 17) % num_words];
         }
     }

     /* Phase 3: Squeeze final derived key & wipe scratchpad */
     for (size_t i = 0; i < out_key_len; i++) {
         uint64_t r = step_monster_fixed16(&st) ^ mem[(cursor + i) % num_words];
         out_key[i] = (char)(ASCII_MIN + (r % ASCII_RANGE));
     }
     out_key[out_key_len] = '\0';

     LUNA_secure_zero(mem, num_words * sizeof(uint64_t));
     free(mem);
     LUNA_secure_zero(&st, sizeof(st));
     return 0;
 }

 LUNA_API int32_t LUNA_totp_generate(
     const char* secret_key,
     uint64_t unix_timestamp,
     int digits
 ) {
     if (!secret_key || strlen(secret_key) == 0 || digits < 6 || digits > 8) return -1;
     if (unix_timestamp == 0) {
         unix_timestamp = (uint64_t)time(NULL);
     }

     uint64_t time_step = unix_timestamp / 30ULL;
     const char totp_salt[LUNA_SALT_LEN] = {
         'L','U','N','A','_','T','O','T','P','_','2','F','A','_','3','0'
     };

     LunaFixedChaos16 st;
     init_luna_fixed16(&st, secret_key, totp_salt);

     /* Absorb 64-bit big-endian time counter */
     for (int b = 0; b < 8; b++) {
         uint8_t byte_val = (uint8_t)((time_step >> ((7 - b) * 8)) & 0xFF);
         st.arx[b] ^= ((uint64_t)byte_val + (b * 41ULL)) * 1099511628211ULL;
         (void)step_monster_fixed16(&st);
     }

     (void)step_monster_fixed16(&st);
     uint64_t raw = step_monster_fixed16(&st);
     uint32_t code31 = (uint32_t)(raw & 0x7FFFFFFFULL);

     uint32_t mod = 1000000U;
     if (digits == 7) mod = 10000000U;
     if (digits == 8) mod = 100000000U;

     LUNA_secure_zero(&st, sizeof(st));
     return (int32_t)(code31 % mod);
 }

 LUNA_API int LUNA_totp_verify(
     const char* secret_key,
     uint64_t unix_timestamp,
     int32_t code,
     int digits,
     int window_steps
 ) {
     if (!secret_key || strlen(secret_key) == 0 || digits < 6 || digits > 8 || window_steps < 0 || window_steps > 10) {
         return -1;
     }
     if (unix_timestamp == 0) {
         unix_timestamp = (uint64_t)time(NULL);
     }

     int match = 0;
     for (int offset = -window_steps; offset <= window_steps; offset++) {
         int64_t adj_time = (int64_t)unix_timestamp + ((int64_t)offset * 30LL);
         if (adj_time < 0) continue;
         int32_t expected = LUNA_totp_generate(secret_key, (uint64_t)adj_time, digits);
         if (expected >= 0 && expected == code) {
             match = 1;
         }
     }
     return match;
 }

 static int fpe_char_to_val(char ch, int alnum_mode) {
     if (ch >= '0' && ch <= '9') return ch - '0';
     if (alnum_mode) {
         if (ch >= 'A' && ch <= 'Z') return 10 + (ch - 'A');
         if (ch >= 'a' && ch <= 'z') return 10 + (ch - 'a'); /* Normalize lowercase to uppercase */
     }
     return -1;
 }

 static char fpe_val_to_char(int val, int alnum_mode) {
     if (val >= 0 && val <= 9) return (char)('0' + val);
     if (alnum_mode && val >= 10 && val < 36) return (char)('A' + (val - 10));
     return '?';
 }

 LUNA_API int LUNA_fpe_process(
     const char* input,
     const char* key,
     char* output,
     size_t out_size,
     int alnum_mode,
     int decrypt
 ) {
     if (!input || !key || !output || strlen(key) == 0) return -1;
     size_t len = strlen(input);
     if (len < 2 || len > 256) return -3;
     if (out_size < len + 1) return -2;

     int radix = alnum_mode ? 36 : 10;
     int vals[256];
     for (size_t i = 0; i < len; i++) {
         vals[i] = fpe_char_to_val(input[i], alnum_mode);
         if (vals[i] < 0) return -1; /* Character outside allowed format set */
     }

     const char fpe_salt[LUNA_SALT_LEN] = {
         'L','U','N','A','_','F','P','E','_','R','A','D','I','X','!','#'
     };
     LunaFixedChaos16 base_st;
     init_luna_fixed16(&base_st, key, fpe_salt);
     base_st.arx[0] ^= (uint64_t)len * 0x9E3779B97F4A7C15ULL + (uint64_t)radix;

     /* Precompute 12 Feistel round keys */
     uint64_t round_keys[12];
     for (int r = 0; r < 12; r++) {
         round_keys[r] = step_monster_fixed16(&base_st);
     }

     size_t left_len = len / 2;
     size_t right_len = len - left_len;

     /* 12-Round Unbalanced Feistel Network over Z_radix */
     for (int round = 0; round < 12; round++) {
         int r_idx = decrypt ? (11 - round) : round;
         uint64_t rk = round_keys[r_idx];

         if (!decrypt) {
             /* Compute round function F(Right, rk) */
             LunaFixedChaos16 f_st = base_st;
             f_st.arx[1] ^= rk;
             for (size_t j = 0; j < right_len; j++) {
                 f_st.arx[j % NUM_VARS] ^= ((uint64_t)vals[left_len + j] + (j * 17ULL) + 1ULL) * 1099511628211ULL;
             }
             (void)step_monster_fixed16(&f_st);

             int new_vals[256];
             /* New Left = Old Right */
             for (size_t j = 0; j < right_len; j++) new_vals[j] = vals[left_len + j];
             /* New Right = (Old Left + F(Right)) mod radix */
             for (size_t j = 0; j < left_len; j++) {
                 int shift = (int)(step_monster_fixed16(&f_st) % (uint64_t)radix);
                 new_vals[right_len + j] = (vals[j] + shift) % radix;
             }
             memcpy(vals, new_vals, len * sizeof(int));
         }
         else {
             /* Inverse Feistel round: Old Right is currently sitting in vals[0..right_len-1] */
             LunaFixedChaos16 f_st = base_st;
             f_st.arx[1] ^= rk;
             for (size_t j = 0; j < right_len; j++) {
                 f_st.arx[j % NUM_VARS] ^= ((uint64_t)vals[j] + (j * 17ULL) + 1ULL) * 1099511628211ULL;
             }
             (void)step_monster_fixed16(&f_st);

             int old_vals[256];
             /* Old Left = (Current Right - F(Old Right)) mod radix */
             for (size_t j = 0; j < left_len; j++) {
                 int shift = (int)(step_monster_fixed16(&f_st) % (uint64_t)radix);
                 int diff = (vals[right_len + j] - shift) % radix;
                 if (diff < 0) diff += radix;
                 old_vals[j] = diff;
             }
             /* Old Right = Current Left */
             for (size_t j = 0; j < right_len; j++) old_vals[left_len + j] = vals[j];
             memcpy(vals, old_vals, len * sizeof(int));
         }
     }

     for (size_t i = 0; i < len; i++) {
         output[i] = fpe_val_to_char(vals[i], alnum_mode);
     }
     output[len] = '\0';

     LUNA_secure_zero(&base_st, sizeof(base_st));
     LUNA_secure_zero(round_keys, sizeof(round_keys));
     return 0;
 }

 LUNA_API int LUNA_prove_key(
     const char* secret_key,
     const uint8_t* challenge,
     size_t challenge_len,
     const char* context,
     uint8_t proof_out[32]
 ) {
     if (!secret_key || !challenge || !proof_out || strlen(secret_key) == 0 || challenge_len == 0) {
         return -1;
     }

     const char zk_salt[LUNA_SALT_LEN] = {
         'L','U','N','A','_','Z','K','_','P','R','O','O','F','_','v','8'
     };
     LunaFixedChaos16 st;
     init_luna_fixed16(&st, secret_key, zk_salt);

     /* Absorb optional context string (e.g., "server-login-v1") */
     if (context && strlen(context) > 0) {
         size_t clen = strlen(context);
         for (size_t i = 0; i < clen; i++) {
             st.arx[i % NUM_VARS] ^= ((uint64_t)(uint8_t)context[i] + (i * 19ULL)) * 1099511628211ULL;
             (void)step_monster_fixed16(&st);
         }
     }

     /* Absorb server random challenge nonce */
     for (size_t i = 0; i < challenge_len; i++) {
         st.arx[i % NUM_VARS] ^= ((uint64_t)challenge[i] + (i * 53ULL)) * 1099511628211ULL;
         (void)step_monster_fixed16(&st);
     }

     (void)step_monster_fixed16(&st);
     (void)step_monster_fixed16(&st);

     for (int i = 0; i < 32; i++) {
         uint64_t r = step_monster_fixed16(&st);
         proof_out[i] = (uint8_t)((r ^ (r >> 32)) & 0xFF);
     }

     LUNA_secure_zero(&st, sizeof(st));
     return 0;
 }

 LUNA_API int LUNA_verify_key_proof(
     const char* secret_key,
     const uint8_t* challenge,
     size_t challenge_len,
     const char* context,
     const uint8_t proof_in[32]
 ) {
     if (!secret_key || !challenge || !proof_in || strlen(secret_key) == 0 || challenge_len == 0) {
         return -1;
     }

     uint8_t expected[32];
     if (LUNA_prove_key(secret_key, challenge, challenge_len, context, expected) != 0) {
         return -1;
     }

     int ok = constant_time_compare((const char*)expected, (const char*)proof_in, 32);
     LUNA_secure_zero(expected, sizeof(expected));
     return ok;
 }

 static const char* const LUNA_MNEMONIC_WORDS[2048] = {
     "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
     "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
     "acoustic", "acquire", "across", "act", "action", "actor", "actress", "actual",
     "adapt", "add", "addict", "address", "adjust", "admit", "adult", "advance",
     "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
     "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album",
     "alcohol", "alert", "alien", "all", "alley", "allow", "almost", "alone",
     "alpha", "already", "also", "alter", "always", "amateur", "amazing", "among",
     "amount", "amused", "analyst", "anchor", "ancient", "anger", "angle", "angry",
     "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique",
     "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april",
     "arch", "arctic", "area", "arena", "argue", "arm", "armed", "armor",
     "army", "around", "arrange", "arrest", "arrive", "arrow", "art", "artefact",
     "artist", "artwork", "ask", "aspect", "assault", "asset", "assist", "assume",
     "asthma", "athlete", "atom", "attack", "attend", "attitude", "attract", "auction",
     "audit", "august", "aunt", "author", "auto", "autumn", "average", "avocado",
     "avoid", "awake", "aware", "away", "awesome", "awful", "awkward", "axis",
     "baby", "bachelor", "bacon", "badge", "bag", "balance", "balcony", "ball",
     "bamboo", "banana", "banner", "bar", "barely", "bargain", "barrel", "base",
     "basic", "basket", "battle", "beach", "bean", "beauty", "because", "become",
     "beef", "before", "begin", "behave", "behind", "believe", "below", "belt",
     "bench", "benefit", "best", "betray", "better", "between", "beyond", "bicycle",
     "bid", "bike", "bind", "biology", "bird", "birth", "bitter", "black",
     "blade", "blame", "blanket", "blast", "bleak", "bless", "blind", "blood",
     "blossom", "blouse", "blue", "blur", "blush", "board", "boat", "body",
     "boil", "bomb", "bone", "bonus", "book", "boost", "border", "boring",
     "borrow", "boss", "bottom", "bounce", "box", "boy", "bracket", "brain",
     "brand", "brass", "brave", "bread", "breeze", "brick", "bridge", "brief",
     "bright", "bring", "brisk", "broccoli", "broken", "bronze", "broom", "brother",
     "brown", "brush", "bubble", "buddy", "budget", "buffalo", "build", "bulb",
     "bulk", "bullet", "bundle", "bunker", "burden", "burger", "burst", "bus",
     "business", "busy", "butter", "buyer", "buzz", "cabbage", "cabin", "cable",
     "cactus", "cage", "cake", "call", "calm", "camera", "camp", "can",
     "canal", "cancel", "candy", "cannon", "canoe", "canvas", "canyon", "capable",
     "capital", "captain", "car", "carbon", "card", "cargo", "carpet", "carry",
     "cart", "case", "cash", "casino", "castle", "casual", "cat", "catalog",
     "catch", "category", "cattle", "caught", "cause", "caution", "cave", "ceiling",
     "celery", "cement", "census", "century", "cereal", "certain", "chair", "chalk",
     "champion", "change", "chaos", "chapter", "charge", "chase", "chat", "cheap",
     "check", "cheese", "chef", "cherry", "chest", "chicken", "chief", "child",
     "chimney", "choice", "choose", "chronic", "chuckle", "chunk", "churn", "cigar",
     "cinnamon", "circle", "citizen", "city", "civil", "claim", "clap", "clarify",
     "claw", "clay", "clean", "clerk", "clever", "click", "client", "cliff",
     "climb", "clinic", "clip", "clock", "clog", "close", "cloth", "cloud",
     "clown", "club", "clump", "cluster", "clutch", "coach", "coast", "coconut",
     "code", "coffee", "coil", "coin", "collect", "color", "column", "combine",
     "come", "comfort", "comic", "common", "company", "concert", "conduct", "confirm",
     "congress", "connect", "consider", "control", "convince", "cook", "cool", "copper",
     "copy", "coral", "core", "corn", "correct", "cost", "cotton", "couch",
     "country", "couple", "course", "cousin", "cover", "coyote", "crack", "cradle",
     "craft", "cram", "crane", "crash", "crater", "crawl", "crazy", "cream",
     "credit", "creek", "crew", "cricket", "crime", "crisp", "critic", "crop",
     "cross", "crouch", "crowd", "crucial", "cruel", "cruise", "crumble", "crunch",
     "crush", "cry", "crystal", "cube", "culture", "cup", "cupboard", "curious",
     "current", "curtain", "curve", "cushion", "custom", "cute", "cycle", "dad",
     "damage", "damp", "dance", "danger", "daring", "dash", "daughter", "dawn",
     "day", "deal", "debate", "debris", "decade", "december", "decide", "decline",
     "decorate", "decrease", "deer", "defense", "define", "defy", "degree", "delay",
     "deliver", "demand", "demise", "denial", "dentist", "deny", "depart", "depend",
     "deposit", "depth", "deputy", "derive", "describe", "desert", "design", "desk",
     "despair", "destroy", "detail", "detect", "develop", "device", "devote", "diagram",
     "dial", "diamond", "diary", "dice", "diesel", "diet", "differ", "digital",
     "dignity", "dilemma", "dinner", "dinosaur", "direct", "dirt", "disagree", "discover",
     "disease", "dish", "dismiss", "disorder", "display", "distance", "divert", "divide",
     "divorce", "dizzy", "doctor", "document", "dog", "doll", "dolphin", "domain",
     "donate", "donkey", "donor", "door", "dose", "double", "dove", "draft",
     "dragon", "drama", "drastic", "draw", "dream", "dress", "drift", "drill",
     "drink", "drip", "drive", "drop", "drum", "dry", "duck", "dumb",
     "dune", "during", "dust", "dutch", "duty", "dwarf", "dynamic", "eager",
     "eagle", "early", "earn", "earth", "easily", "east", "easy", "echo",
     "ecology", "economy", "edge", "edit", "educate", "effort", "egg", "eight",
     "either", "elbow", "elder", "electric", "elegant", "element", "elephant", "elevator",
     "elite", "else", "embark", "embody", "embrace", "emerge", "emotion", "employ",
     "empower", "empty", "enable", "enact", "end", "endless", "endorse", "enemy",
     "energy", "enforce", "engage", "engine", "enhance", "enjoy", "enlist", "enough",
     "enrich", "enroll", "ensure", "enter", "entire", "entry", "envelope", "episode",
     "equal", "equip", "era", "erase", "erode", "erosion", "error", "erupt",
     "escape", "essay", "essence", "estate", "eternal", "ethics", "evidence", "evil",
     "evoke", "evolve", "exact", "example", "excess", "exchange", "excite", "exclude",
     "excuse", "execute", "exercise", "exhaust", "exhibit", "exile", "exist", "exit",
     "exotic", "expand", "expect", "expire", "explain", "expose", "express", "extend",
     "extra", "eye", "eyebrow", "fabric", "face", "faculty", "fade", "faint",
     "faith", "fall", "false", "fame", "family", "famous", "fan", "fancy",
     "fantasy", "farm", "fashion", "fat", "fatal", "father", "fatigue", "fault",
     "favorite", "feature", "february", "federal", "fee", "feed", "feel", "female",
     "fence", "festival", "fetch", "fever", "few", "fiber", "fiction", "field",
     "figure", "file", "film", "filter", "final", "find", "fine", "finger",
     "finish", "fire", "firm", "first", "fiscal", "fish", "fit", "fitness",
     "fix", "flag", "flame", "flash", "flat", "flavor", "flee", "flight",
     "flip", "float", "flock", "floor", "flower", "fluid", "flush", "fly",
     "foam", "focus", "fog", "foil", "fold", "follow", "food", "foot",
     "force", "forest", "forget", "fork", "fortune", "forum", "forward", "fossil",
     "foster", "found", "fox", "fragile", "frame", "frequent", "fresh", "friend",
     "fringe", "frog", "front", "frost", "frown", "frozen", "fruit", "fuel",
     "fun", "funny", "furnace", "fury", "future", "gadget", "gain", "galaxy",
     "gallery", "game", "gap", "garage", "garbage", "garden", "garlic", "garment",
     "gas", "gasp", "gate", "gather", "gauge", "gaze", "general", "genius",
     "genre", "gentle", "genuine", "gesture", "ghost", "giant", "gift", "giggle",
     "ginger", "giraffe", "girl", "give", "glad", "glance", "glare", "glass",
     "glide", "glimpse", "globe", "gloom", "glory", "glove", "glow", "glue",
     "goat", "goddess", "gold", "good", "goose", "gorilla", "gospel", "gossip",
     "govern", "gown", "grab", "grace", "grain", "grant", "grape", "grass",
     "gravity", "great", "green", "grid", "grief", "grit", "grocery", "group",
     "grow", "grunt", "guard", "guess", "guide", "guilt", "guitar", "gun",
     "gym", "habit", "hair", "half", "hammer", "hamster", "hand", "happy",
     "harbor", "hard", "harsh", "harvest", "hat", "have", "hawk", "hazard",
     "head", "health", "heart", "heavy", "hedgehog", "height", "hello", "helmet",
     "help", "hen", "hero", "hidden", "high", "hill", "hint", "hip",
     "hire", "history", "hobby", "hockey", "hold", "hole", "holiday", "hollow",
     "home", "honey", "hood", "hope", "horn", "horror", "horse", "hospital",
     "host", "hotel", "hour", "hover", "hub", "huge", "human", "humble",
     "humor", "hundred", "hungry", "hunt", "hurdle", "hurry", "hurt", "husband",
     "hybrid", "ice", "icon", "idea", "identify", "idle", "ignore", "ill",
     "illegal", "illness", "image", "imitate", "immense", "immune", "impact", "impose",
     "improve", "impulse", "inch", "include", "income", "increase", "index", "indicate",
     "indoor", "industry", "infant", "inflict", "inform", "inhale", "inherit", "initial",
     "inject", "injury", "inmate", "inner", "innocent", "input", "inquiry", "insane",
     "insect", "inside", "inspire", "install", "intact", "interest", "into", "invest",
     "invite", "involve", "iron", "island", "isolate", "issue", "item", "ivory",
     "jacket", "jaguar", "jar", "jazz", "jealous", "jeans", "jelly", "jewel",
     "job", "join", "joke", "journey", "joy", "judge", "juice", "jump",
     "jungle", "junior", "junk", "just", "kangaroo", "keen", "keep", "ketchup",
     "key", "kick", "kid", "kidney", "kind", "kingdom", "kiss", "kit",
     "kitchen", "kite", "kitten", "kiwi", "knee", "knife", "knock", "know",
     "lab", "label", "labor", "ladder", "lady", "lake", "lamp", "language",
     "laptop", "large", "later", "latin", "laugh", "laundry", "lava", "law",
     "lawn", "lawsuit", "layer", "lazy", "leader", "leaf", "learn", "leave",
     "lecture", "left", "leg", "legal", "legend", "leisure", "lemon", "lend",
     "length", "lens", "leopard", "lesson", "letter", "level", "liar", "liberty",
     "library", "license", "life", "lift", "light", "like", "limb", "limit",
     "link", "lion", "liquid", "list", "little", "live", "lizard", "load",
     "loan", "lobster", "local", "lock", "logic", "lonely", "long", "loop",
     "lottery", "loud", "lounge", "love", "loyal", "lucky", "luggage", "lumber",
     "lunar", "lunch", "luxury", "lyrics", "machine", "mad", "magic", "magnet",
     "maid", "mail", "main", "major", "make", "mammal", "man", "manage",
     "mandate", "mango", "mansion", "manual", "maple", "marble", "march", "margin",
     "marine", "market", "marriage", "mask", "mass", "master", "match", "material",
     "math", "matrix", "matter", "maximum", "maze", "meadow", "mean", "measure",
     "meat", "mechanic", "medal", "media", "melody", "melt", "member", "memory",
     "mention", "menu", "mercy", "merge", "merit", "merry", "mesh", "message",
     "metal", "method", "middle", "midnight", "milk", "million", "mimic", "mind",
     "minimum", "minor", "minute", "miracle", "mirror", "misery", "miss", "mistake",
     "mix", "mixed", "mixture", "mobile", "model", "modify", "mom", "moment",
     "monitor", "monkey", "monster", "month", "moon", "moral", "more", "morning",
     "mosquito", "mother", "motion", "motor", "mountain", "mouse", "move", "movie",
     "much", "muffin", "mule", "multiply", "muscle", "museum", "mushroom", "music",
     "must", "mutual", "myself", "mystery", "myth", "naive", "name", "napkin",
     "narrow", "nasty", "nation", "nature", "near", "neck", "need", "negative",
     "neglect", "neither", "nephew", "nerve", "nest", "net", "network", "neutral",
     "never", "news", "next", "nice", "night", "noble", "noise", "nominee",
     "noodle", "normal", "north", "nose", "notable", "note", "nothing", "notice",
     "novel", "now", "nuclear", "number", "nurse", "nut", "oak", "obey",
     "object", "oblige", "obscure", "observe", "obtain", "obvious", "occur", "ocean",
     "october", "odor", "off", "offer", "office", "often", "oil", "okay",
     "old", "olive", "olympic", "omit", "once", "one", "onion", "online",
     "only", "open", "opera", "opinion", "oppose", "option", "orange", "orbit",
     "orchard", "order", "ordinary", "organ", "orient", "original", "orphan", "ostrich",
     "other", "outdoor", "outer", "output", "outside", "oval", "oven", "over",
     "own", "owner", "oxygen", "oyster", "ozone", "pact", "paddle", "page",
     "pair", "palace", "palm", "panda", "panel", "panic", "panther", "paper",
     "parade", "parent", "park", "parrot", "party", "pass", "patch", "path",
     "patient", "patrol", "pattern", "pause", "pave", "payment", "peace", "peanut",
     "pear", "peasant", "pelican", "pen", "penalty", "pencil", "people", "pepper",
     "perfect", "permit", "person", "pet", "phone", "photo", "phrase", "physical",
     "piano", "picnic", "picture", "piece", "pig", "pigeon", "pill", "pilot",
     "pink", "pioneer", "pipe", "pistol", "pitch", "pizza", "place", "planet",
     "plastic", "plate", "play", "please", "pledge", "pluck", "plug", "plunge",
     "poem", "poet", "point", "polar", "pole", "police", "pond", "pony",
     "pool", "popular", "portion", "position", "possible", "post", "potato", "pottery",
     "poverty", "powder", "power", "practice", "praise", "predict", "prefer", "prepare",
     "present", "pretty", "prevent", "price", "pride", "primary", "print", "priority",
     "prison", "private", "prize", "problem", "process", "produce", "profit", "program",
     "project", "promote", "proof", "property", "prosper", "protect", "proud", "provide",
     "public", "pudding", "pull", "pulp", "pulse", "pumpkin", "punch", "pupil",
     "puppy", "purchase", "purity", "purpose", "purse", "push", "put", "puzzle",
     "pyramid", "quality", "quantum", "quarter", "question", "quick", "quit", "quiz",
     "quote", "rabbit", "raccoon", "race", "rack", "radar", "radio", "rail",
     "rain", "raise", "rally", "ramp", "ranch", "random", "range", "rapid",
     "rare", "rate", "rather", "raven", "raw", "razor", "ready", "real",
     "reason", "rebel", "rebuild", "recall", "receive", "recipe", "record", "recycle",
     "reduce", "reflect", "reform", "refuse", "region", "regret", "regular", "reject",
     "relax", "release", "relief", "rely", "remain", "remember", "remind", "remove",
     "render", "renew", "rent", "reopen", "repair", "repeat", "replace", "report",
     "require", "rescue", "resemble", "resist", "resource", "response", "result", "retire",
     "retreat", "return", "reunion", "reveal", "review", "reward", "rhythm", "rib",
     "ribbon", "rice", "rich", "ride", "ridge", "rifle", "right", "rigid",
     "ring", "riot", "ripple", "risk", "ritual", "rival", "river", "road",
     "roast", "robot", "robust", "rocket", "romance", "roof", "rookie", "room",
     "rose", "rotate", "rough", "round", "route", "royal", "rubber", "rude",
     "rug", "rule", "run", "runway", "rural", "sad", "saddle", "sadness",
     "safe", "sail", "salad", "salmon", "salon", "salt", "salute", "same",
     "sample", "sand", "satisfy", "satoshi", "sauce", "sausage", "save", "say",
     "scale", "scan", "scare", "scatter", "scene", "scheme", "school", "science",
     "scissors", "scorpion", "scout", "scrap", "screen", "script", "scrub", "sea",
     "search", "season", "seat", "second", "secret", "section", "security", "seed",
     "seek", "segment", "select", "sell", "seminar", "senior", "sense", "sentence",
     "series", "service", "session", "settle", "setup", "seven", "shadow", "shaft",
     "shallow", "share", "shed", "shell", "sheriff", "shield", "shift", "shine",
     "ship", "shiver", "shock", "shoe", "shoot", "shop", "short", "shoulder",
     "shove", "shrimp", "shrug", "shuffle", "shy", "sibling", "sick", "side",
     "siege", "sight", "sign", "silent", "silk", "silly", "silver", "similar",
     "simple", "since", "sing", "siren", "sister", "situate", "six", "size",
     "skate", "sketch", "ski", "skill", "skin", "skirt", "skull", "slab",
     "slam", "sleep", "slender", "slice", "slide", "slight", "slim", "slogan",
     "slot", "slow", "slush", "small", "smart", "smile", "smoke", "smooth",
     "snack", "snake", "snap", "sniff", "snow", "soap", "soccer", "social",
     "sock", "soda", "soft", "solar", "soldier", "solid", "solution", "solve",
     "someone", "song", "soon", "sorry", "sort", "soul", "sound", "soup",
     "source", "south", "space", "spare", "spatial", "spawn", "speak", "special",
     "speed", "spell", "spend", "sphere", "spice", "spider", "spike", "spin",
     "spirit", "split", "spoil", "sponsor", "spoon", "sport", "spot", "spray",
     "spread", "spring", "spy", "square", "squeeze", "squirrel", "stable", "stadium",
     "staff", "stage", "stairs", "stamp", "stand", "start", "state", "stay",
     "steak", "steel", "stem", "step", "stereo", "stick", "still", "sting",
     "stock", "stomach", "stone", "stool", "story", "stove", "strategy", "street",
     "strike", "strong", "struggle", "student", "stuff", "stumble", "style", "subject",
     "submit", "subway", "success", "such", "sudden", "suffer", "sugar", "suggest",
     "suit", "summer", "sun", "sunny", "sunset", "super", "supply", "supreme",
     "sure", "surface", "surge", "surprise", "surround", "survey", "suspect", "sustain",
     "swallow", "swamp", "swap", "swarm", "swear", "sweet", "swift", "swim",
     "swing", "switch", "sword", "symbol", "symptom", "syrup", "system", "table",
     "tackle", "tag", "tail", "talent", "talk", "tank", "tape", "target",
     "task", "taste", "tattoo", "taxi", "teach", "team", "tell", "ten",
     "tenant", "tennis", "tent", "term", "test", "text", "thank", "that",
     "theme", "then", "theory", "there", "they", "thing", "this", "thought",
     "three", "thrive", "throw", "thumb", "thunder", "ticket", "tide", "tiger",
     "tilt", "timber", "time", "tiny", "tip", "tired", "tissue", "title",
     "toast", "tobacco", "today", "toddler", "toe", "together", "toilet", "token",
     "tomato", "tomorrow", "tone", "tongue", "tonight", "tool", "tooth", "top",
     "topic", "topple", "torch", "tornado", "tortoise", "toss", "total", "tourist",
     "toward", "tower", "town", "toy", "track", "trade", "traffic", "tragic",
     "train", "transfer", "trap", "trash", "travel", "tray", "treat", "tree",
     "trend", "trial", "tribe", "trick", "trigger", "trim", "trip", "trophy",
     "trouble", "truck", "true", "truly", "trumpet", "trust", "truth", "try",
     "tube", "tuition", "tumble", "tuna", "tunnel", "turkey", "turn", "turtle",
     "twelve", "twenty", "twice", "twin", "twist", "two", "type", "typical",
     "ugly", "umbrella", "unable", "unaware", "uncle", "uncover", "under", "undo",
     "unfair", "unfold", "unhappy", "uniform", "unique", "unit", "universe", "unknown",
     "unlock", "until", "unusual", "unveil", "update", "upgrade", "uphold", "upon",
     "upper", "upset", "urban", "urge", "usage", "use", "used", "useful",
     "useless", "usual", "utility", "vacant", "vacuum", "vague", "valid", "valley",
     "valve", "van", "vanish", "vapor", "various", "vast", "vault", "vehicle",
     "velvet", "vendor", "venture", "venue", "verb", "verify", "version", "very",
     "vessel", "veteran", "viable", "vibrant", "vicious", "victory", "video", "view",
     "village", "vintage", "violin", "virtual", "virus", "visa", "visit", "visual",
     "vital", "vivid", "vocal", "voice", "void", "volcano", "volume", "vote",
     "voyage", "wage", "wagon", "wait", "walk", "wall", "walnut", "want",
     "warfare", "warm", "warrior", "wash", "wasp", "waste", "water", "wave",
     "way", "wealth", "weapon", "wear", "weasel", "weather", "web", "wedding",
     "weekend", "weird", "welcome", "west", "wet", "whale", "what", "wheat",
     "wheel", "when", "where", "whip", "whisper", "wide", "width", "wife",
     "wild", "will", "win", "window", "wine", "wing", "wink", "winner",
     "winter", "wire", "wisdom", "wise", "wish", "witness", "wolf", "woman",
     "wonder", "wood", "wool", "word", "work", "world", "worry", "worth",
     "wrap", "wreck", "wrestle", "wrist", "write", "wrong", "yard", "year",
     "yellow", "you", "young", "youth", "zebra", "zero", "zone", "zoo"
 };

     static size_t count_valid_bip39_words(void) {
         size_t n = 0;
         while (n < 2048 && LUNA_MNEMONIC_WORDS[n] != NULL) {
             n++;
         }
         return n;
     }

     static int find_bip39_word_index(const char* word) {
         size_t max_w = count_valid_bip39_words();
         for (size_t i = 0; i < max_w; i++) {
             if (strcmp(word, LUNA_MNEMONIC_WORDS[i]) == 0) {
                 return (int)i;
             }
         }
         return -1;
     }

     /* True 11-bit BIP-39 Packer:
      * - 16 bytes (128 bits) + 4-bit sponge checksum = 132 bits -> 12 words
      * - 32 bytes (256 bits) + 8-bit sponge checksum = 264 bits -> 24 words */
     LUNA_API int LUNA_entropy_to_mnemonic(
         const uint8_t* entropy,
         size_t entropy_len,
         char* mnemonic_out,
         size_t out_size
     ) {
         if (!entropy || !mnemonic_out || (entropy_len != 16 && entropy_len != 32)) return -1;

         uint8_t digest[32];
         if (LUNA_hash(entropy, entropy_len, digest, 32, NULL) != 0) return -1;

         uint8_t buf[33];
         memcpy(buf, entropy, entropy_len);
         buf[entropy_len] = digest[0]; /* Top 4 bits (for 128-bit) or 8 bits (for 256-bit) = checksum */

         size_t num_words = (entropy_len == 16) ? 12 : 24;
         size_t bit_cursor = 0;
         size_t pos = 0;

         for (size_t w = 0; w < num_words; w++) {
             uint32_t idx = 0;
             for (int b = 0; b < 11; b++) {
                 size_t byte_i = bit_cursor >> 3;
                 int bit_i = 7 - (int)(bit_cursor & 7);
                 idx = (idx << 1) | ((buf[byte_i] >> bit_i) & 1U);
                 bit_cursor++;
             }

             size_t max_w = count_valid_bip39_words();
             if (max_w == 0) return -5;
             const char* word = LUNA_MNEMONIC_WORDS[idx % max_w];
             if (!word) return -5;
             size_t wlen = strlen(word);

             if (pos + wlen + 2 > out_size) {
                 mnemonic_out[0] = '\0';
                 return -2;
             }
             if (w > 0) mnemonic_out[pos++] = ' ';
             memcpy(mnemonic_out + pos, word, wlen);
             pos += wlen;
         }

         mnemonic_out[pos] = '\0';
         LUNA_secure_zero(buf, sizeof(buf));
         return 0;
     }

     /* True 11-bit BIP-39 Unpacker & Sponge Checksum Verifier */
     LUNA_API int LUNA_mnemonic_to_entropy(
         const char* mnemonic,
         uint8_t* entropy_out,
         size_t out_capacity,
         size_t* entropy_len_out
     ) {
         if (!mnemonic || !entropy_out || !entropy_len_out) return -1;

         uint16_t indices[24];
         size_t word_count = 0;
         const char* p = mnemonic;

         while (*p) {
             while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
             if (!*p) break;

             char word_buf[32];
             size_t wlen = 0;
             while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') {
                 if (wlen >= sizeof(word_buf) - 1) return -3;
                 word_buf[wlen++] = *p++;
             }
             word_buf[wlen] = '\0';

             if (word_count >= 24) return -3;
             int idx = find_bip39_word_index(word_buf);
             if (idx < 0) return -4; /* Word not in 2048-word dictionary */
             indices[word_count++] = (uint16_t)idx;
         }

         if (word_count != 12 && word_count != 24) return -3;

         size_t data_len = (word_count == 12) ? 16 : 32;
         if (out_capacity < data_len) return -2;

         uint8_t unpacked[33] = { 0 };
         size_t bit_cursor = 0;
         for (size_t w = 0; w < word_count; w++) {
             for (int b = 10; b >= 0; b--) {
                 uint8_t bit = (uint8_t)((indices[w] >> b) & 1U);
                 size_t byte_i = bit_cursor >> 3;
                 int bit_i = 7 - (int)(bit_cursor & 7);
                 unpacked[byte_i] |= (uint8_t)(bit << bit_i);
                 bit_cursor++;
             }
         }

         uint8_t digest[32];
         if (LUNA_hash(unpacked, data_len, digest, 32, NULL) != 0) return -1;

         uint8_t mask = (word_count == 12) ? 0xF0 : 0xFF;
         if ((digest[0] & mask) != (unpacked[data_len] & mask)) {
             LUNA_secure_zero(unpacked, sizeof(unpacked));
             return -4; /* Checksum mismatch! */
         }

         memcpy(entropy_out, unpacked, data_len);
         *entropy_len_out = data_len;
         LUNA_secure_zero(unpacked, sizeof(unpacked));
         return 0;
     }

     static void hash_chain_step(const uint8_t in[32], uint32_t chain_idx, uint32_t step_num, uint8_t out[32]) {
         uint8_t frame[40];
         memcpy(frame, in, 32);
         frame[32] = (uint8_t)(chain_idx & 0xFF);
         frame[33] = (uint8_t)((chain_idx >> 8) & 0xFF);
         frame[34] = (uint8_t)(step_num & 0xFF);
         frame[35] = (uint8_t)((step_num >> 8) & 0xFF);
         memcpy(frame + 36, "WOTS", 4);
         (void)LUNA_hash(frame, sizeof(frame), out, 32, NULL);
     }

     LUNA_API int LUNA_sign_keygen(
         const char* seed_key,
         uint8_t public_key_out[LUNA_SIG_PUBKEY_LEN],
         uint8_t private_key_out[LUNA_SIG_PRIVKEY_LEN]
     ) {
         if (!seed_key || !public_key_out || !private_key_out || strlen(seed_key) == 0) return -1;

         const char sig_salt[LUNA_SALT_LEN] = {
             'L','U','N','A','_','P','Q','_','S','I','G','_','K','E','Y','9'
         };
         LunaFixedChaos16 st;
         init_luna_fixed16(&st, seed_key, sig_salt);

         uint8_t endpoints[64 * 32];

         for (uint32_t c = 0; c < 64; c++) {
             uint8_t* sk_slot = private_key_out + (c * 32);
             for (int b = 0; b < 32; b++) {
                 uint64_t r = step_monster_fixed16(&st);
                 sk_slot[b] = (uint8_t)((r ^ (r >> 32)) & 0xFF);
             }

             /* Advance each chain 15 steps to compute public key leaf */
             uint8_t cur[32], next[32];
             memcpy(cur, sk_slot, 32);
             for (uint32_t s = 0; s < 15; s++) {
                 hash_chain_step(cur, c, s, next);
                 memcpy(cur, next, 32);
             }
             memcpy(endpoints + (c * 32), cur, 32);
         }

         /* Compress all 64 chain endpoints into a compact 32-byte Public Key */
         (void)LUNA_hash(endpoints, sizeof(endpoints), public_key_out, LUNA_SIG_PUBKEY_LEN, NULL);

         LUNA_secure_zero(&st, sizeof(st));
         LUNA_secure_zero(endpoints, sizeof(endpoints));
         return 0;
     }

     LUNA_API int LUNA_sign_message(
         const uint8_t* message,
         size_t msg_len,
         const uint8_t private_key[LUNA_SIG_PRIVKEY_LEN],
         uint8_t signature_out[LUNA_SIGNATURE_LEN]
     ) {
         if ((!message && msg_len > 0) || !private_key || !signature_out) return -1;

         uint8_t rand_salt[LUNA_SIG_RAND_LEN];
         if (os_random_bytes(rand_salt, LUNA_SIG_RAND_LEN) != 0) return -5;
         memcpy(signature_out, rand_salt, LUNA_SIG_RAND_LEN);

         uint8_t* framed_msg = (uint8_t*)malloc(LUNA_SIG_RAND_LEN + msg_len);
         if (!framed_msg) return -5;
         memcpy(framed_msg, rand_salt, LUNA_SIG_RAND_LEN);
         if (msg_len > 0) memcpy(framed_msg + LUNA_SIG_RAND_LEN, message, msg_len);

         uint8_t msg_digest[32];
         int h_rc = LUNA_hash(framed_msg, LUNA_SIG_RAND_LEN + msg_len, msg_digest, 32, NULL);
         LUNA_secure_zero(framed_msg, LUNA_SIG_RAND_LEN + msg_len);
         free(framed_msg);
         if (h_rc != 0) return -1;

         uint8_t* sig_chains = signature_out + LUNA_SIG_RAND_LEN;
         for (uint32_t c = 0; c < 64; c++) {
             uint8_t byte_val = msg_digest[c >> 1];
             uint32_t nibble = (c & 1) ? (byte_val & 0x0F) : ((byte_val >> 4) & 0x0F);

             uint8_t cur[32], next[32];
             memcpy(cur, private_key + (c * 32), 32);
             for (uint32_t s = 0; s < nibble; s++) {
                 hash_chain_step(cur, c, s, next);
                 memcpy(cur, next, 32);
             }
             memcpy(sig_chains + (c * 32), cur, 32);
             LUNA_secure_zero(cur, sizeof(cur));
             LUNA_secure_zero(next, sizeof(next));
         }

         LUNA_secure_zero(msg_digest, sizeof(msg_digest));
         return 0;
     }

     LUNA_API int LUNA_verify_signature(
         const uint8_t* message,
         size_t msg_len,
         const uint8_t signature[LUNA_SIGNATURE_LEN],
         const uint8_t public_key[LUNA_SIG_PUBKEY_LEN]
     ) {
         if ((!message && msg_len > 0) || !signature || !public_key) return -1;

         const uint8_t* rand_salt = signature;
         const uint8_t* sig_chains = signature + LUNA_SIG_RAND_LEN;

         uint8_t* framed_msg = (uint8_t*)malloc(LUNA_SIG_RAND_LEN + msg_len);
         if (!framed_msg) return -5;
         memcpy(framed_msg, rand_salt, LUNA_SIG_RAND_LEN);
         if (msg_len > 0) memcpy(framed_msg + LUNA_SIG_RAND_LEN, message, msg_len);

         uint8_t msg_digest[32];
         int h_rc = LUNA_hash(framed_msg, LUNA_SIG_RAND_LEN + msg_len, msg_digest, 32, NULL);
         LUNA_secure_zero(framed_msg, LUNA_SIG_RAND_LEN + msg_len);
         free(framed_msg);
         if (h_rc != 0) return -1;

         uint8_t reconstructed_endpoints[64 * 32];
         for (uint32_t c = 0; c < 64; c++) {
             uint8_t byte_val = msg_digest[c >> 1];
             uint32_t nibble = (c & 1) ? (byte_val & 0x0F) : ((byte_val >> 4) & 0x0F);

             uint8_t cur[32], next[32];
             memcpy(cur, sig_chains + (c * 32), 32);
             for (uint32_t s = nibble; s < 15; s++) {
                 hash_chain_step(cur, c, s, next);
                 memcpy(cur, next, 32);
             }
             memcpy(reconstructed_endpoints + (c * 32), cur, 32);
             LUNA_secure_zero(cur, sizeof(cur));
             LUNA_secure_zero(next, sizeof(next));
         }

         uint8_t computed_pubkey[LUNA_SIG_PUBKEY_LEN];
         int pub_rc = LUNA_hash(reconstructed_endpoints, sizeof(reconstructed_endpoints), computed_pubkey, LUNA_SIG_PUBKEY_LEN, NULL);
         LUNA_secure_zero(reconstructed_endpoints, sizeof(reconstructed_endpoints));
         LUNA_secure_zero(msg_digest, sizeof(msg_digest));
         if (pub_rc != 0) return -1;

         int ok = constant_time_compare((const char*)computed_pubkey, (const char*)public_key, LUNA_SIG_PUBKEY_LEN);
         LUNA_secure_zero(computed_pubkey, sizeof(computed_pubkey));
         return ok;
     }

#ifdef _WIN32
 BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
     switch (ul_reason_for_call) {
     case DLL_PROCESS_ATTACH:
     case DLL_THREAD_ATTACH:
     case DLL_THREAD_DETACH:
     case DLL_PROCESS_DETACH:
         break;
     }
     return TRUE;
 }
#endif

