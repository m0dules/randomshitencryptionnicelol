#include "pch.h"
#define LUNA_EXPORTS
#include "LunaEncrypt.h"
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")


#define NUM_VARS 16
#define ASCII_MIN 32
#define ASCII_RANGE 95
#define FP_SHIFT 16
#define FP_ONE   (1LL << FP_SHIFT) /* 65536 */

typedef struct {
    int64_t v[NUM_VARS];   /* 16 fixed-point Q16.16 chaotic state variables */
    uint64_t arx[NUM_VARS]; /* 16 parallel 64-bit integer diffusion lanes */
    uint64_t step;
} LunaFixedChaos16;

static uint64_t rotl64(uint64_t x, int r) {
    r &= 63;
    return (r == 0) ? x : ((x << r) | (x >> (64 - r)));
}

/* Exact 64-bit integer square root (Newton-Raphson) */
static uint64_t isqrt64(uint64_t n) {
    if (n == 0) return 0;
    uint64_t x = n;
    uint64_t y = (x + 1) >> 1;
    while (y < x) {
        x = y;
        y = (x + n / x) >> 1;
    }
    return x;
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

/* Generates an 8-character printable salt using OS high-res clock + address entropy */
static void generate_random_salt(char salt_out[LUNA_SALT_LEN]) {
    uint8_t raw[LUNA_SALT_LEN];
    if (BCryptGenRandom(NULL, raw, LUNA_SALT_LEN, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        /* Fallback only if OS RNG unavailable */
        LARGE_INTEGER perf;
        QueryPerformanceCounter(&perf);
        uint64_t s = (uint64_t)perf.QuadPart ^ (uintptr_t)salt_out;
        for (int i = 0; i < LUNA_SALT_LEN; i++) {
            s = s * 6364136223846793005ULL + 1442695040888963407ULL;
            raw[i] = (uint8_t)(s >> 56);
        }
    }
    for (int i = 0; i < LUNA_SALT_LEN; i++) {
        salt_out[i] = (char)(ASCII_MIN + (raw[i] % ASCII_RANGE));
    }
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
                int64_t term3 = (fp_sin(byte_angle * (j + 1) + prev) * (int64_t)isqrt64((prod + FP_ONE) << FP_SHIFT)) >> FP_SHIFT;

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
    uint64_t inner_sqrt = isqrt64(inner_sq) << 8;

    int64_t sgn_ab = ((a ^ b) >= 0) ? 1 : -1;
    uint64_t denom = (2 * ((r2 >> 8) * (r2 >> 8))) + 1;

    uint64_t term_x_num = (inner_sqrt > (uint64_t)poly) ? (inner_sqrt - (uint64_t)poly) : ((uint64_t)poly - inner_sqrt);
    uint64_t term_y_num = inner_sqrt + abs_poly;

    int64_t X = ((a << FP_SHIFT) / (int64_t)r2) - sgn_ab * (int64_t)isqrt64((term_x_num << FP_SHIFT) / denom);
    int64_t Y = (int64_t)isqrt64((term_y_num << FP_SHIFT) / denom) - ((b << FP_SHIFT) / (int64_t)r2);

    /* Left-hand side: z^(2/3) * sec^-1(z) */
    int64_t theta = fp_atan2(b, a);
    int64_t r_cbrt = (int64_t)isqrt64(r2 << FP_SHIFT);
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

static void build_sbox95(uint8_t sbox[ASCII_RANGE], uint8_t inv_sbox[ASCII_RANGE], uint64_t seed) {
    for (int i = 0; i < ASCII_RANGE; i++) sbox[i] = (uint8_t)i;
    uint64_t s = seed ^ 0x9E3779B97F4A7C15ULL;
    for (int i = ASCII_RANGE - 1; i > 0; i--) {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        int j = (int)((s * 2685821657736338717ULL) % (uint64_t)(i + 1));
        uint8_t tmp = sbox[i];
        sbox[i] = sbox[j];
        sbox[j] = tmp;
    }
    for (int i = 0; i < ASCII_RANGE; i++) inv_sbox[sbox[i]] = (uint8_t)i;
}

static void apply_sbox_layer(char* chunk, size_t len, const uint8_t box[ASCII_RANGE]) {
    for (size_t i = 0; i < len; i++) {
        if (chunk[i] >= ASCII_MIN && chunk[i] <= 126) {
            chunk[i] = (char)(ASCII_MIN + box[chunk[i] - ASCII_MIN]);
        }
    }
}

static void apply_stealth_mode24(char* chunk, size_t len, uint32_t mode, uint64_t seed, int decrypt) {
    if (len == 0) return;

    /* Build dynamic non-linear S-Box for this chunk and apply pre-substitution on encrypt */
    uint8_t sbox[ASCII_RANGE], inv_sbox[ASCII_RANGE];
    build_sbox95(sbox, inv_sbox, seed);
    if (!decrypt) {
        apply_sbox_layer(chunk, len, sbox);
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
        apply_sbox_layer(chunk, len, inv_sbox);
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

        generate_random_salt(salt);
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



static void build_sbox256(uint8_t sbox[256], uint8_t inv_sbox[256], uint64_t seed) {
    for (int i = 0; i < 256; i++) sbox[i] = (uint8_t)i;
    uint64_t s = seed ^ 0x9E3779B97F4A7C15ULL;
    for (int i = 255; i > 0; i--) {
        s ^= s >> 12; s ^= s << 25; s ^= s >> 27;
        int j = (int)((s * 2685821657736338717ULL) % (uint64_t)(i + 1));
        uint8_t tmp = sbox[i]; sbox[i] = sbox[j]; sbox[j] = tmp;
    }
    for (int i = 0; i < 256; i++) inv_sbox[sbox[i]] = (uint8_t)i;
}

static void apply_binary_mode24(uint8_t* chunk, size_t len, uint32_t mode, uint64_t seed, int decrypt) {
    if (len == 0) return;

    uint8_t sbox[256], inv_sbox[256];
    build_sbox256(sbox, inv_sbox, seed);
    if (!decrypt) {
        for (size_t i = 0; i < len; i++) chunk[i] = sbox[chunk[i]];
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
        size_t pad_len = LUNA_BLOCK_PAD - (in_len % LUNA_BLOCK_PAD); /* 1..32 bytes */
        payload_len = in_len + pad_len;
        size_t total_out = LUNA_SALT_LEN + payload_len + LUNA_TAG_LEN;
        if (out_capacity < total_out) return -2;

        generate_random_salt(salt);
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
            *out_len = 0;
            return -4; /* TAMPER DETECTED! */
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
        compute_integrity_tag(key, salt, (const char*)payload_ptr, payload_len, tag);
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

/* =========================================================================
 * 7. PASSWORD-TO-KEY DERIVATION FUNCTION (LUNA_derive_key)
 * ========================================================================= */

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

 /* =========================================================================
  * 8. AEAD WITH ASSOCIATED DATA (LUNA_process_aead)
  * ========================================================================= */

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

         generate_random_salt(salt);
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

 /* =========================================================================
  * 9. CHUNKED STREAMING API (FOR MULTI-GIGABYTE FILES)
  * ========================================================================= */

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
         generate_random_salt(salt);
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
