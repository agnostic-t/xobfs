#ifndef STB_XOBFS_H
#define STB_XOBFS_H

#define XOBFS_PRAND_STATE_SIZE 16
#define XOBFS_MAGIC            "\x10\xAB\xFF\xDE"
#define XOBFS_MAGIC_SIZE       4
#define XOBFS_DE_SIZE          512

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/random.h>
#include <unistd.h>
#include <time.h>

/* SHA-512 */

#define ROTR(x, n) (((x) >> (n)) | ((x) << (64 - (n))))
#define SHR(x, n)  ((x) >> (n))
#define CH(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define BSIG0(x) (ROTR(x, 28) ^ ROTR(x, 34) ^ ROTR(x, 39))
#define BSIG1(x) (ROTR(x, 14) ^ ROTR(x, 18) ^ ROTR(x, 41))
#define SSIG0(x) (ROTR(x, 1) ^ ROTR(x, 8) ^ SHR(x, 7))
#define SSIG1(x) (ROTR(x, 19) ^ ROTR(x, 61) ^ SHR(x, 6))

void sha512_hash(uint8_t *data, size_t len, uint8_t hash_out[64]);

/* TOOLS */

typedef struct {
    uint64_t s[2];
} xobfs_prand_state_t;

/*
 * Stores XORed data in output: `output[N] = data[N] ^ key[N % key_size]`
 *
 * Output must be preallocated (with the same size as data)
 *
 * Key can be any length
 */
void xobfs_xor_data(uint8_t *data, size_t data_size, uint8_t *output, uint8_t *key, size_t key_size);

void xobfs_xor_data_mixed(
    uint8_t *data, size_t data_size,
    uint8_t *output,
    uint8_t *key, size_t key_size,
    xobfs_prand_state_t *state
);

/*
 * Merges all parts into 1 c-string (output)
 *
 * Allocates output by itself
 *
 * Outputs -1 on error, merged size on success
 */
char* xobfs_merge_data(char **parts, size_t n_parts);

/*
 * Merges data to c-string
 *
 * Output is **allocated**
 */
char *xobfs_merge_to_str(uint8_t *data, size_t len);


/*
 * Generates random values from `min_v` to `max_v`, including both values
 *
 * Gets data from getrandom()
 */
ssize_t xobfs_urand_int(void *ctx, ssize_t min_v, ssize_t max_v);

/*
 * Generates random values from `min_v` to `max_v`, including both values
 *
 * Gets data from XOBFS PRAND generator
 */
ssize_t xobfs_prand_int(void *ctx, ssize_t min_v, ssize_t max_v);

/*
 * Generates random bytes inside `XOBFS_JITTER_MIN` and `XOBFS_JITTER_MAX` range
 *
 * Allocates output by itself
 *
 * Outputs -1 on error, chosen size on success
 */
ssize_t xobfs_gen_jitter(void *ctx, uint8_t **output, size_t max_size, size_t min_size);

/*
 * Randomly fills N bytes in `output` (from 1 to 255)
 */
void xobfs_random_fill(uint8_t *output, size_t n, void *ctx);


xobfs_prand_state_t xobfs_prand_get_state(void *ctx);
void xobfs_prand_set_state(void *ctx, xobfs_prand_state_t state);
void xobfs_prand_reseed(void *ctx);
uint64_t xobfs_prand_last_seed(void *ctx);

void xobfs_prand_st_serial(xobfs_prand_state_t state, uint8_t output[XOBFS_PRAND_STATE_SIZE]);
void xobfs_prand_st_deserial(const uint8_t input[XOBFS_PRAND_STATE_SIZE], xobfs_prand_state_t *out_state);

/* MAIN API */

static inline int64_t _time_get_millis(void){
    struct timespec tv;
    clock_gettime(CLOCK_REALTIME, &tv);
    return tv.tv_sec * (int64_t)1000 + tv.tv_nsec / 1000000;
}

ssize_t xobfs_obfs(
    uint8_t *data, size_t data_len,
    uint8_t *psk,  size_t psk_len,
    uint8_t **output
);

ssize_t xobfs_deobfs(
    uint8_t *obfs_data, size_t obfs_len,
    uint8_t *psk,       size_t psk_len,
    uint8_t **output
);

#endif

#ifdef STB_XOBFS_IMPL

/* SHA-512 */

static const uint64_t K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

typedef struct {
    uint8_t data[128];
    uint32_t datalen;
    uint64_t bitlen;
    uint64_t state[8];
} sha512_ctx;

static uint64_t load64_be(const uint8_t *y) {
    return ((uint64_t)y[0] << 56) | ((uint64_t)y[1] << 48) |
           ((uint64_t)y[2] << 40) | ((uint64_t)y[3] << 32) |
           ((uint64_t)y[4] << 24) | ((uint64_t)y[5] << 16) |
           ((uint64_t)y[6] << 8)  |  (uint64_t)y[7];
}

static void store64_be(uint64_t x, uint8_t *y) {
    y[0] = (uint8_t)(x >> 56); y[1] = (uint8_t)(x >> 48);
    y[2] = (uint8_t)(x >> 40); y[3] = (uint8_t)(x >> 32);
    y[4] = (uint8_t)(x >> 24); y[5] = (uint8_t)(x >> 16);
    y[6] = (uint8_t)(x >> 8);  y[7] = (uint8_t)(x);
}

static void _sha512_transform(sha512_ctx *ctx, const uint8_t data[]) {
    uint64_t a, b, c, d, e, f, g, h, t1, t2, m[80];
    int i;
    for (i = 0; i < 16; i++) m[i] = load64_be(data + i * 8);
    for (i = 16; i < 80; i++) m[i] = SSIG1(m[i - 2]) + m[i - 7] + SSIG0(m[i - 15]) + m[i - 16];
    a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
    e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];
    for (i = 0; i < 80; i++) {
        t1 = h + BSIG1(e) + CH(e, f, g) + K[i] + m[i];
        t2 = BSIG0(a) + MAJ(a, b, c);
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void _sha512_init(sha512_ctx *ctx) {
    ctx->datalen = 0; ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667f3bcc908ULL; ctx->state[1] = 0xbb67ae8584caa73bULL;
    ctx->state[2] = 0x3c6ef372fe94f82bULL; ctx->state[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->state[4] = 0x510e527fade682d1ULL; ctx->state[5] = 0x9b05688c2b3e6c1fULL;
    ctx->state[6] = 0x1f83d9abfb41bd6bULL; ctx->state[7] = 0x5be0cd19137e2179ULL;
}

static void _sha512_update(sha512_ctx *ctx, const uint8_t data[], size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        ctx->data[ctx->datalen] = data[i]; ctx->datalen++;
        if (ctx->datalen == 128) { _sha512_transform(ctx, ctx->data); ctx->bitlen += 1024; ctx->datalen = 0; }
    }
}

static void _sha512_final(sha512_ctx *ctx, uint8_t hash[]) {
    size_t i = ctx->datalen;
    ctx->data[i++] = 0x80;
    if (i > 112) { while (i < 128) ctx->data[i++] = 0; _sha512_transform(ctx, ctx->data); i = 0; }
    while (i < 112) ctx->data[i++] = 0;
    ctx->bitlen += ctx->datalen * 8;
    store64_be(0, ctx->data + 112);
    store64_be(ctx->bitlen, ctx->data + 120);
    _sha512_transform(ctx, ctx->data);
    for (i = 0; i < 8; i++) store64_be(ctx->state[i], hash + i * 8);
}

void sha512_hash(uint8_t *data, size_t len, uint8_t hash_out[64]){
    sha512_ctx ctx;
    _sha512_init(&ctx);
    _sha512_update(&ctx, data, len);
    _sha512_final(&ctx, hash_out);
}

/* TOOLS */
#define ROTL64(x, k) (((x) << (k)) | ((x) >> (64 - (k))))

static void prand_auto_seed(xobfs_prand_state_t *st) {
    uint64_t entropy[2];
    if (getrandom(entropy, sizeof(entropy), 0) != sizeof(entropy)) {
        entropy[0] = (uint64_t)time(NULL) ^ (uint64_t)getpid() ^ (uint64_t)st;
        entropy[1] = (uint64_t)clock() ^ (uint64_t)getppid();
    }
    st->s[0] = entropy[0];
    st->s[1] = entropy[1];
    if (st->s[0] == 0 && st->s[1] == 0) { st->s[0] = 1; st->s[1] = 2; }
}

static inline uint64_t prand_next(xobfs_prand_state_t *st) {
    const uint64_t s0 = st->s[0];
    uint64_t s1 = st->s[1];
    const uint64_t result = s0 + s1;
    s1 ^= s0;
    st->s[0] = ROTL64(s0, 24) ^ s1 ^ (s1 << 16);
    st->s[1] = ROTL64(s1, 37);
    return result;
}

ssize_t xobfs_urand_int(void *ctx, ssize_t min_v, ssize_t max_v) {
    (void)ctx;
    if (min_v > max_v)
        return -1;

    uint64_t range = (uint64_t)max_v - (uint64_t)min_v + 1;

    if (range == 0)
        return min_v;

    uint64_t limit = UINT64_MAX - (UINT64_MAX % range);
    uint64_t r;
    do {
        if (getrandom(&r, sizeof(r), 0) != sizeof(r))
            return -1;
    } while (r >= limit);

    return min_v + (ssize_t)(r % range);
}

ssize_t xobfs_prand_int(void *ctx, ssize_t min_v, ssize_t max_v) {
    if (!ctx)
        return -1;

    xobfs_prand_state_t *st = (xobfs_prand_state_t *)ctx;

    if (st->s[0] == 0 && st->s[1] == 0)
        prand_auto_seed(st);

    if (min_v > max_v)
        return -1;

    uint64_t range = (uint64_t)max_v - (uint64_t)min_v + 1;
    if (range == 0)
        return min_v;

    uint64_t limit = UINT64_MAX - (UINT64_MAX % range);
    uint64_t r;
    do {
        r = prand_next(st);
    } while (r >= limit);

    return min_v + (ssize_t)(r % range);
}

xobfs_prand_state_t xobfs_prand_get_state(void *ctx) {
    if (!ctx) return (xobfs_prand_state_t){0};
    xobfs_prand_state_t *st = (xobfs_prand_state_t *)ctx;
    if (st->s[0] == 0 && st->s[1] == 0) prand_auto_seed(st);
    return *st;
}

void xobfs_prand_set_state(void *ctx, xobfs_prand_state_t state) {
    if (!ctx) return;

    xobfs_prand_state_t *st = (xobfs_prand_state_t *)ctx;
    if (state.s[0] == 0 && state.s[1] == 0) {
        state.s[0] = 1;
        state.s[1] = 2;
    }

    *st = state;
}

void xobfs_prand_reseed(void *ctx) {
    if (!ctx) return;
    prand_auto_seed((xobfs_prand_state_t *)ctx);
}

void xobfs_prand_st_serial(xobfs_prand_state_t state, uint8_t output[XOBFS_PRAND_STATE_SIZE]) {
    output[0]  = (uint8_t)((state.s[0] >> 56) & 0xFF); output[1]  = (uint8_t)((state.s[0] >> 48) & 0xFF);
    output[2]  = (uint8_t)((state.s[0] >> 40) & 0xFF); output[3]  = (uint8_t)((state.s[0] >> 32) & 0xFF);
    output[4]  = (uint8_t)((state.s[0] >> 24) & 0xFF); output[5]  = (uint8_t)((state.s[0] >> 16) & 0xFF);
    output[6]  = (uint8_t)((state.s[0] >>  8) & 0xFF); output[7]  = (uint8_t)( state.s[0]        & 0xFF);
    output[8]  = (uint8_t)((state.s[1] >> 56) & 0xFF); output[9]  = (uint8_t)((state.s[1] >> 48) & 0xFF);
    output[10] = (uint8_t)((state.s[1] >> 40) & 0xFF); output[11] = (uint8_t)((state.s[1] >> 32) & 0xFF);
    output[12] = (uint8_t)((state.s[1] >> 24) & 0xFF); output[13] = (uint8_t)((state.s[1] >> 16) & 0xFF);
    output[14] = (uint8_t)((state.s[1] >>  8) & 0xFF); output[15] = (uint8_t)( state.s[1]        & 0xFF);
}

void xobfs_prand_st_deserial(const uint8_t input[XOBFS_PRAND_STATE_SIZE], xobfs_prand_state_t *out_state) {
    out_state->s[0] = ((uint64_t)input[0] << 56) | ((uint64_t)input[1] << 48) |
                      ((uint64_t)input[2] << 40) | ((uint64_t)input[3] << 32) |
                      ((uint64_t)input[4] << 24) | ((uint64_t)input[5] << 16) |
                      ((uint64_t)input[6] <<  8) | (uint64_t)input[7];
    out_state->s[1] = ((uint64_t)input[8] << 56) | ((uint64_t)input[9] << 48) |
                      ((uint64_t)input[10] << 40) | ((uint64_t)input[11] << 32) |
                      ((uint64_t)input[12] << 24) | ((uint64_t)input[13] << 16) |
                      ((uint64_t)input[14] <<  8) | (uint64_t)input[15];
}

ssize_t xobfs_gen_jitter(void *ctx, uint8_t **output, size_t max_size, size_t min_size) {
    if (!output || min_size > max_size) return -1;

    ssize_t (*rng)(void*, ssize_t, ssize_t) = ctx ?
        xobfs_prand_int : xobfs_urand_int;

    size_t jitter_size = (size_t)rng(ctx, (ssize_t)min_size, (ssize_t)max_size);
    uint8_t *local_out = malloc(jitter_size);

    if (!local_out)
        return -1;

    for (size_t i = 0; i < jitter_size; i++)
        local_out[i] = (uint8_t)rng(ctx, 1, 255);

    *output = local_out;
    return (ssize_t)jitter_size;
}

void xobfs_random_fill(uint8_t *output, size_t n, void *ctx) {
    if (!output) return;

    ssize_t (*rng)(void*, ssize_t, ssize_t) = ctx ?
        xobfs_prand_int : xobfs_urand_int;

    for (size_t i = 0; i < n; i++)
        output[i] = (uint8_t)rng(ctx, 1, 255);
}

void xobfs_xor_data(
    uint8_t *data, size_t data_size,
    uint8_t *output,
    uint8_t *key, size_t key_size
){
    if (!data || !output || !key) return;

    for (size_t i = 0; i < data_size; i++)
        output[i] = data[i] ^ key[i % key_size];
}

void xobfs_xor_data_mixed(
    uint8_t *data, size_t data_size,
    uint8_t *output,
    uint8_t *key, size_t key_size,
    xobfs_prand_state_t *state
){
    if (!data || !output || !key) return;

    for (size_t i = 0; i < data_size; i++)
        output[i] = data[i] ^ key[(i + xobfs_prand_int(state, 0, key_size - 1)) % key_size];
}

char* xobfs_merge_data(char **parts, size_t n_parts){
    if (!parts) return NULL;
    size_t merge_size = 0;
    for (size_t i = 0; i < n_parts; i++)
        if (parts[i])
            merge_size += strlen(parts[i]);

    if (merge_size == 0) return NULL;

    char *output = malloc(merge_size + 1);
    size_t offset = 0;

    for (size_t i = 0; i < n_parts; i++) {
        if (!parts[i])
            continue;

        strcpy(output + offset, parts[i]);
        offset += strlen(parts[i]);
    }

    return output;
}

char *xobfs_merge_to_str(uint8_t *data, size_t len){
    char *output = malloc(len + 1);

    if (!output)
        return NULL;

    memcpy(output, data, len);
    output[len] = 0;
    return output;
}


/* MAIN API */

static void _init_prand_state(uint8_t *psk, size_t psk_len, xobfs_prand_state_t *state){
    uint8_t psk_hash[64];
    sha512_hash(psk, psk_len, psk_hash);

    uint8_t compressed[XOBFS_PRAND_STATE_SIZE];
    memcpy(compressed, psk_hash, XOBFS_PRAND_STATE_SIZE);
    xobfs_prand_st_deserial(compressed, state);
}

ssize_t xobfs_obfs(
    uint8_t *data, size_t data_len,
    uint8_t *psk,  size_t psk_len,
    uint8_t **output
){
    if (!data || !psk || !output || data_len == 0 || psk_len == 0) return -1;
    if (psk_len < 6) {
        fprintf(stderr, "[xobfs][obfs] PSK_LEN is too small (%zu), make 6 at least\n", psk_len);
        return -1;
    }

    uint8_t packet_nonce[8];
    xobfs_random_fill(packet_nonce, 8, NULL);

    uint8_t session_key[psk_len];
    {
        uint8_t key_material[psk_len + sizeof(packet_nonce)];
        memcpy(key_material, psk, psk_len);
        memcpy(key_material + psk_len, packet_nonce, sizeof(packet_nonce));

        uint8_t hash[64];
        sha512_hash(key_material, sizeof(key_material), hash);
        memcpy(session_key, hash, psk_len);
    }

    // insering magic bytes
    size_t raw_payload = data_len + XOBFS_MAGIC_SIZE;

    uint8_t *payload = calloc(1, raw_payload);
    if (!payload) { perror("[xobfs][obfs] malloc failure"); return -1; }
    memcpy(payload, XOBFS_MAGIC, XOBFS_MAGIC_SIZE);
    memcpy(payload + XOBFS_MAGIC_SIZE, data, data_len);

    // deterministic prand
    xobfs_prand_state_t pstate;
    _init_prand_state(psk, psk_len, &pstate);

    // using determenstic prand for psk steps
    uint8_t de[XOBFS_DE_SIZE] = {0};
    xobfs_random_fill(de, sizeof(de), &pstate);

    uint8_t *xored_psk = malloc(psk_len);
    if (!xored_psk) { perror("[xobfs][obfs] malloc failure"); free(payload); return -1; }
    xobfs_xor_data(psk, psk_len, xored_psk, de, sizeof(de));

    // generating jitter without PRAND, using getrandom()
    uint8_t *jitter = NULL;
    ssize_t jitter_sz = xobfs_gen_jitter(NULL, &jitter, 50, 10);
    if (jitter_sz < 0) {
        perror("[xobfs][obfs] jitter failed");
        free(payload); free(xored_psk); return -1;
    }

    uint8_t len_mask = xored_psk[0];
    uint8_t obfs_jitter = (uint8_t)jitter_sz ^ len_mask;
    uint8_t len_byte = obfs_jitter;

    size_t total_len = 1 + 8 + jitter_sz + raw_payload;
    uint8_t *frame = malloc(total_len);
    if (!frame) {
        perror("[xobfs][obfs] failed to allocate memory for final frame");
        free(jitter); free(payload); free(xored_psk); return -1;
    }

    frame[0] = len_byte;
    memcpy(frame + 1, packet_nonce, 8);
    memcpy(frame + 1 + 8, jitter, jitter_sz);
    memcpy(frame + 1 + 8 + jitter_sz, payload, raw_payload);

    xobfs_prand_state_t pstate2;
    _init_prand_state(xored_psk, psk_len, &pstate2);
    xobfs_xor_data(frame + 1 + 8, total_len - 1 - 8, frame + 1 + 8, session_key, psk_len);

    free(payload);
    free(jitter);
    free(xored_psk);
    *output = frame;
    return (ssize_t)total_len;
}

ssize_t xobfs_deobfs(
    uint8_t *obfs_data, size_t obfs_len,
    uint8_t *psk,       size_t psk_len,
    uint8_t **output
){
    if (!obfs_data || obfs_len < 1 || !psk || !output) return -1;

    xobfs_prand_state_t pstate;
    _init_prand_state(psk, psk_len, &pstate);

    uint8_t de[XOBFS_DE_SIZE] = {0};
    xobfs_random_fill(de, sizeof(de), &pstate);

    uint8_t *xored_psk = malloc(psk_len);
    if (!xored_psk) { perror("[xobfs][deobfs] malloc failure"); return -1; }
    xobfs_xor_data(psk, psk_len, xored_psk, de, sizeof(de));

    uint8_t masked_jitter = obfs_data[0];
    uint8_t len_mask = xored_psk[0];
    uint8_t jitter_sz = masked_jitter ^ len_mask;

    uint8_t packet_nonce[8];
    memcpy(packet_nonce, obfs_data + 1, 8);

    uint8_t session_key[psk_len];
    {
        uint8_t key_material[psk_len + 8];
        memcpy(key_material, psk, psk_len);
        memcpy(key_material + psk_len, packet_nonce, 8);
        uint8_t hash[64];
        sha512_hash(key_material, sizeof(key_material), hash);
        memcpy(session_key, hash, psk_len);
    }

    if (jitter_sz < 10 || jitter_sz > 50) {
        fprintf(stderr, "[xobfs][deobfs] invalid jitter size: %u (wrong PSK?)\n", jitter_sz);
        free(xored_psk);
        return -1;
    }

    if (obfs_len < 1 + jitter_sz + XOBFS_MAGIC_SIZE) {
        fprintf(stderr, "[xobfs][deobfs] frame too short for declared jitter\n");
        free(xored_psk);
        return -1;
    }

    size_t body_size = obfs_len - 1 - 8;
    uint8_t *dexored = malloc(body_size);
    if (!dexored) { perror("[xobfs][deobfs] malloc failure"); free(xored_psk); return -1; }

    xobfs_xor_data(obfs_data + 1 + 8, body_size, dexored, session_key, psk_len);

    uint8_t maybe_magic[XOBFS_MAGIC_SIZE];
    memcpy(maybe_magic, dexored + jitter_sz, XOBFS_MAGIC_SIZE);
    if (memcmp(maybe_magic, XOBFS_MAGIC, XOBFS_MAGIC_SIZE) != 0) {
        fprintf(stderr, "[xobfs][deobfs] integrity check failed, magic bytes do not match\n");

        free(dexored);
        free(xored_psk);
        return -1;
    }

    size_t payload_size = body_size - jitter_sz - XOBFS_MAGIC_SIZE;
    uint8_t *local_output = malloc(payload_size);
    if (!local_output) { perror("[xobfs][deobfs] malloc failure"); free(dexored); free(xored_psk); return -1; }


    memcpy(local_output, dexored + jitter_sz + XOBFS_MAGIC_SIZE, payload_size);

    *output = local_output;
    free(dexored);
    free(xored_psk);
    return (ssize_t)payload_size;
}

#endif
