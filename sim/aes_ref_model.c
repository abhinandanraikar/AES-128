/*
 * aes_ref_model.c
 * ---------------
 * DPI-C golden reference model for AES-128 encryption (FIPS 197).
 *
 * Written independently of the RTL and with no external libraries:
 * the S-box is calculated from its definition, not copied from the design,
 * so a typing mistake in the RTL table is caught.
 *
 * SystemVerilog side (tb_aes128_uvm.sv):
 *   import "DPI-C" context function void c_ref_model_encrypt(
 *       input  bit [127:0] msg,
 *       input  bit [127:0] key,
 *       output bit [127:0] ciphertext);
 *
 * Byte order: a bit [127:0] arrives as four 32-bit words with word 0 holding
 * bits [31:0]. AES byte 0 is bits [127:120], so bytes are unpacked from the top.
 */
#include <stdint.h>
#include "svdpi.h"

static uint8_t sbox[256];
static int     sbox_ready = 0;

/* Multiply by 2 in GF(2^8), polynomial x^8 + x^4 + x^3 + x + 1 */
static uint8_t xtime(uint8_t a) { return (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1B : 0x00)); }

static uint8_t gmul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    while (b) {
        if (b & 1) r ^= a;
        a = xtime(a);
        b >>= 1;
    }
    return r;
}

/* S-box = multiplicative inverse followed by the affine transform */
static void build_sbox(void)
{
    int a, b, i;
    for (a = 0; a < 256; a++) {
        uint8_t inv = 0, s;
        for (b = 1; a && b < 256; b++)
            if (gmul((uint8_t)a, (uint8_t)b) == 1) { inv = (uint8_t)b; break; }
        s = inv;
        for (i = 1; i <= 4; i++) s ^= (uint8_t)((inv << i) | (inv >> (8 - i)));
        sbox[a] = s ^ 0x63;
    }
    sbox_ready = 1;
}

static void unpack(const svBitVecVal *v, uint8_t b[16])
{
    int i;
    for (i = 0; i < 16; i++) b[i] = (uint8_t)(v[(15 - i) / 4] >> (8 * ((15 - i) % 4)));
}

static void pack(const uint8_t b[16], svBitVecVal *v)
{
    int i;
    for (i = 0; i < 4; i++) v[i] = 0;
    for (i = 0; i < 16; i++) v[(15 - i) / 4] |= (svBitVecVal)b[i] << (8 * ((15 - i) % 4));
}

#ifdef __cplusplus
extern "C"
#endif
void c_ref_model_encrypt(const svBitVecVal *msg, const svBitVecVal *key, svBitVecVal *ciphertext)
{
    uint8_t s[16], t[16], w[176], rcon = 0x01;
    int i, c, round;

    if (!sbox_ready) build_sbox();
    unpack(msg, s);
    unpack(key, w);

    /* Key schedule: 176 bytes = 11 round keys */
    for (i = 16; i < 176; i += 4) {
        uint8_t k[4] = { w[i - 4], w[i - 3], w[i - 2], w[i - 1] };
        if (i % 16 == 0) {
            uint8_t first = k[0];
            k[0] = sbox[k[1]] ^ rcon;
            k[1] = sbox[k[2]];
            k[2] = sbox[k[3]];
            k[3] = sbox[first];
            rcon = xtime(rcon);
        }
        for (c = 0; c < 4; c++) w[i + c] = w[i - 16 + c] ^ k[c];
    }

    for (i = 0; i < 16; i++) s[i] ^= w[i];

    for (round = 1; round <= 10; round++) {
        /* SubBytes and ShiftRows together: row r moves left by r columns */
        for (i = 0; i < 16; i++) t[i] = sbox[s[(i + 4 * (i % 4)) % 16]];

        /* MixColumns, skipped in the last round */
        for (c = 0; c < 16; c += 4) {
            for (i = 0; i < 4; i++)
                s[c + i] = (round == 10) ? t[c + i]
                         : (uint8_t)(xtime(t[c + i]) ^ gmul(t[c + (i + 1) % 4], 3)
                                     ^ t[c + (i + 2) % 4] ^ t[c + (i + 3) % 4]);
        }
        for (i = 0; i < 16; i++) s[i] ^= w[16 * round + i];
    }
    pack(s, ciphertext);
}
