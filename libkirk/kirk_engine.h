/*
    Draan proudly presents:
    
    With huge help from community:
    coyotebean, Davee, hitchhikr, kgsws, liquidzigong, Mathieulh, Proxima, SilverSpring
    
    ******************** KIRK-ENGINE ********************
    An Open-Source implementation of KIRK (PSP crypto engine) algorithms and keys.
    Includes also additional routines for hash forging.
    
    ********************
    
    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#ifndef KIRK_ENGINE_H
#define KIRK_ENGINE_H

#include <stdint.h>
#include <stddef.h>

#ifndef U8_TYPEDEF_DEFINED
typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define U8_TYPEDEF_DEFINED
#endif

// Kirk return values
#define KIRK_OPERATION_SUCCESS      0
#define KIRK_NOT_ENABLED            1
#define KIRK_INVALID_MODE           2
#define KIRK_HEADER_HASH_INVALID    3
#define KIRK_DATA_HASH_INVALID      4
#define KIRK_SIG_CHECK_INVALID      5
#define KIRK_UNK_1                 6
#define KIRK_UNK_2                 7
#define KIRK_UNK_3                 8
#define KIRK_UNK_4                 9
#define KIRK_UNK_5                 0xA
#define KIRK_UNK_6                 0xB
#define KIRK_NOT_INITIALIZED       0xC
#define KIRK_INVALID_OPERATION     0xD
#define KIRK_INVALID_SEED_CODE     0xE
#define KIRK_INVALID_SIZE          0xF
#define KIRK_DATA_SIZE_ZERO        0x10

#pragma pack(push, 1)

typedef struct 
{
    u8 cmac[0x10];  // 0x00
    u16 length;     // 0x10
} KIRK_KBOOTI_HEADER; // 0x12

typedef struct
{
    int mode;       // 0x00
    int unk_4;      // 0x04
    int unk_8;      // 0x08
    int keyseed;    // 0x0C
    int data_size;  // 0x10
} KIRK_AES128CBC_HEADER; // 0x14

typedef struct
{
    int mode;         // 0x00
    int unk_4;        // 0x04
    int unk_8;        // 0x08
    int keyseed;      // 0x0C
    int data_size;    // 0x10
    u8 userkey[0x10]; // 0x14
} KIRK_AES128CBC_USER_HEADER; // 0x24

typedef struct
{
    u8  AES_key[16];            // 0x00
    u8  CMAC_key[16];           // 0x10
    u8  CMAC_header_hash[16];   // 0x20
    u8  CMAC_data_hash[16];     // 0x30
    u8  unused[32];             // 0x40
    u32 mode;                   // 0x60
    u8  ecdsa_hash;             // 0x64
    u8  unk3[11];               // 0x65
    u32 data_size;              // 0x70
    u32 data_offset;            // 0x74  
    u8  unk4[8];                // 0x78
    u8  unk5[16];               // 0x80
} KIRK_CMD1_HEADER; // 0x90

typedef struct
{
    u8  AES_key[16];            // 0x00
    u8  header_sig_r[20];       // 0x10
    u8  header_sig_s[20];       // 0x24
    u8  data_sig_r[20];         // 0x38
    u8  data_sig_s[20];         // 0x4C
    u32 mode;                   // 0x60
    u8  ecdsa_hash;             // 0x64
    u8  unk3[11];               // 0x65
    u32 data_size;              // 0x70
    u32 data_offset;            // 0x74  
    u8  unk4[8];                // 0x78
    u8  unk5[16];               // 0x80
} KIRK_CMD1_ECDSA_HEADER; // 0x90

typedef struct
{
    u8 r[0x14];
    u8 s[0x14];
} ECDSA_SIG; // 0x28

typedef struct
{
    u8 x[0x14];
    u8 y[0x14];
} ECDSA_POINT; // 0x28

typedef struct
{
    u32 data_size;             // 0x00     
} KIRK_SHA1_HEADER;            // 0x04

typedef struct
{
    u8 private_key[0x14];
    ECDSA_POINT public_key;
} KIRK_CMD12_BUFFER; // 0x3C

typedef struct
{
    u8 multiplier[0x14];
    ECDSA_POINT public_key;
} KIRK_CMD13_BUFFER; // 0x3C

typedef struct
{
    u8 counter[8];             // 0x00: 64-bit big-endian counter (C_in / C_0)
    u8 seed[0x14];             // 0x08: 160-bit input seed / exported XKEY_0
} KIRK_CMD15_BUFFER; // 0x1C

typedef struct
{
    u8 enc_private[0x20];      // 0x00
    u8 message_hash[0x14];     // 0x20
} KIRK_CMD16_BUFFER; // 0x34

typedef struct
{
    ECDSA_POINT public_key;    // 0x00
    u8 message_hash[0x14];     // 0x28
    ECDSA_SIG signature;       // 0x3C
} KIRK_CMD17_BUFFER; // 0x64

#pragma pack(pop)

// Command codes passed to sceUtilsBufferCopyWithRange
#define KIRK_CMD_0_DEVKIT_DECRYPT       0
#define KIRK_CMD_1_DECRYPT_VERIFY       1
#define KIRK_CMD_2                      2
#define KIRK_CMD_3_DECRYPT_VERIFY       3
#define KIRK_CMD_ENCRYPT_IV_0           4
#define KIRK_CMD_ENCRYPT_IV_FUSE        5
#define KIRK_CMD_ENCRYPT_IV_USER        6
#define KIRK_CMD_DECRYPT_IV_0           7
#define KIRK_CMD_DECRYPT_IV_FUSE        8
#define KIRK_CMD_DECRYPT_IV_USER        9
#define KIRK_CMD_PRIV_SIGN_CHECK        10
#define KIRK_CMD_SHA1_HASH              11
#define KIRK_CMD_ECDSA_GEN_KEYS         12
#define KIRK_CMD_ECDSA_MULTIPLY_POINT   13
#define KIRK_CMD_PRNG                   14
#define KIRK_CMD_INIT_PRNG              15
#define KIRK_CMD_15                     15
#define KIRK_CMD_ECDSA_SIGN             16
#define KIRK_CMD_ECDSA_VERIFY           17
#define KIRK_CMD_CERT_VERIFY            18

// Custom helper commands
#define KIRK_CMD_1_ENCRYPT              19
#define KIRK_CMD_3_ENCRYPT              20

// Mode values in header
#define KIRK_MODE_CMD1                  1
#define KIRK_MODE_CMD2                  2
#define KIRK_MODE_CMD3                  3
#define KIRK_MODE_ENCRYPT_CBC           4
#define KIRK_MODE_DECRYPT_CBC           5

// sceUtilsBufferCopyWithRange errors
#define SUBCWR_NOT_16_ALGINED           0x90A
#define SUBCWR_NOT_16_ALIGNED           0x90A
#define SUBCWR_HEADER_HASH_INVALID      0x920
#define SUBCWR_BUFFER_TOO_SMALL         0x1000

// KIRK service functions
int kirk_CMD0(u8* outbuff, const u8* inbuff);
int kirk_CMD1(u8* outbuff, const u8* inbuff);
int kirk_CMD2(u8* outbuff, const u8* inbuff);
int kirk_CMD3(u8* outbuff, const u8* inbuff);

int kirk_CMD4(u8* outbuff, const u8* inbuff);
int kirk_CMD5(u8* outbuff, const u8* inbuff);
int kirk_CMD6(u8* outbuff, const u8* inbuff);
int kirk_CMD7(u8* outbuff, const u8* inbuff);
int kirk_CMD8(u8* outbuff, const u8* inbuff);
int kirk_CMD9(u8* outbuff, const u8* inbuff);
int kirk_CMD10(const u8* inbuff);
int kirk_CMD11(u8* outbuff, const u8* inbuff);
int kirk_CMD12(u8* outbuff);
int kirk_CMD13(u8* outbuff, const u8* inbuff);
int kirk_CMD14(u8* outbuff);
int kirk_CMD15(u8* outbuff, const u8* inbuff);
int kirk_CMD16(u8* outbuff, const u8* inbuff);
int kirk_CMD17(const u8* inbuff);
int kirk_CMD18(const u8* inbuff);
int kirk_CMD1ENC(u8* outbuff, const u8* inbuff, int size, int generate_trash);
int kirk_CMD3ENC(u8* outbuff, const u8* inbuff, int size, int generate_trash);

int kirk_init(void); 
int kirk_init2(const u8 *rnd_seed, u32 seed_size, u32 fuseid_90, u32 fuseid_94);

/* Initialize KIRK directly from real device fuse IDs (0xBC100090, 0xBC100094)
 * and a captured 28-byte (0x1C) Command 0x0F response (C_0[8] || XKEY_0[20]),
 * reconstructing the exact internal mesh and PRNG state without calling 0x0F or using TRNG.
 */
int kirk_init_from_cmd15(const u8 *cmd15_out, u32 fuseid_90, u32 fuseid_94);

/* Controls kirk_CMD4 keyseed ceiling:
 *   0 (default): open range 0x00..0x7F (keyvault slots 4..0x83)
 *   1: strict original mask-ROM ceiling 0x00..0x3F (keyvault slots 4..0x43)
 */
extern int g_kirk4_strict_mode;

// Helper functions
const u8* kirk_4_7_get_key(int key_type);
void hex_dump(const char* str, const u8* buf, int size);
void kirk_fips186_2_g_sha1(const u8 xval[20], u8 out[20]);
void kirk_mod320_160_be(const u8 num320[40], const u32 mod_w[5], u8 rem160[20]);
int  kirk_prng_gen_random_bytes(int use_user_curve, u8 outbuff[20]);
void kirk_set_trng_regs(const u32 regs[8]);
void kirk_get_trng_regs(u32 regs[8]);

// SCE-like wrapper
int sceUtilsBufferCopyWithRange(u8* outbuff, int outsize, const u8* inbuff, int insize, int cmd);
void decrypt_kirk16_private(u8 *dA_out, const u8 *dA_enc);
void encrypt_kirk16_private(u8 *dA_out, const u8 *dA_dec);
void init_mesh(void);
void generate_key_from_mesh(u8 *key, int param);

#define round_up(x, n) ((((x) + (n) - 1) / (n)) * (n))
#define array_size(x)  (sizeof(x) / sizeof(*(x)))

#endif /* KIRK_ENGINE_H */
