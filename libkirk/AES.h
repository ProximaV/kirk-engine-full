#ifndef __RIJNDAEL_H
#define __RIJNDAEL_H

#include <stdint.h>
#include <stddef.h>
#include "kirk_engine.h"

#define AES_KEY_LEN_128 (128)
#define AES_KEY_LEN_192 (192)
#define AES_KEY_LEN_256 (256)

#define AES_BUFFER_SIZE (16)

#define AES_MAXKEYBITS  (256)
#define AES_MAXKEYBYTES (AES_MAXKEYBITS / 8)
#define AES_MAXROUNDS   14

/* Structure for AES key schedule information */
typedef struct 
{
    int enc_only;                              /* Context contains only encrypt schedule */
    int Nr;                                    /* Number of rounds */
    uint32_t ek[4 * (AES_MAXROUNDS + 1)];      /* Encrypt key schedule */
    uint32_t dk[4 * (AES_MAXROUNDS + 1)];      /* Decrypt key schedule */
} AES_ctx;

typedef AES_ctx rijndael_ctx;
#define pwuAESContextBuffer rijndael_ctx

/* High-level AES interface */
int  AES_set_key(AES_ctx *ctx, const u8 *key, int bits);
void AES_encrypt(const AES_ctx *ctx, const u8 *src, u8 *dst);
void AES_decrypt(const AES_ctx *ctx, const u8 *src, u8 *dst);
void AES_cbc_encrypt(AES_ctx *ctx, const u8 *src, u8 *dst, int size);
void AES_cbc_decrypt(AES_ctx *ctx, const u8 *src, u8 *dst, int size);
void AES_CMAC(AES_ctx *ctx, const unsigned char *input, int length, unsigned char *mac);

/* Rijndael compatibility interface */
int  rijndael_set_key(rijndael_ctx *ctx, const u8 *key, int bits);
int  rijndael_set_key_enc_only(rijndael_ctx *ctx, const u8 *key, int bits);
void rijndael_decrypt(const rijndael_ctx *ctx, const u8 *src, u8 *dst);
void rijndael_encrypt(const rijndael_ctx *ctx, const u8 *src, u8 *dst);
int  rijndaelKeySetupEnc(unsigned int rk[], const unsigned char cipherKey[], int keyBits);
void rijndaelEncrypt(const unsigned int rk[], int Nr, const u8 pt[16], u8 ct[16]);

#endif /* __RIJNDAEL_H */
