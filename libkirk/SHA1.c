/* sha1.c : Implementation of the Secure Hash Algorithm (FIPS 180-1) */

#include "SHA1.h"
#include <stdio.h>
#include <string.h>

#define SHS_DATASIZE    64
#define SHS_DIGESTSIZE  20

/* SHS nonlinear functions */
#define f1(x, y, z)   ((z) ^ ((x) & ((y) ^ (z))))          /* Rounds  0-19 */
#define f2(x, y, z)   ((x) ^ (y) ^ (z))                    /* Rounds 20-39 */
#define f3(x, y, z)   (((x) & (y)) | ((z) & ((x) | (y))))  /* Rounds 40-59 */
#define f4(x, y, z)   ((x) ^ (y) ^ (z))                    /* Rounds 60-79 */

/* Round constants */
#define K1  0x5A827999U
#define K2  0x6ED9EBA1U
#define K3  0x8F1BBCDCU
#define K4  0xCA62C1D6U

/* Initial hash values */
#define H0INIT 0x67452301U
#define H1INIT 0xEFCDAB89U
#define H2INIT 0x98BADCFEU
#define H3INIT 0x10325476U
#define H4INIT 0xC3D2E1F0U

/* 32-bit rotate left */
#define ROTL(n, X) (((X) << (n)) | ((X) >> (32 - (n))))

#define expand(W, i) (W[(i) & 15] = ROTL(1, (W[(i) & 15] ^ W[((i) - 14) & 15] ^ \
                                            W[((i) - 8) & 15] ^ W[((i) - 3) & 15])))

#define subRound(a, b, c, d, e, f, k, data) \
    (e += ROTL(5, a) + f(b, c, d) + (k) + (data), b = ROTL(30, b))

static inline uint32_t bswap32(uint32_t v)
{
    return ((v & 0x000000FFU) << 24) |
           ((v & 0x0000FF00U) << 8)  |
           ((v & 0x00FF0000U) >> 8)  |
           ((v & 0xFF000000U) >> 24);
}

static void longReverse(uint32_t *buffer, int byteCount, int Endianness)
{
    if (Endianness == TRUE) return;
    int words = byteCount / (int)sizeof(uint32_t);
    for (int i = 0; i < words; i++) {
        buffer[i] = bswap32(buffer[i]);
    }
}

static void SHSTransform(uint32_t *digest, const uint32_t *data)
{
    uint32_t A = digest[0];
    uint32_t B = digest[1];
    uint32_t C = digest[2];
    uint32_t D = digest[3];
    uint32_t E = digest[4];
    uint32_t eData[16];

    memcpy(eData, data, SHS_DATASIZE);

    /* Rounds 0 - 19 */
    subRound(A, B, C, D, E, f1, K1, eData[ 0]);
    subRound(E, A, B, C, D, f1, K1, eData[ 1]);
    subRound(D, E, A, B, C, f1, K1, eData[ 2]);
    subRound(C, D, E, A, B, f1, K1, eData[ 3]);
    subRound(B, C, D, E, A, f1, K1, eData[ 4]);
    subRound(A, B, C, D, E, f1, K1, eData[ 5]);
    subRound(E, A, B, C, D, f1, K1, eData[ 6]);
    subRound(D, E, A, B, C, f1, K1, eData[ 7]);
    subRound(C, D, E, A, B, f1, K1, eData[ 8]);
    subRound(B, C, D, E, A, f1, K1, eData[ 9]);
    subRound(A, B, C, D, E, f1, K1, eData[10]);
    subRound(E, A, B, C, D, f1, K1, eData[11]);
    subRound(D, E, A, B, C, f1, K1, eData[12]);
    subRound(C, D, E, A, B, f1, K1, eData[13]);
    subRound(B, C, D, E, A, f1, K1, eData[14]);
    subRound(A, B, C, D, E, f1, K1, eData[15]);
    subRound(E, A, B, C, D, f1, K1, expand(eData, 16));
    subRound(D, E, A, B, C, f1, K1, expand(eData, 17));
    subRound(C, D, E, A, B, f1, K1, expand(eData, 18));
    subRound(B, C, D, E, A, f1, K1, expand(eData, 19));

    /* Rounds 20 - 39 */
    subRound(A, B, C, D, E, f2, K2, expand(eData, 20));
    subRound(E, A, B, C, D, f2, K2, expand(eData, 21));
    subRound(D, E, A, B, C, f2, K2, expand(eData, 22));
    subRound(C, D, E, A, B, f2, K2, expand(eData, 23));
    subRound(B, C, D, E, A, f2, K2, expand(eData, 24));
    subRound(A, B, C, D, E, f2, K2, expand(eData, 25));
    subRound(E, A, B, C, D, f2, K2, expand(eData, 26));
    subRound(D, E, A, B, C, f2, K2, expand(eData, 27));
    subRound(C, D, E, A, B, f2, K2, expand(eData, 28));
    subRound(B, C, D, E, A, f2, K2, expand(eData, 29));
    subRound(A, B, C, D, E, f2, K2, expand(eData, 30));
    subRound(E, A, B, C, D, f2, K2, expand(eData, 31));
    subRound(D, E, A, B, C, f2, K2, expand(eData, 32));
    subRound(C, D, E, A, B, f2, K2, expand(eData, 33));
    subRound(B, C, D, E, A, f2, K2, expand(eData, 34));
    subRound(A, B, C, D, E, f2, K2, expand(eData, 35));
    subRound(E, A, B, C, D, f2, K2, expand(eData, 36));
    subRound(D, E, A, B, C, f2, K2, expand(eData, 37));
    subRound(C, D, E, A, B, f2, K2, expand(eData, 38));
    subRound(B, C, D, E, A, f2, K2, expand(eData, 39));

    /* Rounds 40 - 59 */
    subRound(A, B, C, D, E, f3, K3, expand(eData, 40));
    subRound(E, A, B, C, D, f3, K3, expand(eData, 41));
    subRound(D, E, A, B, C, f3, K3, expand(eData, 42));
    subRound(C, D, E, A, B, f3, K3, expand(eData, 43));
    subRound(B, C, D, E, A, f3, K3, expand(eData, 44));
    subRound(A, B, C, D, E, f3, K3, expand(eData, 45));
    subRound(E, A, B, C, D, f3, K3, expand(eData, 46));
    subRound(D, E, A, B, C, f3, K3, expand(eData, 47));
    subRound(C, D, E, A, B, f3, K3, expand(eData, 48));
    subRound(B, C, D, E, A, f3, K3, expand(eData, 49));
    subRound(A, B, C, D, E, f3, K3, expand(eData, 50));
    subRound(E, A, B, C, D, f3, K3, expand(eData, 51));
    subRound(D, E, A, B, C, f3, K3, expand(eData, 52));
    subRound(C, D, E, A, B, f3, K3, expand(eData, 53));
    subRound(B, C, D, E, A, f3, K3, expand(eData, 54));
    subRound(A, B, C, D, E, f3, K3, expand(eData, 55));
    subRound(E, A, B, C, D, f3, K3, expand(eData, 56));
    subRound(D, E, A, B, C, f3, K3, expand(eData, 57));
    subRound(C, D, E, A, B, f3, K3, expand(eData, 58));
    subRound(B, C, D, E, A, f3, K3, expand(eData, 59));

    /* Rounds 60 - 79 */
    subRound(A, B, C, D, E, f4, K4, expand(eData, 60));
    subRound(E, A, B, C, D, f4, K4, expand(eData, 61));
    subRound(D, E, A, B, C, f4, K4, expand(eData, 62));
    subRound(C, D, E, A, B, f4, K4, expand(eData, 63));
    subRound(B, C, D, E, A, f4, K4, expand(eData, 64));
    subRound(A, B, C, D, E, f4, K4, expand(eData, 65));
    subRound(E, A, B, C, D, f4, K4, expand(eData, 66));
    subRound(D, E, A, B, C, f4, K4, expand(eData, 67));
    subRound(C, D, E, A, B, f4, K4, expand(eData, 68));
    subRound(B, C, D, E, A, f4, K4, expand(eData, 69));
    subRound(A, B, C, D, E, f4, K4, expand(eData, 70));
    subRound(E, A, B, C, D, f4, K4, expand(eData, 71));
    subRound(D, E, A, B, C, f4, K4, expand(eData, 72));
    subRound(C, D, E, A, B, f4, K4, expand(eData, 73));
    subRound(B, C, D, E, A, f4, K4, expand(eData, 74));
    subRound(A, B, C, D, E, f4, K4, expand(eData, 75));
    subRound(E, A, B, C, D, f4, K4, expand(eData, 76));
    subRound(D, E, A, B, C, f4, K4, expand(eData, 77));
    subRound(C, D, E, A, B, f4, K4, expand(eData, 78));
    subRound(B, C, D, E, A, f4, K4, expand(eData, 79));

    digest[0] += A;
    digest[1] += B;
    digest[2] += C;
    digest[3] += D;
    digest[4] += E;
}

void SHAInit(SHA_CTX *shsInfo)
{
    if (!shsInfo) return;
    endianTest(&shsInfo->Endianness);
    shsInfo->digest[0] = H0INIT;
    shsInfo->digest[1] = H1INIT;
    shsInfo->digest[2] = H2INIT;
    shsInfo->digest[3] = H3INIT;
    shsInfo->digest[4] = H4INIT;
    shsInfo->countLo = 0;
    shsInfo->countHi = 0;
    memset(shsInfo->data, 0, sizeof(shsInfo->data));
}

void SHAUpdate(SHA_CTX *shsInfo, const BYTE *buffer, int count)
{
    if (!shsInfo || !buffer || count <= 0) return;

    uint32_t tmp = shsInfo->countLo;
    if ((shsInfo->countLo = tmp + ((uint32_t)count << 3)) < tmp)
        shsInfo->countHi++;
    shsInfo->countHi += (uint32_t)((unsigned int)count >> 29);

    int dataCount = (int)(tmp >> 3) & 0x3F;

    if (dataCount)
    {
        BYTE *p = (BYTE *)shsInfo->data + dataCount;
        dataCount = SHS_DATASIZE - dataCount;
        if (count < dataCount)
        {
            memcpy(p, buffer, count);
            return;
        }
        memcpy(p, buffer, dataCount);
        longReverse(shsInfo->data, SHS_DATASIZE, shsInfo->Endianness);
        SHSTransform(shsInfo->digest, shsInfo->data);
        buffer += dataCount;
        count -= dataCount;
    }

    while (count >= SHS_DATASIZE)
    {
        memcpy(shsInfo->data, buffer, SHS_DATASIZE);
        longReverse(shsInfo->data, SHS_DATASIZE, shsInfo->Endianness);
        SHSTransform(shsInfo->digest, shsInfo->data);
        buffer += SHS_DATASIZE;
        count -= SHS_DATASIZE;
    }

    if (count > 0)
    {
        memcpy(shsInfo->data, buffer, count);
    }
}

void SHAFinal(BYTE *output, SHA_CTX *shsInfo)
{
    if (!shsInfo) return;

    int count = (int)(shsInfo->countLo >> 3) & 0x3F;
    BYTE *dataPtr = (BYTE *)shsInfo->data + count;
    *dataPtr++ = 0x80;

    count = SHS_DATASIZE - 1 - count;

    if (count < 8)
    {
        memset(dataPtr, 0, count);
        longReverse(shsInfo->data, SHS_DATASIZE, shsInfo->Endianness);
        SHSTransform(shsInfo->digest, shsInfo->data);
        memset(shsInfo->data, 0, SHS_DATASIZE - 8);
    }
    else
    {
        memset(dataPtr, 0, count - 8);
    }

    shsInfo->data[14] = shsInfo->countHi;
    shsInfo->data[15] = shsInfo->countLo;

    longReverse(shsInfo->data, SHS_DATASIZE - 8, shsInfo->Endianness);
    SHSTransform(shsInfo->digest, shsInfo->data);

    if (output)
    {
        for (int i = 0, j = 0; j < SHS_DIGESTSIZE; i++, j += 4)
        {
            output[j    ] = (BYTE)((shsInfo->digest[i] >> 24) & 0xFF);
            output[j + 1] = (BYTE)((shsInfo->digest[i] >> 16) & 0xFF);
            output[j + 2] = (BYTE)((shsInfo->digest[i] >>  8) & 0xFF);
            output[j + 3] = (BYTE)( shsInfo->digest[i]        & 0xFF);
        }
    }

    /* Zeroise sensitive context securely using full struct size */
    memset(shsInfo, 0, sizeof(*shsInfo));
}

void endianTest(int *endianness)
{
    if (!endianness) return;
    const uint32_t test_val = 0x01020304U;
    const uint8_t *byte_ptr = (const uint8_t *)&test_val;
    *endianness = (byte_ptr[0] == 0x01) ? TRUE : FALSE;
}
