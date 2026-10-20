/* sha1.h : Implementation of the Secure Hash Algorithm (FIPS 180-1) */

#ifndef SHA1_H
#define SHA1_H

#include <stdint.h>
#include <stddef.h>

#ifndef _GLOBAL_H_
#define _GLOBAL_H_ 1

typedef unsigned char *POINTER;
typedef uint32_t UINT4;
typedef uint8_t BYTE;

#ifndef TRUE
  #define FALSE 0
  #define TRUE  (!FALSE)
#endif

#endif /* _GLOBAL_H_ */

typedef struct 
{
    uint32_t digest[5];        /* Message digest (A, B, C, D, E) */
    uint32_t countLo, countHi; /* 64-bit bit count */
    uint32_t data[16];         /* 512-bit SHS data buffer */
    int Endianness;            /* Kept for struct layout compatibility */
} SHA_CTX;

void SHAInit(SHA_CTX *shsInfo);
void SHAUpdate(SHA_CTX *shsInfo, const BYTE *buffer, int count);
void SHAFinal(BYTE *output, SHA_CTX *shsInfo);
void endianTest(int *endianness);

#endif /* SHA1_H */
