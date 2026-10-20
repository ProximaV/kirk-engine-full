#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../libkirk/kirk_engine.h"

#define MAX_NUM_IPLBLOCKS    (0x80)
#define MAX_IPL_SIZE         (0x80000)
#define IPL_BLOCK_SIZE       (0x1000)

#pragma pack(push, 1)
typedef struct
{
    u32 loadaddr;
    u32 blocksize;
    u32 entry;
    u32 checksum;
    u8 data[0xF50];
} IplBlock;
#pragma pack(pop)

static const unsigned char xorkey[64] =
{
    0x28, 0x34, 0x06, 0x24, 0x6A, 0x9B, 0x9C, 0x9F, 0x09, 0x5C, 0xF0, 0x2D, 0x98, 0x30, 0x73, 0x32, 
    0xEC, 0xAA, 0x97, 0xCB, 0xAA, 0xC7, 0x0B, 0x10, 0x12, 0x35, 0xE7, 0x7D, 0x84, 0xA9, 0xFD, 0x16, 
    0x91, 0x42, 0xDE, 0xB5, 0xEB, 0xD9, 0x09, 0x84, 0x6A, 0x18, 0x64, 0xD2, 0xFE, 0xB8, 0x1E, 0xCD, 
    0x07, 0x50, 0xD8, 0x63, 0x13, 0x0B, 0xF1, 0x90, 0x27, 0x9D, 0x46, 0xDB, 0xA0, 0x44, 0x9A, 0xF1, 
};

static void PrintKIRK1Header(const u8* buf)
{
    const KIRK_CMD1_HEADER* header = (const KIRK_CMD1_HEADER*)buf;
    printf("AES encrypted key:\n  ");
    for (int i = 0; i < 16; i++) printf("%02X", header->AES_key[i]);
    printf("\nCMAC encrypted key:\n  ");
    for (int i = 0; i < 16; i++) printf("%02X", header->CMAC_key[i]);
    printf("\nCMAC header hash:\n  ");
    for (int i = 0; i < 16; i++) printf("%02X", header->CMAC_header_hash[i]);
    printf("\nCMAC data hash:\n  ");
    for (int i = 0; i < 16; i++) printf("%02X", header->CMAC_data_hash[i]);
    printf("\nmode: %u, data_size: 0x%X, data_offset: 0x%X\n",
           header->mode, header->data_size, header->data_offset);
}

static int DecryptIplBlock(void *dst, const void *src)
{
    PrintKIRK1Header((const u8*)src);
    int ret = kirk_CMD1((u8*)dst, (const u8*)src);
    switch (ret) {
        case KIRK_OPERATION_SUCCESS:
            printf("Decrypt Success!\n\n");
            return 0;
        case KIRK_NOT_ENABLED:
            fprintf(stderr, "KIRK not enabled!\n");
            return -1;
        case KIRK_INVALID_MODE:
            fprintf(stderr, "Mode in header not CMD1\n");
            return -1;
        case KIRK_HEADER_HASH_INVALID:
            fprintf(stderr, "Header hash check failed\n");
            return -1;
        case KIRK_DATA_HASH_INVALID:
            fprintf(stderr, "Data hash check failed\n");
            return -1;
        case KIRK_DATA_SIZE_ZERO:
            fprintf(stderr, "Data size = 0\n");
            return -1;
        default:
            fprintf(stderr, "KIRK CMD1 returned error 0x%X\n", ret);
            return -1;
    }
}

static u32 safe_memcpy_checksum(uint8_t *dst, const uint8_t *src, uint32_t size)
{
    u32 checksum = 0;
    uint32_t words = size / 4;
    for (uint32_t i = 0; i < words; i++) {
        uint32_t val;
        memcpy(&val, src + i * 4, 4);
        memcpy(dst + i * 4, &val, 4);
        checksum += val;
    }
    uint32_t rem = size % 4;
    if (rem > 0) {
        uint32_t val = 0;
        memcpy(&val, src + words * 4, rem);
        memcpy(dst + words * 4, &val, rem);
        checksum += val;
    }
    return checksum;
}

static int decrypt_single_block(const uint8_t *in_buf, int size_enc, const char *out_path)
{
    uint8_t *work = (uint8_t*)malloc((size_t)size_enc);
    if (!work) {
        fprintf(stderr, "Error: out of memory allocating %d bytes\n", size_enc);
        return -1;
    }
    memcpy(work, in_buf, (size_t)size_enc);

    /* Apply Vita/F00D header XOR key */
    for (int i = 0; i < 0x40 && i < size_enc; i++) {
        work[i] ^= xorkey[i];
    }

    int result = kirk_CMD1(work, work);
    if (result != KIRK_OPERATION_SUCCESS) {
        free(work);
        return result;
    }

    FILE *out = fopen(out_path, "wb");
    if (!out) {
        fprintf(stderr, "Error: cannot open output file '%s' for writing\n", out_path);
        free(work);
        return -1;
    }

    size_t written = fwrite(work, 1, (size_t)size_enc, out);
    fclose(out);
    free(work);

    if (written != (size_t)size_enc) {
        fprintf(stderr, "Error: failed to write all decrypted bytes\n");
        return -1;
    }
    printf("IPL decrypted successfully as single block (0x%X bytes written).\n", size_enc);
    return 0;
}

static int decrypt_multi_block(const uint8_t *in_buf, int size_enc, const char *out_path)
{
    uint8_t block_buf[IPL_BLOCK_SIZE];
    IplBlock decblk;
    uint8_t *out_ipl = (uint8_t*)malloc(MAX_IPL_SIZE);
    if (!out_ipl) {
        fprintf(stderr, "Error: out of memory allocating IPL buffer\n");
        return -1;
    }

    uint32_t out_size = 0;
    uint32_t checksum = 0;
    int num_blocks = size_enc / IPL_BLOCK_SIZE;
    int success = 0;

    for (int i = 0; i < num_blocks; i++) {
        memcpy(block_buf, in_buf + i * IPL_BLOCK_SIZE, IPL_BLOCK_SIZE);

        /* Apply block XOR key (last 64 bytes of block) */
        for (int j = 0; j < 0x40; j++) {
            block_buf[j] ^= block_buf[0xFC0 + j];
        }

        if (DecryptIplBlock(&decblk, block_buf) != 0) {
            fprintf(stderr, "IPL block decryption failed at block %d\n", i);
            break;
        }

        if (decblk.checksum != checksum) {
            fprintf(stderr, "IPL block checksum failed at block %d: expected 0x%08X, got 0x%08X\n",
                    i, decblk.checksum, checksum);
            break;
        }

        if (decblk.loadaddr && decblk.blocksize > 0) {
            if (out_size + decblk.blocksize > MAX_IPL_SIZE) {
                fprintf(stderr, "IPL size exceeded MAX_IPL_SIZE\n");
                break;
            }
            checksum = safe_memcpy_checksum(out_ipl + out_size, decblk.data, decblk.blocksize);
            out_size += decblk.blocksize;
        }

        if (decblk.entry) {
            FILE *out = fopen(out_path, "wb");
            if (!out) {
                fprintf(stderr, "Error: cannot open output file '%s' for writing\n", out_path);
                break;
            }
            fwrite(out_ipl, 1, out_size, out);
            fclose(out);
            printf("IPL decrypted successfully (%u blocks, %u bytes written).\n", i + 1, out_size);
            success = 1;
            break;
        }
    }

    free(out_ipl);
    return success ? 0 : -1;
}

int main(int argc, char* argv[])
{
    if (argc < 3) {
        printf("KIRK Engine IPL Decrypter\n");
        printf("Usage: %s <input_file> <output_file> [--multi-block]\n", argv[0]);
        return 1;
    }

    int force_multi = (argc > 3 && strcmp(argv[3], "--multi-block") == 0);

    FILE *in = fopen(argv[1], "rb");
    if (!in) {
        fprintf(stderr, "Error: cannot open input file '%s'\n", argv[1]);
        return 1;
    }

    if (fseek(in, 0, SEEK_END) != 0) {
        fprintf(stderr, "Error: failed to seek in '%s'\n", argv[1]);
        fclose(in);
        return 1;
    }

    long file_size = ftell(in);
    if (file_size <= 0 || file_size > MAX_IPL_SIZE * 2) {
        fprintf(stderr, "Error: invalid file size %ld for '%s'\n", file_size, argv[1]);
        fclose(in);
        return 1;
    }
    rewind(in);

    int size_enc = (int)file_size;
    uint8_t *in_buf = (uint8_t*)malloc((size_t)size_enc);
    if (!in_buf) {
        fprintf(stderr, "Error: out of memory allocating %d bytes\n", size_enc);
        fclose(in);
        return 1;
    }

    if (fread(in_buf, 1, (size_t)size_enc, in) != (size_t)size_enc) {
        fprintf(stderr, "Error: failed to read full file '%s'\n", argv[1]);
        free(in_buf);
        fclose(in);
        return 1;
    }
    fclose(in);

    /* Initialize KIRK crypto engine */
    kirk_init();

    int ret = -1;
    if (force_multi) {
        ret = decrypt_multi_block(in_buf, size_enc, argv[2]);
    } else {
        /* Try single-block first */
        ret = decrypt_single_block(in_buf, size_enc, argv[2]);
        if (ret != 0 && size_enc >= IPL_BLOCK_SIZE) {
            printf("Single-block decrypt did not match, trying multi-block IPL...\n");
            ret = decrypt_multi_block(in_buf, size_enc, argv[2]);
        }
    }

    free(in_buf);
    return (ret == 0) ? 0 : 1;
}
