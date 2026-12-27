/*
    KIRK-ENGINE: An Open-Source implementation of KIRK (PSP crypto engine) algorithms and keys.
    Includes additional routines for hash forging and custom encryption.
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kirk_engine.h"
#include "ecdsa.h"
#include "AES.h"
#include "SHA1.h"

/* ------------------------- KEY VAULT ------------------------- */
static const u8 keyvault[0x84][0x10] =
{
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, // UNKNOWN KBOOTI CMAC KEY
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, // UNKNOWN KBOOTI BODY KEY
    {0x98, 0xC9, 0x40, 0x97, 0x5C, 0x1D, 0x10, 0xE8, 0x7F, 0xE6, 0x0E, 0xA3, 0xFD, 0x03, 0xA8, 0xBA}, // KIRK 1 KEY
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, // UNKNOWN KIRK 2 KEY
    {0x2C, 0x92, 0xE5, 0x90, 0x2B, 0x86, 0xC1, 0x06, 0xB7, 0x2E, 0xEA, 0x6C, 0xD4, 0xEC, 0x72, 0x48},
    {0x05, 0x8D, 0xC8, 0x0B, 0x33, 0xA5, 0xBF, 0x9D, 0x56, 0x98, 0xFA, 0xE0, 0xD3, 0x71, 0x5E, 0x1F},
    {0xB8, 0x13, 0xC3, 0x5E, 0xC6, 0x44, 0x41, 0xE3, 0xDC, 0x3C, 0x16, 0xF5, 0xB4, 0x5E, 0x64, 0x84},
    {0x98, 0x02, 0xC4, 0xE6, 0xEC, 0x9E, 0x9E, 0x2F, 0xFC, 0x63, 0x4C, 0xE4, 0x2F, 0xBB, 0x46, 0x68},
    {0x99, 0x24, 0x4C, 0xD2, 0x58, 0xF5, 0x1B, 0xCB, 0xB0, 0x61, 0x9C, 0xA7, 0x38, 0x30, 0x07, 0x5F},
    {0x02, 0x25, 0xD7, 0xBA, 0x63, 0xEC, 0xB9, 0x4A, 0x9D, 0x23, 0x76, 0x01, 0xB3, 0xF6, 0xAC, 0x17},
    {0x60, 0x99, 0xF2, 0x81, 0x70, 0x56, 0x0E, 0x5F, 0x74, 0x7C, 0xB5, 0x20, 0xC0, 0xCD, 0xC2, 0x3C},
    {0x76, 0x36, 0x8B, 0x43, 0x8F, 0x77, 0xD8, 0x7E, 0xFE, 0x5F, 0xB6, 0x11, 0x59, 0x39, 0x88, 0x5C},
    {0x14, 0xA1, 0x15, 0xEB, 0x43, 0x4A, 0x1B, 0xA4, 0x90, 0x5E, 0x03, 0xB6, 0x17, 0xA1, 0x5C, 0x04},
    {0xE6, 0x58, 0x03, 0xD9, 0xA7, 0x1A, 0xA8, 0x7F, 0x05, 0x9D, 0x22, 0x9D, 0xAF, 0x54, 0x53, 0xD0},
    {0xBA, 0x34, 0x80, 0xB4, 0x28, 0xA7, 0xCA, 0x5F, 0x21, 0x64, 0x12, 0xF7, 0x0F, 0xBB, 0x73, 0x23},
    {0x72, 0xAD, 0x35, 0xAC, 0x9A, 0xC3, 0x13, 0x0A, 0x77, 0x8C, 0xB1, 0x9D, 0x88, 0x55, 0x0B, 0x0C},
    {0x84, 0x85, 0xC8, 0x48, 0x75, 0x08, 0x43, 0xBC, 0x9B, 0x9A, 0xEC, 0xA7, 0x9C, 0x7F, 0x60, 0x18},
    {0xB5, 0xB1, 0x6E, 0xDE, 0x23, 0xA9, 0x7B, 0x0E, 0xA1, 0x7C, 0xDB, 0xA2, 0xDC, 0xDE, 0xC4, 0x6E},
    {0xC8, 0x71, 0xFD, 0xB3, 0xBC, 0xC5, 0xD2, 0xF2, 0xE2, 0xD7, 0x72, 0x9D, 0xDF, 0x82, 0x68, 0x82},
    {0x0A, 0xBB, 0x33, 0x6C, 0x96, 0xD4, 0xCD, 0xD8, 0xCB, 0x5F, 0x4B, 0xE0, 0xBA, 0xDB, 0x9E, 0x03},
    {0x32, 0x29, 0x5B, 0xD5, 0xEA, 0xF7, 0xA3, 0x42, 0x16, 0xC8, 0x8E, 0x48, 0xFF, 0x50, 0xD3, 0x71},
    {0x46, 0xF2, 0x5E, 0x8E, 0x4D, 0x2A, 0xA5, 0x40, 0x73, 0x0B, 0xC4, 0x6E, 0x47, 0xEE, 0x6F, 0x0A},
    {0x5D, 0xC7, 0x11, 0x39, 0xD0, 0x19, 0x38, 0xBC, 0x02, 0x7F, 0xDD, 0xDC, 0xB0, 0x83, 0x7D, 0x9D},
    {0x51, 0xDD, 0x65, 0xF0, 0x71, 0xA4, 0xE5, 0xEA, 0x6A, 0xAF, 0x12, 0x19, 0x41, 0x29, 0xB8, 0xF4},
    {0x03, 0x76, 0x3C, 0x68, 0x65, 0xC6, 0x9B, 0x0F, 0xFE, 0x8F, 0xD8, 0xEE, 0xA4, 0x36, 0x16, 0xA0},
    {0x7D, 0x50, 0xB8, 0x5C, 0xAF, 0x67, 0x69, 0xF0, 0xE5, 0x4A, 0xA8, 0x09, 0x8B, 0x0E, 0xBE, 0x1C},
    {0x72, 0x68, 0x4B, 0x32, 0xAC, 0x3B, 0x33, 0x2F, 0x2A, 0x7A, 0xFC, 0x9E, 0x14, 0xD5, 0x6F, 0x6B},
    {0x20, 0x1D, 0x31, 0x96, 0x4A, 0xD9, 0x9F, 0xBF, 0x32, 0xD5, 0xD6, 0x1C, 0x49, 0x1B, 0xD9, 0xFC},
    {0xF8, 0xD8, 0x44, 0x63, 0xD6, 0x10, 0xD1, 0x2A, 0x44, 0x8E, 0x96, 0x90, 0xA6, 0xBB, 0x0B, 0xAD},
    {0x5C, 0xD4, 0x05, 0x7F, 0xA1, 0x30, 0x60, 0x44, 0x0A, 0xD9, 0xB6, 0x74, 0x5F, 0x24, 0x4F, 0x4E},
    {0xF4, 0x8A, 0xD6, 0x78, 0x59, 0x9C, 0x22, 0xC1, 0xD4, 0x11, 0x93, 0x3D, 0xF8, 0x45, 0xB8, 0x93},
    {0xCA, 0xE7, 0xD2, 0x87, 0xA2, 0xEC, 0xC1, 0xCD, 0x94, 0x54, 0x2B, 0x5E, 0x1D, 0x94, 0x88, 0xB2},
    {0xDE, 0x26, 0xD3, 0x7A, 0x39, 0x95, 0x6C, 0x2A, 0xD8, 0xC3, 0xA6, 0xAF, 0x21, 0xEB, 0xB3, 0x01},
    {0x7C, 0xB6, 0x8B, 0x4D, 0xA3, 0x8D, 0x1D, 0xD9, 0x32, 0x67, 0x9C, 0xA9, 0x9F, 0xFB, 0x28, 0x52},
    {0xA0, 0xB5, 0x56, 0xB4, 0x69, 0xAB, 0x36, 0x8F, 0x36, 0xDE, 0xC9, 0x09, 0x2E, 0xCB, 0x41, 0xB1},
    {0x93, 0x9D, 0xE1, 0x9B, 0x72, 0x5F, 0xEE, 0xE2, 0x45, 0x2A, 0xBC, 0x17, 0x06, 0xD1, 0x47, 0x69},
    {0xA4, 0xA4, 0xE6, 0x21, 0x38, 0x2E, 0xF1, 0xAF, 0x7B, 0x17, 0x7A, 0xE8, 0x42, 0xAD, 0x00, 0x31},
    {0xC3, 0x7F, 0x13, 0xE8, 0xCF, 0x84, 0xDB, 0x34, 0x74, 0x7B, 0xC3, 0xA0, 0xF1, 0x9D, 0x3A, 0x73},
    {0x2B, 0xF7, 0x83, 0x8A, 0xD8, 0x98, 0xE9, 0x5F, 0xA5, 0xF9, 0x01, 0xDA, 0x61, 0xFE, 0x35, 0xBB},
    {0xC7, 0x04, 0x62, 0x1E, 0x71, 0x4A, 0x66, 0xEA, 0x62, 0xE0, 0x4B, 0x20, 0x3D, 0xB8, 0xC2, 0xE5},
    {0xC9, 0x33, 0x85, 0x9A, 0xAB, 0x00, 0xCD, 0xCE, 0x4D, 0x8B, 0x8E, 0x9F, 0x3D, 0xE6, 0xC0, 0x0F},
    {0x18, 0x42, 0x56, 0x1F, 0x2B, 0x5F, 0x34, 0xE3, 0x51, 0x3E, 0xB7, 0x89, 0x77, 0x43, 0x1A, 0x65},
    {0xDC, 0xB0, 0xA0, 0x06, 0x5A, 0x50, 0xA1, 0x4E, 0x59, 0xAC, 0x97, 0x3F, 0x17, 0x58, 0xA3, 0xA3},
    {0xC4, 0xDB, 0xAE, 0x83, 0xE2, 0x9C, 0xF2, 0x54, 0xA3, 0xDD, 0x37, 0x4E, 0x80, 0x7B, 0xF4, 0x25},
    {0xBF, 0xAE, 0xEB, 0x49, 0x82, 0x65, 0xC5, 0x7C, 0x64, 0xB8, 0xC1, 0x7E, 0x19, 0x06, 0x44, 0x09},
    {0x79, 0x7C, 0xEC, 0xC3, 0xB3, 0xEE, 0x0A, 0xC0, 0x3B, 0xD8, 0xE6, 0xC1, 0xE0, 0xA8, 0xB1, 0xA4},
    {0x75, 0x34, 0xFE, 0x0B, 0xD6, 0xD0, 0xC2, 0x8D, 0x68, 0xD4, 0xE0, 0x2A, 0xE7, 0xD5, 0xD1, 0x55},
    {0xFA, 0xB3, 0x53, 0x26, 0x97, 0x4F, 0x4E, 0xDF, 0xE4, 0xC3, 0xA8, 0x14, 0xC3, 0x2F, 0x0F, 0x88},
    {0xEC, 0x97, 0xB3, 0x86, 0xB4, 0x33, 0xC6, 0xBF, 0x4E, 0x53, 0x9D, 0x95, 0xEB, 0xB9, 0x79, 0xE4},
    {0xB3, 0x20, 0xA2, 0x04, 0xCF, 0x48, 0x06, 0x29, 0xB5, 0xDD, 0x8E, 0xFC, 0x98, 0xD4, 0x17, 0x7B},
    {0x5D, 0xFC, 0x0D, 0x4F, 0x2C, 0x39, 0xDA, 0x68, 0x4A, 0x33, 0x74, 0xED, 0x49, 0x58, 0xA7, 0x3A},
    {0xD7, 0x5A, 0x54, 0x22, 0xCE, 0xD9, 0xA3, 0xD6, 0x2B, 0x55, 0x7D, 0x8D, 0xE8, 0xBE, 0xC7, 0xEC},
    {0x6B, 0x4A, 0xEE, 0x43, 0x45, 0xAE, 0x70, 0x07, 0xCF, 0x8D, 0xCF, 0x4E, 0x4A, 0xE9, 0x3C, 0xFA},
    {0x2B, 0x52, 0x2F, 0x66, 0x4C, 0x2D, 0x11, 0x4C, 0xFE, 0x61, 0x31, 0x8C, 0x56, 0x78, 0x4E, 0xA6},
    {0x3A, 0xA3, 0x4E, 0x44, 0xC6, 0x6F, 0xAF, 0x7B, 0xFA, 0xE5, 0x53, 0x27, 0xEF, 0xCF, 0xCC, 0x24},
    {0x2B, 0x5C, 0x78, 0xBF, 0xC3, 0x8E, 0x49, 0x9D, 0x41, 0xC3, 0x3C, 0x5C, 0x7B, 0x27, 0x96, 0xCE},
    {0xF3, 0x7E, 0xEA, 0xD2, 0xC0, 0xC8, 0x23, 0x1D, 0xA9, 0x9B, 0xFA, 0x49, 0x5D, 0xB7, 0x08, 0x1B},
    {0x70, 0x8D, 0x4E, 0x6F, 0xD1, 0xF6, 0x6F, 0x1D, 0x1E, 0x1F, 0xCB, 0x02, 0xF9, 0xB3, 0x99, 0x26},
    {0x0F, 0x67, 0x16, 0xE1, 0x80, 0x69, 0x9C, 0x51, 0xFC, 0xC7, 0xAD, 0x6E, 0x4F, 0xB8, 0x46, 0xC9},
    {0x56, 0x0A, 0x49, 0x4A, 0x84, 0x4C, 0x8E, 0xD9, 0x82, 0xEE, 0x0B, 0x6D, 0xC5, 0x7D, 0x20, 0x8D},
    {0x12, 0x46, 0x8D, 0x7E, 0x1C, 0x42, 0x20, 0x9B, 0xBA, 0x54, 0x26, 0x83, 0x5E, 0xB0, 0x33, 0x03},
    {0xC4, 0x3B, 0xB6, 0xD6, 0x53, 0xEE, 0x67, 0x49, 0x3E, 0xA9, 0x5F, 0xBC, 0x0C, 0xED, 0x6F, 0x8A},
    {0x2C, 0xC3, 0xCF, 0x8C, 0x28, 0x78, 0xA5, 0xA6, 0x63, 0xE2, 0xAF, 0x2D, 0x71, 0x5E, 0x86, 0xBA},
    {0x83, 0x3D, 0xA7, 0x0C, 0xED, 0x6A, 0x20, 0x12, 0xD1, 0x96, 0xE6, 0xFE, 0x5C, 0x4D, 0x37, 0xC5},
    {0xC7, 0x43, 0xD0, 0x67, 0x42, 0xEE, 0x90, 0xB8, 0xCA, 0x75, 0x50, 0x35, 0x20, 0xAD, 0xBC, 0xCE},
    {0x8A, 0xE3, 0x66, 0x3F, 0x8D, 0x9E, 0x82, 0xA1, 0xED, 0xE6, 0x8C, 0x9C, 0xE8, 0x25, 0x6D, 0xAA},
    {0x7F, 0xC9, 0x6F, 0x0B, 0xB1, 0x48, 0x5C, 0xA5, 0x5D, 0xD3, 0x64, 0xB7, 0x7A, 0xF5, 0xE4, 0xEA},
    {0x91, 0xB7, 0x65, 0x78, 0x8B, 0xCB, 0x8B, 0xD4, 0x02, 0xED, 0x55, 0x3A, 0x66, 0x62, 0xD0, 0xAD},
    {0x28, 0x24, 0xF9, 0x10, 0x1B, 0x8D, 0x0F, 0x7B, 0x6E, 0xB2, 0x63, 0xB5, 0xB5, 0x5B, 0x2E, 0xBB},
    {0x30, 0xE2, 0x57, 0x5D, 0xE0, 0xA2, 0x49, 0xCE, 0xE8, 0xCF, 0x2B, 0x5E, 0x4D, 0x9F, 0x52, 0xC7},
    {0x5E, 0xE5, 0x04, 0x39, 0x62, 0x32, 0x02, 0xFA, 0x85, 0x39, 0x3F, 0x72, 0xBB, 0x77, 0xFD, 0x1A},
    {0xF8, 0x81, 0x74, 0xB1, 0xBD, 0xE9, 0xBF, 0xDD, 0x45, 0xE2, 0xF5, 0x55, 0x89, 0xCF, 0x46, 0xAB},
    {0x7D, 0xF4, 0x92, 0x65, 0xE3, 0xFA, 0xD6, 0x78, 0xD6, 0xFE, 0x78, 0xAD, 0xBB, 0x3D, 0xFB, 0x63},
    {0x74, 0x7F, 0xD6, 0x2D, 0xC7, 0xA1, 0xCA, 0x96, 0xE2, 0x7A, 0xCE, 0xFF, 0xAA, 0x72, 0x3F, 0xF7},
    {0x1E, 0x58, 0xEB, 0xD0, 0x65, 0xBB, 0xF1, 0x68, 0xC5, 0xBD, 0xF7, 0x46, 0xBA, 0x7B, 0xE1, 0x00},
    {0x24, 0x34, 0x7D, 0xAF, 0x5E, 0x4B, 0x35, 0x72, 0x7A, 0x52, 0x27, 0x6B, 0xA0, 0x54, 0x74, 0xDB},
    {0x09, 0xB1, 0xC7, 0x05, 0xC3, 0x5F, 0x53, 0x66, 0x77, 0xC0, 0xEB, 0x36, 0x77, 0xDF, 0x83, 0x07},
    {0xCC, 0xBE, 0x61, 0x5C, 0x05, 0xA2, 0x00, 0x33, 0x37, 0x8E, 0x59, 0x64, 0xA7, 0xDD, 0x70, 0x3D},
    {0x0D, 0x47, 0x50, 0xBB, 0xFC, 0xB0, 0x02, 0x81, 0x30, 0xE1, 0x84, 0xDE, 0xA8, 0xD4, 0x84, 0x13},
    {0x0C, 0xFD, 0x67, 0x9A, 0xF9, 0xB4, 0x72, 0x4F, 0xD7, 0x8D, 0xD6, 0xE9, 0x96, 0x42, 0x28, 0x8B},
    {0x7A, 0xD3, 0x1A, 0x8B, 0x4B, 0xEF, 0xC2, 0xC2, 0xB3, 0x99, 0x01, 0xA9, 0xFE, 0x76, 0xB9, 0x87},
    {0xBE, 0x78, 0x78, 0x17, 0xC7, 0xF1, 0x6F, 0x1A, 0xE0, 0xEF, 0x3B, 0xDE, 0x4C, 0xC2, 0xD7, 0x86},
    {0x7C, 0xD8, 0xB8, 0x91, 0x91, 0x0A, 0x43, 0x14, 0xD0, 0x53, 0x3D, 0xD8, 0x4C, 0x45, 0xBE, 0x16},
    {0x32, 0x72, 0x2C, 0x88, 0x07, 0xCF, 0x35, 0x7D, 0x4A, 0x2F, 0x51, 0x19, 0x44, 0xAE, 0x68, 0xDA},
    {0x7E, 0x6B, 0xBF, 0xF6, 0xF6, 0x87, 0xB8, 0x98, 0xEE, 0xB5, 0x1B, 0x32, 0x16, 0xE4, 0x6E, 0x5D},
    {0x08, 0xEA, 0x5A, 0x83, 0x49, 0xB5, 0x9D, 0xB5, 0x3E, 0x07, 0x79, 0xB1, 0x9A, 0x59, 0xA3, 0x54},
    {0xF3, 0x12, 0x81, 0xBF, 0xE6, 0x9F, 0x51, 0xD1, 0x64, 0x08, 0x25, 0x21, 0xFF, 0xBB, 0x22, 0x61},
    {0xAF, 0xFE, 0x8E, 0xB1, 0x3D, 0xD1, 0x7E, 0xD8, 0x0A, 0x61, 0x24, 0x1C, 0x95, 0x92, 0x56, 0xB6},
    {0x92, 0xCD, 0xB4, 0xC2, 0x5B, 0xF2, 0x35, 0x5A, 0x23, 0x09, 0xE8, 0x19, 0xC9, 0x14, 0x42, 0x35},
    {0xE1, 0xC6, 0x5B, 0x22, 0x6B, 0xE1, 0xDA, 0x02, 0xBA, 0x18, 0xFA, 0x21, 0x34, 0x9E, 0xF9, 0x6D},
    {0x14, 0xEC, 0x76, 0xCE, 0x97, 0xF3, 0x8A, 0x0A, 0x34, 0x50, 0x6C, 0x53, 0x9A, 0x5C, 0x9A, 0xB4},
    {0x1C, 0x9B, 0xC4, 0x90, 0xE3, 0x06, 0x64, 0x81, 0xFA, 0x59, 0xFD, 0xB6, 0x00, 0xBB, 0x28, 0x70},
    {0x43, 0xA5, 0xCA, 0xCC, 0x0D, 0x6C, 0x2D, 0x3F, 0x2B, 0xD9, 0x89, 0x67, 0x6B, 0x3F, 0x7F, 0x57},
    {0x00, 0xEF, 0xFD, 0x18, 0x08, 0xA4, 0x05, 0x89, 0x3C, 0x38, 0xFB, 0x25, 0x72, 0x70, 0x61, 0x06},
    {0xEE, 0xAF, 0x49, 0xE0, 0x09, 0x87, 0x9B, 0xEF, 0xAA, 0xD6, 0x32, 0x6A, 0x32, 0x13, 0xC4, 0x29},
    {0x8D, 0x26, 0xB9, 0x0F, 0x43, 0x1D, 0xBB, 0x08, 0xDB, 0x1D, 0xDA, 0xC5, 0xB5, 0x2C, 0x92, 0xED},
    {0x57, 0x7C, 0x30, 0x60, 0xAE, 0x6E, 0xBE, 0xAE, 0x3A, 0xAB, 0x18, 0x19, 0xC5, 0x71, 0x68, 0x0B},
    {0x11, 0x5A, 0x5D, 0x20, 0xD5, 0x3A, 0x8D, 0xD3, 0x9C, 0xC5, 0xAF, 0x41, 0x0F, 0x0F, 0x18, 0x6F},
    {0x0D, 0x4D, 0x51, 0xAB, 0x23, 0x79, 0xBF, 0x80, 0x3A, 0xBF, 0xB9, 0x0E, 0x75, 0xFC, 0x14, 0xBF},
    {0x99, 0x93, 0xDA, 0x3E, 0x7D, 0x2E, 0x5B, 0x15, 0xF2, 0x52, 0xA4, 0xE6, 0x6B, 0xB8, 0x5A, 0x98},
    {0xF4, 0x28, 0x30, 0xA5, 0xFB, 0x0D, 0x8D, 0x76, 0x0E, 0xA6, 0x71, 0xC2, 0x2B, 0xDE, 0x66, 0x9D},
    {0xFB, 0x5F, 0xEB, 0x7F, 0xC7, 0xDC, 0xDD, 0x69, 0x37, 0x01, 0x97, 0x9B, 0x29, 0x03, 0x5C, 0x47},
    {0x02, 0x32, 0x6A, 0xE7, 0xD3, 0x96, 0xCE, 0x7F, 0x1C, 0x41, 0x9D, 0xD6, 0x52, 0x07, 0xED, 0x09},
    {0x9C, 0x9B, 0x13, 0x72, 0xF8, 0xC6, 0x40, 0xCF, 0x1C, 0x62, 0xF5, 0xD5, 0x92, 0xDD, 0xB5, 0x82},
    {0x03, 0xB3, 0x02, 0xE8, 0x5F, 0xF3, 0x81, 0xB1, 0x3B, 0x8D, 0xAA, 0x2A, 0x90, 0xFF, 0x5E, 0x61},
    {0xBC, 0xD7, 0xF9, 0xD3, 0x2F, 0xAC, 0xF8, 0x47, 0xC0, 0xFB, 0x4D, 0x2F, 0x30, 0x9A, 0xBD, 0xA6},
    {0xF5, 0x55, 0x96, 0xE9, 0x7F, 0xAF, 0x86, 0x7F, 0xAC, 0xB3, 0x3A, 0xE6, 0x9C, 0x8B, 0x6F, 0x93},
    {0xEE, 0x29, 0x70, 0x93, 0xF9, 0x4E, 0x44, 0x59, 0x44, 0x17, 0x1F, 0x8E, 0x86, 0xE1, 0x70, 0xFC},
    {0xE4, 0x34, 0x52, 0x0C, 0xF0, 0x88, 0xCF, 0xC8, 0xCD, 0x78, 0x1B, 0x6C, 0xCF, 0x8C, 0x48, 0xC4},
    {0xC1, 0xBF, 0x66, 0x81, 0x8E, 0xF9, 0x53, 0xF2, 0xE1, 0x26, 0x6B, 0x6F, 0x55, 0x0C, 0xC9, 0xCD},
    {0x56, 0x0F, 0xFF, 0x8F, 0x3C, 0x96, 0x49, 0x14, 0x45, 0x16, 0xF1, 0xBC, 0xBF, 0xCE, 0xA3, 0x0C},
    {0x24, 0x08, 0xDC, 0x75, 0x37, 0x60, 0xA2, 0x9F, 0x05, 0x54, 0xB5, 0xF2, 0x43, 0x85, 0x73, 0x99},
    {0xDD, 0xD5, 0xB5, 0x6A, 0x59, 0xC5, 0x5A, 0xE8, 0x3B, 0x96, 0x67, 0xC7, 0x5C, 0x2A, 0xE2, 0xDC},
    {0xAA, 0x68, 0x67, 0x72, 0xE0, 0x2D, 0x44, 0xD5, 0xCD, 0xBB, 0x65, 0x04, 0xBC, 0xD5, 0xBF, 0x4E},
    {0x1F, 0x17, 0xF0, 0x14, 0xE7, 0x77, 0xA2, 0xFE, 0x4B, 0x13, 0x6B, 0x56, 0xCD, 0x7E, 0xF7, 0xE9},
    {0xC9, 0x35, 0x48, 0xCF, 0x55, 0x8D, 0x75, 0x03, 0x89, 0x6B, 0x2E, 0xEB, 0x61, 0x8C, 0xA9, 0x02},
    {0xDE, 0x34, 0xC5, 0x41, 0xE7, 0xCA, 0x86, 0xE8, 0xBE, 0xA7, 0xC3, 0x1C, 0xEC, 0xE4, 0x36, 0x0F},
    {0xDD, 0xE5, 0xFF, 0x55, 0x1B, 0x74, 0xF6, 0xF4, 0xE0, 0x16, 0xD7, 0xAB, 0x22, 0x31, 0x1B, 0x6A},
    {0xB0, 0xE9, 0x35, 0x21, 0x33, 0x3F, 0xD7, 0xBA, 0xB4, 0x76, 0x2C, 0xCB, 0x4D, 0x80, 0x08, 0xD8},
    {0x38, 0x14, 0x69, 0xC4, 0xC3, 0xF9, 0x1B, 0x96, 0x33, 0x63, 0x8E, 0x4D, 0x5F, 0x3D, 0xF0, 0x29},
    {0xFA, 0x48, 0x6A, 0xD9, 0x8E, 0x67, 0x16, 0xEF, 0x6A, 0xB0, 0x87, 0xF5, 0x89, 0x45, 0x7F, 0x2A},
    {0x32, 0x1A, 0x09, 0x12, 0x50, 0x14, 0x8A, 0x3E, 0x96, 0x3D, 0xEA, 0x02, 0x59, 0x32, 0xE1, 0x8F},
    {0x4B, 0x00, 0xBE, 0x29, 0xBC, 0xB0, 0x28, 0x64, 0xCE, 0xFD, 0x43, 0xA9, 0x6F, 0xD9, 0x5C, 0xED},
    {0x57, 0x7D, 0xC4, 0xFF, 0x02, 0x44, 0xE2, 0x80, 0x91, 0xF4, 0xCA, 0x0A, 0x75, 0x69, 0xFD, 0xA8},
    {0x83, 0x53, 0x36, 0xC6, 0x18, 0x03, 0xE4, 0x3E, 0x4E, 0xB3, 0x0F, 0x6B, 0x6E, 0x79, 0x9B, 0x7A},
    {0x5C, 0x92, 0x65, 0xFD, 0x7B, 0x59, 0x6A, 0xA3, 0x7A, 0x2F, 0x50, 0x9D, 0x85, 0xE9, 0x27, 0xF8},
    {0x9A, 0x39, 0xFB, 0x89, 0xDF, 0x55, 0xB2, 0x60, 0x14, 0x24, 0xCE, 0xA6, 0xD9, 0x65, 0x0A, 0x9D},
    {0x8B, 0x75, 0xBE, 0x91, 0xA8, 0xC7, 0x5A, 0xD2, 0xD7, 0xA5, 0x94, 0xA0, 0x1C, 0xBB, 0x95, 0x91},
    {0x95, 0xC2, 0x1B, 0x8D, 0x05, 0xAC, 0xF5, 0xEC, 0x5A, 0xEE, 0x77, 0x81, 0x23, 0x95, 0xC4, 0xD7},
    {0xB9, 0xA4, 0x61, 0x64, 0x36, 0x33, 0xFA, 0x5D, 0x94, 0x88, 0xE2, 0xD3, 0x28, 0x1E, 0x01, 0xA2},
    {0xB8, 0xB0, 0x84, 0xFB, 0x9F, 0x4C, 0xFA, 0xF7, 0x30, 0xFE, 0x73, 0x25, 0xA2, 0xAB, 0x89, 0x7D},
    {0x5F, 0x8C, 0x17, 0x9F, 0xC1, 0xB2, 0x1D, 0xF1, 0xF6, 0x36, 0x7A, 0x9C, 0xF7, 0xD3, 0xD4, 0x7C},
};

static const u8 MASTER_KEY[16] = {
    0x47, 0x5E, 0x09, 0xF4, 0xA2, 0x37, 0xDA, 0x9B,
    0xEF, 0xFF, 0x3B, 0xC0, 0x77, 0x14, 0x3D, 0x8A
};

/* Curve parameters */
static const u8 ec_p[20] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x00, 0x00, 0x00, 0x01, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF
};
static const u8 ec_a[20] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x00, 0x00, 0x00, 0x01, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFC
};

static const u8 ec_b2[20] = {
    0xA6, 0x8B, 0xED, 0xC3, 0x34, 0x18, 0x02, 0x9C,
    0x1D, 0x3C, 0xE3, 0x3B, 0x9A, 0x32, 0x1F, 0xCC,
    0xBB, 0x9E, 0x0F, 0x0B
};
static const u8 ec_N2[21] = {
    0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFE, 0xFF, 0xFF, 0xB5, 0xAE, 0x3C, 0x52, 0x3E,
    0x63, 0x94, 0x4F, 0x21, 0x27
};
static const u8 Gx2[20] = {
    0x12, 0x8E, 0xC4, 0x25, 0x64, 0x87, 0xFD, 0x8F,
    0xDF, 0x64, 0xE2, 0x43, 0x7B, 0xC0, 0xA1, 0xF6,
    0xD5, 0xAF, 0xDE, 0x2C
};
static const u8 Gy2[20] = {
    0x59, 0x58, 0x55, 0x7E, 0xB1, 0xDB, 0x00, 0x12,
    0x60, 0x42, 0x55, 0x24, 0xDB, 0xC3, 0x79, 0xD5,
    0xAC, 0x5F, 0x4A, 0xDF
};

static const u8 ec_b1[20] = {
    0x65, 0xD1, 0x48, 0x8C, 0x03, 0x59, 0xE2, 0x34,
    0xAD, 0xC9, 0x5B, 0xD3, 0x90, 0x80, 0x14, 0xBD,
    0x91, 0xA5, 0x25, 0xF9
};
static const u8 ec_N1[21] = {
    0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0x00, 0x01, 0xB5, 0xC6, 0x17, 0xF2, 0x90,
    0xEA, 0xE1, 0xDB, 0xAD, 0x8F
};
static const u8 Gx1[20] = {
    0x22, 0x59, 0xAC, 0xEE, 0x15, 0x48, 0x9C, 0xB0,
    0x96, 0xA8, 0x82, 0xF0, 0xAE, 0x1C, 0xF9, 0xFD,
    0x8E, 0xE5, 0xF8, 0xFA
};
static const u8 Gy1[20] = {
    0x60, 0x43, 0x58, 0x45, 0x6D, 0x0A, 0x1C, 0xB2,
    0x90, 0x8D, 0xE9, 0x0F, 0x27, 0xD7, 0x5C, 0x82,
    0xBE, 0xC1, 0x08, 0xC0
};

static const u8 Px1[20] = {
    0xED, 0x9C, 0xE5, 0x82, 0x34, 0xE6, 0x1A, 0x53,
    0xC6, 0x85, 0xD6, 0x4D, 0x51, 0xD0, 0x23, 0x6B,
    0xC3, 0xB5, 0xD4, 0xB9
};
static const u8 Py1[20] = {
    0x04, 0x9D, 0xF1, 0xA0, 0x75, 0xC0, 0xE0, 0x4F,
    0xB3, 0x44, 0x85, 0x8B, 0x61, 0xB7, 0x9B, 0x69,
    0xA6, 0x3D, 0x2C, 0x39
};
static const u8 priv1[20] = {
    0xF3, 0x92, 0xE2, 0x64, 0x90, 0xB8, 0x0F, 0xD8,
    0x89, 0xF2, 0xD9, 0x72, 0x2C, 0x1F, 0x34, 0xD7,
    0x27, 0x4F, 0x98, 0x3D
};

/* UNKNOWN KIRK 2 ECDSA input verification public key (hw_curve_param_id 2 & 3) */
static const u8 Px2[20] = {0};
static const u8 Py2[20] = {0};

static const u8 Px3[20] = {
    0x91, 0x5D, 0xEF, 0xBD, 0x37, 0x89, 0x71, 0xEA,
    0x0C, 0x04, 0x1B, 0xC9, 0xEA, 0x55, 0xBF, 0x5E,
    0x18, 0x03, 0x43, 0xF5
};
static const u8 Py3[20] = {
    0xE7, 0x69, 0x21, 0x2F, 0xAA, 0x85, 0xE9, 0x46,
    0x30, 0x57, 0x27, 0xFB, 0x74, 0xE7, 0x31, 0x8E,
    0xC2, 0xF4, 0x64, 0xDB
};
static const u8 priv3[20] = {
    0xC9, 0xBB, 0xAE, 0x9A, 0xB9, 0x01, 0x0E, 0xEE,
    0x23, 0xCD, 0x4B, 0xB6, 0xE2, 0x49, 0x63, 0xFB,
    0xFA, 0x58, 0xAE, 0xC9
};

/* ------------------------- INTERNAL STATE ------------------------- */
typedef struct header_keys
{
    u8 AES[16];
    u8 CMAC[16];
} header_keys;

typedef struct kirk_rng_state
{
    u8  keyseed[16]; /* Internal SRAM 0xE0003FE0 */
    u8  xkey[20];    /* Hardware PRNG XKEY 0xE000108C (160-bit big-endian) */
    int seeded;      /* kirk_semaphor bit 0 (PRNG_SEEDED) */
} kirk_rng_state_t;

/* ROM use_kirk1_np (0x1474) and use_kirk11_np (0x14B8) 160-bit moduli (big-endian words),
 * using the verified silicon constants from kirk-original-rom-perfect.bin.
 */
static const u32 KIRK1_NP[5] = {
    0xFFFFFFFFu, 0xFFFFFFFFu, 0x0001B5C6u, 0x17F290EAu, 0xE1DBAD8Fu
};
static const u32 KIRK11_NP[5] = {
    0xFFFFFFFFu, 0xFFFFFFFEu, 0xFFFFB5AEu, 0x3C523E63u, 0x944F2127u
};

/* 0 (default) = open CMD4 keyseed range 0x00..0x7F; 1 = strict original mask-ROM ceiling 0x00..0x3F */
int g_kirk4_strict_mode = 0;

/* Dummy hardware TRNG output registers (hw_dev4 @ 0xE000110C..0xE000112B):
 *   regs[0..3] = hw_dev4_outblock0 (0xE000110C..0xE0001118)
 *   regs[4..7] = hw_dev4_outblock1 (0xE000111C..0xE0001128)
 */
static u32 g_hw_trng_regs[8] = {
    0xE000110Cu, 0xA55A3C69u, 0x19C37E2Du, 0x4B8D0F1Eu,
    0xE000111Cu, 0x5AA5C396u, 0xE63C81D2u, 0xB472F0E1u
};

static u32 g_fuse90 = 0;
static u32 g_fuse94 = 0;

static AES_ctx aes_kirk1;
static kirk_rng_state_t g_rng;
static u8 g_mesh[0x40];
static char is_kirk_initialized = 0;

/* ------------------------- FIPS 186-2 PRNG & CBC HELPERS ------------------------- */

static inline u32 kirk_rol32(u32 v, int s)
{
    return (v << s) | (v >> (32 - s));
}

static inline u32 kirk_load_be32(const u8 b[4])
{
    return ((u32)b[0] << 24) | ((u32)b[1] << 16) | ((u32)b[2] << 8) | (u32)b[3];
}

static inline void kirk_store_be32(u8 b[4], u32 v)
{
    b[0] = (u8)(v >> 24);
    b[1] = (u8)(v >> 16);
    b[2] = (u8)(v >> 8);
    b[3] = (u8)v;
}

void kirk_set_trng_regs(const u32 regs[8])
{
    if (!regs) return;
    memcpy(g_hw_trng_regs, regs, sizeof(g_hw_trng_regs));
}

void kirk_get_trng_regs(u32 regs[8])
{
    if (!regs) return;
    memcpy(regs, g_hw_trng_regs, sizeof(g_hw_trng_regs));
}

static void kirk_sample_dummy_trng(u8 trng_32b[32])
{
    for (int i = 0; i < 8; i++)
    {
        kirk_store_be32(trng_32b + i * 4, g_hw_trng_regs[i]);
    }
}

/* FIPS 186-2 Appendix 3.1 G(t, XVAL): raw 80-round SHA-1 compression on XVAL || 0^352 */
void kirk_fips186_2_g_sha1(const u8 xval[20], u8 out[20])
{
    u32 w[80];
    for (int i = 0; i < 5; i++)
    {
        w[i] = kirk_load_be32(xval + i * 4);
    }
    for (int i = 5; i < 16; i++)
    {
        w[i] = 0;
    }
    for (int i = 16; i < 80; i++)
    {
        w[i] = kirk_rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }

    u32 a = 0x67452301u;
    u32 b = 0xEFCDAB89u;
    u32 c = 0x98BADCFEu;
    u32 d = 0x10325476u;
    u32 e = 0xC3D2E1F0u;

    for (int i = 0; i < 80; i++)
    {
        u32 f, k;
        if (i < 20)
        {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999u;
        }
        else if (i < 40)
        {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        }
        else if (i < 60)
        {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        }
        else
        {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        u32 tmp = kirk_rol32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = kirk_rol32(b, 30);
        b = a;
        a = tmp;
    }

    kirk_store_be32(out +  0, a + 0x67452301u);
    kirk_store_be32(out +  4, b + 0xEFCDAB89u);
    kirk_store_be32(out +  8, c + 0x98BADCFEu);
    kirk_store_be32(out + 12, d + 0x10325476u);
    kirk_store_be32(out + 16, e + 0xC3D2E1F0u);
}

/* 160-bit big-endian modular addition: out = (a + b + carry) mod 2^160 */
static void kirk_add160_be(const u8 a[20], const u8 b[20], u32 carry, u8 out[20])
{
    for (int i = 19; i >= 0; i--)
    {
        u32 sum = (u32)a[i] + (u32)b[i] + carry;
        out[i] = (u8)sum;
        carry = sum >> 8;
    }
}

/* ROM sub_20A4 / sub_20AC (0x20A4): single FIPS 186-2 PRNG step using PCK_6 */
static void kirk_prng_step(kirk_rng_state_t *st, u8 prng_result[20])
{
    u8 pck6[16];
    u8 xseed[20];
    u8 xval[20];
    AES_ctx aes_pck6;

    generate_key_from_mesh(pck6, 6);
    AES_set_key(&aes_pck6, pck6, 128);
    AES_encrypt(&aes_pck6, st->keyseed, st->keyseed);

    memset(xseed, 0, 4);
    memcpy(xseed + 4, st->keyseed, 16);

    kirk_add160_be(st->xkey, xseed, 0, xval);
    kirk_fips186_2_g_sha1(xval, prng_result);
    kirk_add160_be(st->xkey, prng_result, 1, st->xkey);
}

/* Bitwise big-endian 320-bit mod 160-bit reduction matching MATH engine (0xE0001180) */
void kirk_mod320_160_be(const u8 num320[40], const u32 mod_w[5], u8 rem160[20])
{
    u32 rem[6] = {0, 0, 0, 0, 0, 0};

    for (int bit = 0; bit < 320; bit++)
    {
        u32 in_bit = (num320[bit >> 3] >> (7 - (bit & 7))) & 1u;
        rem[0] = (rem[0] << 1) | (rem[1] >> 31);
        rem[1] = (rem[1] << 1) | (rem[2] >> 31);
        rem[2] = (rem[2] << 1) | (rem[3] >> 31);
        rem[3] = (rem[3] << 1) | (rem[4] >> 31);
        rem[4] = (rem[4] << 1) | (rem[5] >> 31);
        rem[5] = (rem[5] << 1) | in_bit;

        int ge = (rem[0] > 0);
        if (!ge)
        {
            ge = 1;
            for (int i = 0; i < 5; i++)
            {
                if (rem[i + 1] > mod_w[i]) { ge = 1; break; }
                if (rem[i + 1] < mod_w[i]) { ge = 0; break; }
            }
        }
        if (ge)
        {
            u64 borrow = 0;
            for (int i = 4; i >= 0; i--)
            {
                u64 lhs = rem[i + 1];
                u64 rhs = (u64)mod_w[i] + borrow;
                rem[i + 1] = (u32)(lhs - rhs);
                borrow = (lhs < rhs) ? 1u : 0u;
            }
            rem[0] -= (u32)borrow;
        }
    }

    for (int i = 0; i < 5; i++)
    {
        kirk_store_be32(rem160 + i * 4, rem[i + 1]);
    }
}

/* ROM gen_random_bytes (0x1088): use_user_curve = 1 -> mod KIRK11_NP, 0 -> mod KIRK1_NP */
int kirk_prng_gen_random_bytes(int use_user_curve, u8 outbuff[20])
{
    if (!outbuff) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0 || !g_rng.seeded) return KIRK_NOT_INITIALIZED;

    u8 draw320[40];
    const u32 *mod = use_user_curve ? KIRK11_NP : KIRK1_NP;

    do
    {
        kirk_prng_step(&g_rng, draw320 + 0);  /* x_hi */
        kirk_prng_step(&g_rng, draw320 + 20); /* x_lo */
        kirk_mod320_160_be(draw320, mod, outbuff);
        /* Match ROM sub_1A38 (0x1A38) quirk: checks only first 32-bit word != 0 */
    } while (kirk_load_be32(outbuff) == 0);

    return KIRK_OPERATION_SUCCESS;
}

/* ROM sub_438 (0x0438): pad partial final 16-byte block (1 <= rem <= 15) from PRNG_RESULT */
static void kirk_pad_block_sub438(u8 block[16], int rem, const u8 prng_result[20])
{
    int word_base = rem & ~3;
    for (int j = rem; j < 16; j++)
    {
        block[j] = prng_result[j - word_base];
    }
}

/* Overlap-safe AES-128-CBC encrypt with zero IV and ROM sub_438 PRNG tail padding.
 * Uses 1-block lookahead matching sub_E14 (0x0E14) so in-place CMD6 (dst == src + 0x10) is safe.
 */
static void kirk_aes_cbc_encrypt_prng(
    const AES_ctx *ctx,
    const u8 *src,
    u8 *dst,
    int size,
    const u8 prng_result[20])
{
    u8 iv[16] = {0};
    u8 cur_plain[16];
    u8 next_plain[16];
    int rem = size;

    int cur_len = (rem >= 16) ? 16 : rem;
    memcpy(cur_plain, src, (size_t)cur_len);
    src += cur_len;
    rem -= cur_len;

    while (rem > 0)
    {
        int next_len = (rem >= 16) ? 16 : rem;
        memcpy(next_plain, src, (size_t)next_len);
        src += next_len;
        rem -= next_len;

        for (int j = 0; j < 16; j++) cur_plain[j] ^= iv[j];
        AES_encrypt(ctx, cur_plain, iv);
        memcpy(dst, iv, 16);
        dst += 16;

        memcpy(cur_plain, next_plain, (size_t)next_len);
        cur_len = next_len;
    }

    if (cur_len < 16)
    {
        kirk_pad_block_sub438(cur_plain, cur_len, prng_result);
    }
    for (int j = 0; j < 16; j++) cur_plain[j] ^= iv[j];
    AES_encrypt(ctx, cur_plain, iv);
    memcpy(dst, iv, 16);
}

/* ROM aes_decrypt_cbc (0x02B4): decrypts 16-byte CBC blocks (IV=0) and writes exact `size` bytes */
static void kirk_aes_cbc_decrypt_exact(const AES_ctx *ctx, const u8 *src, u8 *dst, int size)
{
    u8 prev_ct[16] = {0};
    u8 cur_ct[16];
    u8 plain[16];
    int rem = size;

    while (rem > 0)
    {
        int out_len = (rem >= 16) ? 16 : rem;
        memcpy(cur_ct, src, 16);
        AES_decrypt(ctx, cur_ct, plain);
        for (int j = 0; j < out_len; j++)
        {
            dst[j] = plain[j] ^ prev_ct[j];
        }
        memcpy(prev_ct, cur_ct, 16);
        src += 16;
        dst += out_len;
        rem -= out_len;
    }
}

static int kirk_is_valid_curve2_scalar(const u8 scalar[20])
{
    u8 acc = 0;
    for (int i = 0; i < 20; i++) acc |= scalar[i];
    if (acc == 0) return 0;
    return (memcmp(scalar, ec_N2 + 1, 20) < 0);
}

/* ------------------------- IMPLEMENTATION ------------------------- */

/* ROM get_offset_30 (0x17C4): align_16(0x30 + data_size + data_offset). Returns -1 on overflow. */
static int kirk_get_data_hash_len(u32 data_size, u32 data_offset)
{
    u64 span = (u64)data_size + (u64)data_offset;
    u64 aligned_span = (span + 15ULL) & ~15ULL;
    u64 total = 0x30ULL + aligned_span;
    if (total > 0x7FFFFFFFULL) return -1;
    return (int)total;
}

static int kirk_get_aligned_body_size(u32 data_size)
{
    u64 aligned = ((u64)data_size + 15ULL) & ~15ULL;
    if (aligned > 0x7FFFFFFFULL) return -1;
    return (int)aligned;
}

static void kirk_sign_ecdsa_header(u8* outbuff, const u8* priv_key, int data_hash_len)
{
    SHA_CTX sha;
    KIRK_CMD1_ECDSA_HEADER* eheader = (KIRK_CMD1_ECDSA_HEADER*)outbuff;
    u8 header_hash[20];
    u8 data_hash[20];

    ecdsa_set_curve(ec_p, ec_a, ec_b1, ec_N1, Gx1, Gy1);
    ecdsa_set_priv(priv_key);

    SHAInit(&sha);
    SHAUpdate(&sha, outbuff + 0x60, 0x30);
    SHAFinal(header_hash, &sha);
    ecdsa_sign(header_hash, eheader->header_sig_r, eheader->header_sig_s);

    SHAInit(&sha);
    SHAUpdate(&sha, outbuff + 0x60, data_hash_len);
    SHAFinal(data_hash, &sha);
    ecdsa_sign(data_hash, eheader->data_sig_r, eheader->data_sig_s);
}

int kirk_CMD1ENC(u8* outbuff, const u8* inbuff, int size, int generate_trash)
{
    if (!outbuff || !inbuff || size < (int)sizeof(KIRK_CMD1_HEADER)) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0) return KIRK_NOT_INITIALIZED;

    const KIRK_CMD1_HEADER* in_header = (const KIRK_CMD1_HEADER*)inbuff;
    if (in_header->mode != KIRK_MODE_CMD1) return KIRK_INVALID_MODE;
    if (in_header->data_size == 0) return KIRK_DATA_SIZE_ZERO;

    u32 data_size = in_header->data_size;
    u32 data_offset = in_header->data_offset;
    int chk_size = kirk_get_aligned_body_size(data_size);
    int data_hash_len = kirk_get_data_hash_len(data_size, data_offset);
    if (chk_size < 0 || data_hash_len < 0) return KIRK_INVALID_SIZE;
    if ((u64)size < (u64)sizeof(KIRK_CMD1_HEADER) + (u64)data_offset + (u64)data_size) return KIRK_INVALID_SIZE;

    header_keys plain_keys;
    memcpy(&plain_keys, inbuff, sizeof(header_keys));

    int copy_len = (int)(sizeof(KIRK_CMD1_HEADER) + data_offset + data_size);
    int total_out_end = 0x60 + data_hash_len;
    int body_enc_end = (int)sizeof(KIRK_CMD1_HEADER) + (int)data_offset + chk_size;
    int zero_end = (total_out_end > body_enc_end) ? total_out_end : body_enc_end;

    if (outbuff != inbuff)
    {
        memcpy(outbuff, inbuff, (size_t)copy_len);
    }
    if (zero_end > copy_len)
    {
        memset(outbuff + copy_len, 0, (size_t)(zero_end - copy_len));
    }

    KIRK_CMD1_HEADER* header = (KIRK_CMD1_HEADER*)outbuff;

    if (generate_trash)
    {
        int fillsize = (int)data_offset;
        int i = 0;
        u8 temp[0x14];
        while (fillsize > 0x14)
        {
            kirk_CMD14(temp);
            memcpy(outbuff + sizeof(KIRK_CMD1_HEADER) + i, temp, 0x14);
            fillsize -= 0x14;
            i += 0x14;
        }
        if (fillsize > 0)
        {
            kirk_CMD14(temp);
            memcpy(outbuff + sizeof(KIRK_CMD1_HEADER) + i, temp, (size_t)fillsize);
        }
    }

    AES_ctx k1;
    AES_set_key(&k1, plain_keys.AES, 128);
    AES_cbc_encrypt(&k1, outbuff + sizeof(KIRK_CMD1_HEADER) + data_offset,
                    outbuff + sizeof(KIRK_CMD1_HEADER) + data_offset, chk_size);

    if ((header->ecdsa_hash & 1) != 0)
    {
        kirk_sign_ecdsa_header(outbuff, priv1, data_hash_len);
        AES_cbc_encrypt(&aes_kirk1, plain_keys.AES, outbuff, 16);
    }
    else
    {
        AES_ctx cmac_key;
        u8 cmac_header_hash[16];
        u8 cmac_data_hash[16];

        AES_set_key(&cmac_key, plain_keys.CMAC, 128);
        AES_CMAC(&cmac_key, outbuff + 0x60, 0x30, cmac_header_hash);
        AES_CMAC(&cmac_key, outbuff + 0x60, data_hash_len, cmac_data_hash);

        memcpy(header->CMAC_header_hash, cmac_header_hash, 16);
        memcpy(header->CMAC_data_hash, cmac_data_hash, 16);

        AES_cbc_encrypt(&aes_kirk1, (const u8*)&plain_keys, outbuff, 16 * 2);
    }

    return KIRK_OPERATION_SUCCESS;
}

int kirk_CMD3ENC(u8* outbuff, const u8* inbuff, int size, int generate_trash)
{
    if (!outbuff || !inbuff || size < (int)sizeof(KIRK_CMD1_HEADER)) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0) return KIRK_NOT_INITIALIZED;

    const KIRK_CMD1_HEADER* in_header = (const KIRK_CMD1_HEADER*)inbuff;
    if (in_header->mode != KIRK_MODE_CMD3) return KIRK_INVALID_MODE;
    if (in_header->data_size == 0) return KIRK_DATA_SIZE_ZERO;

    u32 data_size = in_header->data_size;
    u32 data_offset = in_header->data_offset;
    int chk_size = kirk_get_aligned_body_size(data_size);
    int data_hash_len = kirk_get_data_hash_len(data_size, data_offset);
    if (chk_size < 0 || data_hash_len < 0) return KIRK_INVALID_SIZE;
    if ((u64)size < (u64)sizeof(KIRK_CMD1_HEADER) + (u64)data_offset + (u64)data_size) return KIRK_INVALID_SIZE;

    header_keys plain_keys;
    memcpy(&plain_keys, inbuff, sizeof(header_keys));

    int copy_len = (int)(sizeof(KIRK_CMD1_HEADER) + data_offset + data_size);
    int total_out_end = 0x60 + data_hash_len;
    int body_enc_end = (int)sizeof(KIRK_CMD1_HEADER) + (int)data_offset + chk_size;
    int zero_end = (total_out_end > body_enc_end) ? total_out_end : body_enc_end;

    if (outbuff != inbuff)
    {
        memcpy(outbuff, inbuff, (size_t)copy_len);
    }
    if (zero_end > copy_len)
    {
        memset(outbuff + copy_len, 0, (size_t)(zero_end - copy_len));
    }

    KIRK_CMD1_HEADER* header = (KIRK_CMD1_HEADER*)outbuff;

    if (generate_trash)
    {
        int fillsize = (int)data_offset;
        int i = 0;
        u8 temp[0x14];
        while (fillsize > 0x14)
        {
            kirk_CMD14(temp);
            memcpy(outbuff + sizeof(KIRK_CMD1_HEADER) + i, temp, 0x14);
            fillsize -= 0x14;
            i += 0x14;
        }
        if (fillsize > 0)
        {
            kirk_CMD14(temp);
            memcpy(outbuff + sizeof(KIRK_CMD1_HEADER) + i, temp, (size_t)fillsize);
        }
    }

    AES_ctx k1;
    AES_set_key(&k1, plain_keys.AES, 128);
    AES_cbc_encrypt(&k1, outbuff + sizeof(KIRK_CMD1_HEADER) + data_offset,
                    outbuff + sizeof(KIRK_CMD1_HEADER) + data_offset, chk_size);

    u8 genkey[16];
    generate_key_from_mesh(genkey, 0);
    AES_set_key(&k1, genkey, 128);

    if ((header->ecdsa_hash & 1) != 0)
    {
        kirk_sign_ecdsa_header(outbuff, priv3, data_hash_len);
        AES_cbc_encrypt(&k1, plain_keys.AES, outbuff, 16);
    }
    else
    {
        AES_ctx cmac_key;
        u8 cmac_header_hash[16];
        u8 cmac_data_hash[16];

        AES_set_key(&cmac_key, plain_keys.CMAC, 128);
        AES_CMAC(&cmac_key, outbuff + 0x60, 0x30, cmac_header_hash);
        AES_CMAC(&cmac_key, outbuff + 0x60, data_hash_len, cmac_data_hash);

        memcpy(header->CMAC_header_hash, cmac_header_hash, 16);
        memcpy(header->CMAC_data_hash, cmac_data_hash, 16);

        AES_cbc_encrypt(&k1, (const u8*)&plain_keys, outbuff, 16 * 2);
    }

    return KIRK_OPERATION_SUCCESS;
}

int kirk_CMD0(u8* outbuff, const u8* inbuff)
{
    if (!outbuff || !inbuff) return KIRK_INVALID_SIZE;
    const KIRK_KBOOTI_HEADER* header = (const KIRK_KBOOTI_HEADER*)inbuff;
    AES_ctx cmackey;
    AES_ctx bodykey;
    u8 cmachash[0x10];

    /* ROM kirk0 (0x0540): length == 0 returns KIRK_DATA_SIZE_ZERO (0x10) */
    if (header->length == 0) return KIRK_DATA_SIZE_ZERO;

    /* ROM kirk0 (0x0558..0x05B8): CMAC under keyslot 1 starts at src + 0x10 (including u16 length)
     * and covers align_16(length) + 2 bytes.
     */
    int cmac_len = round_up((int)header->length, 16) + 2;
    AES_set_key(&cmackey, keyvault[1], 128);
    AES_CMAC(&cmackey, inbuff + 0x10, cmac_len, cmachash);
    if (memcmp(cmachash, header->cmac, 16) != 0) return KIRK_NOT_ENABLED;

    /* ROM decrypt_kbooti_body (0x0324..0x038C): decrypts src + 0x12 under keyslot 0 and writes exact length bytes */
    AES_set_key(&bodykey, keyvault[0], 128);
    kirk_aes_cbc_decrypt_exact(&bodykey, inbuff + sizeof(KIRK_KBOOTI_HEADER), outbuff, (int)header->length);
    return KIRK_OPERATION_SUCCESS;
}

/* ROM check_ecdsa_header (0x1688): verifies 0x30-byte header signature on Curve 1 */
static int kirk_verify_ecdsa_header(const u8* inbuff, const u8* px, const u8* py)
{
    SHA_CTX sha;
    const KIRK_CMD1_ECDSA_HEADER* eheader = (const KIRK_CMD1_ECDSA_HEADER*)inbuff;
    u8 pub_key[40];
    u8 header_hash[20];

    ecdsa_set_curve(ec_p, ec_a, ec_b1, ec_N1, Gx1, Gy1);
    memcpy(pub_key, px, 20);
    memcpy(pub_key + 20, py, 20);
    ecdsa_set_pub(pub_key);

    SHAInit(&sha);
    SHAUpdate(&sha, inbuff + 0x60, 0x30);
    SHAFinal(header_hash, &sha);

    if (!ecdsa_verify(header_hash, eheader->header_sig_r, eheader->header_sig_s))
    {
        return KIRK_HEADER_HASH_INVALID;
    }
    return KIRK_OPERATION_SUCCESS;
}

/* ROM check_ecdsa_header (0x1688) + check_ecdsa_data (0x1734) */
static int kirk_verify_ecdsa_full(const u8* inbuff, const u8* px, const u8* py)
{
    const KIRK_CMD1_ECDSA_HEADER* eheader = (const KIRK_CMD1_ECDSA_HEADER*)inbuff;
    SHA_CTX sha;
    u8 data_hash[20];

    int ret = kirk_verify_ecdsa_header(inbuff, px, py);
    if (ret != KIRK_OPERATION_SUCCESS) return ret;

    int data_hash_len = kirk_get_data_hash_len(eheader->data_size, eheader->data_offset);
    if (data_hash_len < 0) return KIRK_DATA_HASH_INVALID;

    SHAInit(&sha);
    SHAUpdate(&sha, inbuff + 0x60, data_hash_len);
    SHAFinal(data_hash, &sha);

    if (!ecdsa_verify(data_hash, eheader->data_sig_r, eheader->data_sig_s))
    {
        return KIRK_DATA_HASH_INVALID;
    }
    return KIRK_OPERATION_SUCCESS;
}

/* ROM do_body_cmac (0x15B0): verifies ONLY the 0x30-byte header CMAC (src + 0x60..0x8F) */
static int kirk_verify_cmac_header(const u8* inbuff, AES_ctx* hdr_aes_ctx, header_keys* keys_out)
{
    const KIRK_CMD1_HEADER* header = (const KIRK_CMD1_HEADER*)inbuff;
    header_keys local_keys;
    header_keys* keys = keys_out ? keys_out : &local_keys;
    AES_ctx cmac_ctx;
    u8 cmac_header_hash[16];

    AES_cbc_decrypt(hdr_aes_ctx, inbuff, (u8*)keys, 32);
    AES_set_key(&cmac_ctx, keys->CMAC, 128);
    AES_CMAC(&cmac_ctx, inbuff + 0x60, 0x30, cmac_header_hash);

    if (memcmp(cmac_header_hash, header->CMAC_header_hash, 16) != 0)
    {
        return KIRK_HEADER_HASH_INVALID;
    }
    return KIRK_OPERATION_SUCCESS;
}

/* ROM check_cmac (0x1554): verifies both 0x30-byte header CMAC and align_16(0x30 + size + offset) data CMAC */
static int kirk_verify_cmac_full(const u8* inbuff, AES_ctx* hdr_aes_ctx, header_keys* keys_out)
{
    const KIRK_CMD1_HEADER* header = (const KIRK_CMD1_HEADER*)inbuff;
    header_keys local_keys;
    header_keys* keys = keys_out ? keys_out : &local_keys;
    AES_ctx cmac_ctx;
    u8 cmac_data_hash[16];

    int ret = kirk_verify_cmac_header(inbuff, hdr_aes_ctx, keys);
    if (ret != KIRK_OPERATION_SUCCESS) return ret;

    int data_hash_len = kirk_get_data_hash_len(header->data_size, header->data_offset);
    if (data_hash_len < 0) return KIRK_DATA_HASH_INVALID;

    AES_set_key(&cmac_ctx, keys->CMAC, 128);
    AES_CMAC(&cmac_ctx, inbuff + 0x60, data_hash_len, cmac_data_hash);

    if (memcmp(cmac_data_hash, header->CMAC_data_hash, 16) != 0)
    {
        return KIRK_DATA_HASH_INVALID;
    }
    return KIRK_OPERATION_SUCCESS;
}

int kirk_CMD1(u8* outbuff, const u8* inbuff)
{
    if (!outbuff || !inbuff) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0) return KIRK_NOT_INITIALIZED;

    const KIRK_CMD1_HEADER* header = (const KIRK_CMD1_HEADER*)inbuff;
    header_keys keys;
    AES_ctx k1;

    if (header->mode != KIRK_MODE_CMD1) return KIRK_INVALID_MODE;
    if (header->data_size == 0) return KIRK_DATA_SIZE_ZERO;
    if (kirk_get_aligned_body_size(header->data_size) < 0) return KIRK_INVALID_SIZE;

    if ((header->ecdsa_hash & 1) != 0)
    {
        int ret = kirk_verify_ecdsa_full(inbuff, Px1, Py1);
        if (ret != KIRK_OPERATION_SUCCESS) return ret;
        AES_decrypt(&aes_kirk1, inbuff, keys.AES);
    }
    else
    {
        int ret = kirk_verify_cmac_full(inbuff, &aes_kirk1, &keys);
        if (ret != KIRK_OPERATION_SUCCESS) return ret;
    }

    /* ROM cmd3_decrypt_cbc (0x1788): decrypts 16-byte blocks and writes exact data_size bytes */
    AES_set_key(&k1, keys.AES, 128);
    kirk_aes_cbc_decrypt_exact(&k1, inbuff + sizeof(KIRK_CMD1_HEADER) + header->data_offset,
                               outbuff, (int)header->data_size);

    return KIRK_OPERATION_SUCCESS;
}

int kirk_CMD2(u8* outbuff, const u8* inbuff)
{
    /* ROM kirk2 (0x077C..0x0A44): verifies and decrypts a mode-2 block under keyslot 3 / (Px2, Py2),
     * converts it to a per-console mode-3 block encrypted under PCK_0 with fresh PRNG keys,
     * and signs with CMAC ((in_flags & 2) == 0) or Curve 1 ECDSA priv3 ((in_flags & 2) != 0).
     */
    if (!outbuff || !inbuff) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0) return KIRK_NOT_INITIALIZED;

    const KIRK_CMD1_HEADER* in_header = (const KIRK_CMD1_HEADER*)inbuff;
    if (in_header->mode != KIRK_MODE_CMD2) return KIRK_INVALID_MODE;
    if (!g_rng.seeded) return KIRK_NOT_INITIALIZED;
    if (in_header->data_size == 0) return KIRK_DATA_SIZE_ZERO;

    u32 data_size = in_header->data_size;
    u32 data_offset = in_header->data_offset;
    int chk_size = kirk_get_aligned_body_size(data_size);
    int data_hash_len = kirk_get_data_hash_len(data_size, data_offset);
    if (chk_size < 0 || data_hash_len < 0) return KIRK_INVALID_SIZE;

    u8 in_flags = in_header->ecdsa_hash;
    AES_ctx slot3_ctx;
    header_keys in_keys;

    AES_set_key(&slot3_ctx, keyvault[3], 128);
    if ((in_flags & 1) != 0)
    {
        int ret = kirk_verify_ecdsa_full(inbuff, Px2, Py2);
        if (ret != KIRK_OPERATION_SUCCESS) return ret;
        AES_decrypt(&slot3_ctx, inbuff, in_keys.AES);
    }
    else
    {
        int ret = kirk_verify_cmac_full(inbuff, &slot3_ctx, &in_keys);
        if (ret != KIRK_OPERATION_SUCCESS) return ret;
    }

    /* Decrypt body (align_16(data_size) bytes at +0x90 + data_offset) before mutating header */
    if (outbuff != inbuff)
    {
        memcpy(outbuff, inbuff, sizeof(KIRK_CMD1_HEADER) + data_offset);
        int tail_pad_end = 0x60 + data_hash_len;
        int body_end = (int)sizeof(KIRK_CMD1_HEADER) + (int)data_offset + chk_size;
        if (tail_pad_end > body_end)
        {
            memcpy(outbuff + body_end, inbuff + body_end, (size_t)(tail_pad_end - body_end));
        }
    }

    AES_ctx body_ctx;
    AES_set_key(&body_ctx, in_keys.AES, 128);
    AES_cbc_decrypt(&body_ctx, inbuff + sizeof(KIRK_CMD1_HEADER) + data_offset,
                    outbuff + sizeof(KIRK_CMD1_HEADER) + data_offset, chk_size);

    /* Update output header to mode 3 and copy bit 1 of input flags into bit 0 of output flags (0x081C..0x0860) */
    KIRK_CMD1_HEADER* out_header = (KIRK_CMD1_HEADER*)outbuff;
    out_header->mode = KIRK_MODE_CMD3;
    if ((in_flags & 2) != 0)
    {
        out_header->ecdsa_hash |= 1u;
    }
    else
    {
        out_header->ecdsa_hash &= 0xFEu;
    }

    /* Step 1 (0x0874): new body AES key = PRNG_RESULT[4..19], ECB-encrypted under PCK_0 into dst[0x00..0x0F] */
    u8 pck0[16];
    u8 prng_step1[20];
    u8 prng_step2[20];
    u8 prng_cbc_step[20];
    u8 new_body_key[16];
    u8 new_cmac_key[16];
    AES_ctx pck0_ctx;

    generate_key_from_mesh(pck0, 0);
    AES_set_key(&pck0_ctx, pck0, 128);

    kirk_prng_step(&g_rng, prng_step1);
    memcpy(new_body_key, prng_step1 + 4, 16);
    AES_encrypt(&pck0_ctx, new_body_key, outbuff);

    if ((in_flags & 2) == 0)
    {
        /* CMAC output Step 2 (0x08A8): new CMAC key = PRNG_RESULT[4..19], CBC-chained from dst[0..15] under PCK_0 */
        u8 cbc_in[16];
        kirk_prng_step(&g_rng, prng_step2);
        memcpy(new_cmac_key, prng_step2 + 4, 16);
        for (int i = 0; i < 16; i++) cbc_in[i] = new_cmac_key[i] ^ outbuff[i];
        AES_encrypt(&pck0_ctx, cbc_in, outbuff + 0x10);
    }

    /* Re-encrypt aligned body via do_aes_0_IV (0x08F8 -> 0x01E4): consumes 1 PRNG step */
    kirk_prng_step(&g_rng, prng_cbc_step);
    AES_set_key(&body_ctx, new_body_key, 128);
    kirk_aes_cbc_encrypt_prng(&body_ctx, outbuff + sizeof(KIRK_CMD1_HEADER) + data_offset,
                              outbuff + sizeof(KIRK_CMD1_HEADER) + data_offset, chk_size, prng_cbc_step);

    /* Sign output header and body (0x0908..0x09FC) */
    if ((in_flags & 2) != 0)
    {
        kirk_sign_ecdsa_header(outbuff, priv3, data_hash_len);
    }
    else
    {
        AES_ctx cmac_ctx;
        AES_set_key(&cmac_ctx, new_cmac_key, 128);
        AES_CMAC(&cmac_ctx, outbuff + 0x60, 0x30, out_header->CMAC_header_hash);
        AES_CMAC(&cmac_ctx, outbuff + 0x60, data_hash_len, out_header->CMAC_data_hash);
    }

    return KIRK_OPERATION_SUCCESS;
}

int kirk_CMD3(u8* outbuff, const u8* inbuff)
{
    if (!outbuff || !inbuff) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0) return KIRK_NOT_INITIALIZED;

    const KIRK_CMD1_HEADER* header = (const KIRK_CMD1_HEADER*)inbuff;
    header_keys keys;
    AES_ctx k1;
    u8 genkey[0x10];

    if (header->mode != KIRK_MODE_CMD3) return KIRK_INVALID_MODE;
    if (header->data_size == 0) return KIRK_DATA_SIZE_ZERO;
    if (kirk_get_aligned_body_size(header->data_size) < 0) return KIRK_INVALID_SIZE;

    generate_key_from_mesh(genkey, 0);
    AES_set_key(&k1, genkey, 128);

    if ((header->ecdsa_hash & 1) != 0)
    {
        int ret = kirk_verify_ecdsa_full(inbuff, Px3, Py3);
        if (ret != KIRK_OPERATION_SUCCESS) return ret;
        AES_decrypt(&k1, inbuff, keys.AES);
    }
    else
    {
        int ret = kirk_verify_cmac_full(inbuff, &k1, &keys);
        if (ret != KIRK_OPERATION_SUCCESS) return ret;
    }

    /* ROM cmd3_decrypt_cbc (0x1788): decrypts 16-byte blocks and writes exact data_size bytes */
    AES_set_key(&k1, keys.AES, 128);
    kirk_aes_cbc_decrypt_exact(&k1, inbuff + sizeof(KIRK_CMD1_HEADER) + header->data_offset,
                               outbuff, (int)header->data_size);

    return KIRK_OPERATION_SUCCESS;
}

int kirk_CMD4(u8* outbuff, const u8* inbuff)
{
    if (!outbuff || !inbuff) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0) return KIRK_NOT_INITIALIZED;

    const KIRK_AES128CBC_HEADER *header = (const KIRK_AES128CBC_HEADER*)inbuff;
    const u8* key;
    u8 prng_result[20];
    AES_ctx aesKey;

    /* ROM kirk4 (0x0B84..0x0BC0) & dma_read_kirk_header_and_fixup (0x18FC) */
    u32 raw_seed = (u32)header->keyseed;
    if (header->mode != KIRK_MODE_ENCRYPT_CBC || (raw_seed & 0x0300u) != 0) return KIRK_INVALID_MODE;
    if (!g_rng.seeded) return KIRK_NOT_INITIALIZED;
    if (header->data_size == 0) return KIRK_DATA_SIZE_ZERO;
    if (header->data_size < 0) return KIRK_INVALID_SIZE;

    int slot = (int)(raw_seed & 0xFFu);
    int max_slot = g_kirk4_strict_mode ? 0x40 : 0x80;
    if (slot >= max_slot) return KIRK_INVALID_SEED_CODE;

    key = kirk_4_7_get_key(slot);
    if (!key) return KIRK_INVALID_SEED_CODE;

    int data_size = header->data_size;
    if (outbuff != inbuff)
    {
        memcpy(outbuff, inbuff, sizeof(KIRK_AES128CBC_HEADER));
    }
    ((KIRK_AES128CBC_HEADER*)outbuff)->mode = KIRK_MODE_DECRYPT_CBC;

    /* ROM process_kirk4 -> aes_encrypt_cbc (0x01E4): 1 PRNG step + sub_438 tail pad */
    kirk_prng_step(&g_rng, prng_result);
    AES_set_key(&aesKey, key, 128);
    kirk_aes_cbc_encrypt_prng(&aesKey, inbuff + sizeof(KIRK_AES128CBC_HEADER),
                              outbuff + sizeof(KIRK_AES128CBC_HEADER), data_size, prng_result);

    return KIRK_OPERATION_SUCCESS;
}

int kirk_CMD5(u8* outbuff, const u8* inbuff)
{
    if (!outbuff || !inbuff) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0) return KIRK_NOT_INITIALIZED;

    const KIRK_AES128CBC_HEADER *header = (const KIRK_AES128CBC_HEADER*)inbuff;
    u8 key[0x10];
    u8 prng_result[20];
    AES_ctx aesKey;

    u32 raw_seed = (u32)header->keyseed;
    if (header->mode != KIRK_MODE_ENCRYPT_CBC || (raw_seed & 0x0300u) != 0x0100u) return KIRK_INVALID_MODE;
    if (!g_rng.seeded) return KIRK_NOT_INITIALIZED;
    if (header->data_size == 0) return KIRK_DATA_SIZE_ZERO;
    if (header->data_size < 0) return KIRK_INVALID_SIZE;

    int data_size = header->data_size;
    if (outbuff != inbuff)
    {
        memcpy(outbuff, inbuff, sizeof(KIRK_AES128CBC_HEADER));
    }
    ((KIRK_AES128CBC_HEADER*)outbuff)->mode = KIRK_MODE_DECRYPT_CBC;

    /* ROM kirk5 -> process_kirk4 -> aes_encrypt_cbc (0x01E4): 1 PRNG step + sub_438 tail pad */
    generate_key_from_mesh(key, 1);
    kirk_prng_step(&g_rng, prng_result);
    AES_set_key(&aesKey, key, 128);
    kirk_aes_cbc_encrypt_prng(&aesKey, inbuff + sizeof(KIRK_AES128CBC_HEADER),
                              outbuff + sizeof(KIRK_AES128CBC_HEADER), data_size, prng_result);

    return KIRK_OPERATION_SUCCESS;
}

int kirk_CMD6(u8* outbuff, const u8* inbuff)
{
    if (!outbuff || !inbuff) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0) return KIRK_NOT_INITIALIZED;

    const KIRK_AES128CBC_USER_HEADER *header = (const KIRK_AES128CBC_USER_HEADER*)inbuff;
    u8 key[0x10];
    u8 enc_seed[0x10];
    u8 userkey[0x10];
    u8 prng_step1[20];
    u8 prng_step2[20];
    AES_ctx aesKey;

    u32 raw_seed = (u32)header->keyseed;
    if (header->mode != KIRK_MODE_ENCRYPT_CBC || (raw_seed & 0x0300u) != 0x0200u) return KIRK_INVALID_MODE;
    if (!g_rng.seeded) return KIRK_NOT_INITIALIZED;
    if (header->data_size == 0) return KIRK_DATA_SIZE_ZERO;
    if (header->data_size < 0) return KIRK_INVALID_SIZE;

    int data_size = header->data_size;
    memcpy(userkey, header->userkey, 0x10);
    if (outbuff != inbuff)
    {
        memcpy(outbuff, inbuff, sizeof(KIRK_AES128CBC_USER_HEADER));
    }
    ((KIRK_AES128CBC_USER_HEADER*)outbuff)->mode = KIRK_MODE_DECRYPT_CBC;

    /* ROM kirk6 (0x0D2C): Step 1 uses PRNG_RESULT[4..19] encrypted under PCK_2 and userkey */
    kirk_prng_step(&g_rng, prng_step1);
    generate_key_from_mesh(key, 2);
    AES_set_key(&aesKey, key, 128);
    AES_encrypt(&aesKey, prng_step1 + 4, enc_seed);

    AES_set_key(&aesKey, userkey, 128);
    AES_encrypt(&aesKey, prng_step1 + 4, key);
    AES_set_key(&aesKey, key, 128);

    /* ROM sub_E14 (0x0E18): Step 2 steps PRNG once more for sub_438 tail padding */
    kirk_prng_step(&g_rng, prng_step2);
    kirk_aes_cbc_encrypt_prng(&aesKey, inbuff + sizeof(KIRK_AES128CBC_USER_HEADER),
                              outbuff + sizeof(KIRK_AES128CBC_USER_HEADER) + 0x10,
                              data_size, prng_step2);
    memcpy(outbuff + sizeof(KIRK_AES128CBC_USER_HEADER), enc_seed, 0x10);

    return KIRK_OPERATION_SUCCESS;
}

int kirk_CMD7(u8* outbuff, const u8* inbuff)
{
    if (!outbuff || !inbuff) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0) return KIRK_NOT_INITIALIZED;

    const KIRK_AES128CBC_HEADER *header = (const KIRK_AES128CBC_HEADER*)inbuff;
    const u8* key;
    AES_ctx aesKey;

    u32 raw_seed = (u32)header->keyseed;
    if (header->mode != KIRK_MODE_DECRYPT_CBC || (raw_seed & 0x0300u) != 0) return KIRK_INVALID_MODE;
    if (header->data_size == 0) return KIRK_DATA_SIZE_ZERO;
    if (header->data_size < 0) return KIRK_INVALID_SIZE;

    int slot = (int)(raw_seed & 0xFFu);
    key = kirk_4_7_get_key(slot);
    if (!key) return KIRK_INVALID_SIZE;

    AES_set_key(&aesKey, key, 128);
    kirk_aes_cbc_decrypt_exact(&aesKey, inbuff + sizeof(KIRK_AES128CBC_HEADER), outbuff, header->data_size);

    return KIRK_OPERATION_SUCCESS;
}

int kirk_CMD8(u8* outbuff, const u8* inbuff)
{
    if (!outbuff || !inbuff) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0) return KIRK_NOT_INITIALIZED;

    const KIRK_AES128CBC_HEADER *header = (const KIRK_AES128CBC_HEADER*)inbuff;
    u8 key[0x10];
    AES_ctx aesKey;

    u32 raw_seed = (u32)header->keyseed;
    if (header->mode != KIRK_MODE_DECRYPT_CBC || (raw_seed & 0x0300u) != 0x0100u) return KIRK_INVALID_MODE;
    if (header->data_size == 0) return KIRK_DATA_SIZE_ZERO;
    if (header->data_size < 0) return KIRK_INVALID_SIZE;

    generate_key_from_mesh(key, 1);
    AES_set_key(&aesKey, key, 128);
    kirk_aes_cbc_decrypt_exact(&aesKey, inbuff + sizeof(KIRK_AES128CBC_HEADER), outbuff, header->data_size);

    return KIRK_OPERATION_SUCCESS;
}

int kirk_CMD9(u8* outbuff, const u8* inbuff)
{
    if (!outbuff || !inbuff) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0) return KIRK_NOT_INITIALIZED;

    const KIRK_AES128CBC_USER_HEADER *header = (const KIRK_AES128CBC_USER_HEADER*)inbuff;
    u8 key[0x10];
    u8 keyseed[0x10];
    u8 userkey[0x10];
    AES_ctx aesKey;

    u32 raw_seed = (u32)header->keyseed;
    if (header->mode != KIRK_MODE_DECRYPT_CBC || (raw_seed & 0x0300u) != 0x0200u) return KIRK_INVALID_MODE;
    if (header->data_size == 0) return KIRK_DATA_SIZE_ZERO;
    if (header->data_size < 0) return KIRK_INVALID_SIZE;

    generate_key_from_mesh(key, 2);
    memcpy(userkey, header->userkey, 0x10);

    AES_set_key(&aesKey, key, 128);
    memcpy(keyseed, inbuff + sizeof(KIRK_AES128CBC_USER_HEADER), 0x10);
    AES_decrypt(&aesKey, keyseed, keyseed);
    AES_set_key(&aesKey, userkey, 128);
    AES_encrypt(&aesKey, keyseed, key);
    AES_set_key(&aesKey, key, 128);

    kirk_aes_cbc_decrypt_exact(&aesKey, inbuff + 0x34, outbuff, header->data_size);

    return KIRK_OPERATION_SUCCESS;
}

int kirk_CMD10(const u8* inbuff)
{
    /* ROM kirkA (0x1A70..0x1B48): header-only signature verification (0x30 bytes at src + 0x60..0x8F) */
    if (!inbuff) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0) return KIRK_NOT_INITIALIZED;

    const KIRK_CMD1_HEADER* header = (const KIRK_CMD1_HEADER*)inbuff;
    AES_ctx hdr_ctx;
    const u8* px = NULL;
    const u8* py = NULL;

    if (header->mode == KIRK_MODE_CMD1)
    {
        hdr_ctx = aes_kirk1;
        px = Px1;
        py = Py1;
    }
    else if (header->mode == KIRK_MODE_CMD2)
    {
        AES_set_key(&hdr_ctx, keyvault[3], 128);
        px = Px2;
        py = Py2;
    }
    else if (header->mode == KIRK_MODE_CMD3)
    {
        u8 genkey[0x10];
        generate_key_from_mesh(genkey, 0);
        AES_set_key(&hdr_ctx, genkey, 128);
        px = Px3;
        py = Py3;
    }
    else
    {
        return KIRK_INVALID_MODE;
    }

    if (header->data_size == 0) return KIRK_DATA_SIZE_ZERO;

    if ((header->ecdsa_hash & 1) != 0)
    {
        return kirk_verify_ecdsa_header(inbuff, px, py);
    }
    return kirk_verify_cmac_header(inbuff, &hdr_ctx, NULL);
}

int kirk_CMD11(u8* outbuff, const u8* inbuff)
{
    if (!outbuff || !inbuff) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0) return KIRK_NOT_INITIALIZED;

    const KIRK_SHA1_HEADER *header = (const KIRK_SHA1_HEADER *)inbuff;
    SHA_CTX sha;
    if (header->data_size == 0) return KIRK_DATA_SIZE_ZERO;

    SHAInit(&sha);
    SHAUpdate(&sha, inbuff + sizeof(KIRK_SHA1_HEADER), header->data_size);
    SHAFinal(outbuff, &sha);
    return KIRK_OPERATION_SUCCESS;
}

int kirk_CMD12(u8* outbuff)
{
    if (!outbuff) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0 || !g_rng.seeded) return KIRK_NOT_INITIALIZED;

    u8 k[0x15];
    u8 pub[0x28];
    KIRK_CMD12_BUFFER *keypair = (KIRK_CMD12_BUFFER *)outbuff;

    /* ROM kirkC (0x1C60): draws 20-byte private key d via gen_random_bytes(USE_USER_CURVE=1) */
    k[0] = 0;
    int ret = kirk_prng_gen_random_bytes(1, k + 1);
    if (ret != KIRK_OPERATION_SUCCESS) return ret;

    ecdsa_set_curve(ec_p, ec_a, ec_b2, ec_N2, Gx2, Gy2);
    memcpy(keypair->private_key, k + 1, 0x14);
    ec_priv_to_pub(k, pub);
    memcpy(keypair->public_key.x, pub, 0x28);

    return KIRK_OPERATION_SUCCESS;
}

int kirk_CMD13(u8* outbuff, const u8* inbuff)
{
    if (!outbuff || !inbuff) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0) return KIRK_NOT_INITIALIZED;

    u8 k[0x15];
    const KIRK_CMD13_BUFFER *pointmult = (const KIRK_CMD13_BUFFER *)inbuff;
    if (!kirk_is_valid_curve2_scalar(pointmult->multiplier)) return KIRK_SIG_CHECK_INVALID;

    k[0] = 0;
    ecdsa_set_curve(ec_p, ec_a, ec_b2, ec_N2, Gx2, Gy2);
    ecdsa_set_pub((const u8*)pointmult->public_key.x);
    memcpy(k + 1, pointmult->multiplier, 0x14);
    ec_pub_mult(k, outbuff);
    return KIRK_OPERATION_SUCCESS;
}

int kirk_CMD14(u8* outbuff)
{
    /* ROM kirkE (0x1D74): outputs 20 bytes via gen_random_bytes(USE_USER_CURVE=1) */
    return kirk_prng_gen_random_bytes(1, outbuff);
}

int kirk_CMD15(u8* outbuff, const u8* inbuff)
{
    /* ROM kirkF (0x1FD8): PRNG Init / Reseed (28-byte input -> 28-byte output) */
    if (!outbuff || !inbuff) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0) return KIRK_NOT_INITIALIZED;

    u8 src_copy[sizeof(KIRK_CMD15_BUFFER)];
    u8 trng_32b[32];
    u8 trng_sha1[20];
    u8 unused_prng_out[20];
    SHA_CTX sha;

    /* Copy input first so in-place (outbuff == inbuff) is safe */
    memcpy(src_copy, inbuff, sizeof(src_copy));

    g_rng.seeded = 1;

    /* Increment 64-bit big-endian counter: C_0 = (C_in + 1) mod 2^64 */
    u32 c_hi = kirk_load_be32(src_copy + 0);
    u32 c_lo = kirk_load_be32(src_copy + 4) + 1u;
    if (c_lo == 0)
    {
        c_hi += 1u;
    }
    kirk_store_be32(outbuff + 0, c_hi);
    kirk_store_be32(outbuff + 4, c_lo);

    /* Initialize keyseed = 0x00000000_00000000 || C_0 */
    memset(g_rng.keyseed, 0, 8);
    memcpy(g_rng.keyseed + 8, outbuff, 8);

    /* Sample 32-byte dummy hardware TRNG registers (0xE000110C..0x112B), hash with SHA-1, XOR with S_in */
    kirk_sample_dummy_trng(trng_32b);
    SHAInit(&sha);
    SHAUpdate(&sha, trng_32b, 32);
    SHAFinal(trng_sha1, &sha);

    for (int i = 0; i < 20; i++)
    {
        g_rng.xkey[i] = src_copy[8 + i] ^ trng_sha1[i];
    }

    /* Execute initial FIPS 186-2 PRNG step (PRNG_MODE = 3) and export XKEY_0 */
    kirk_prng_step(&g_rng, unused_prng_out);
    memcpy(outbuff + 8, g_rng.xkey, 20);

    return KIRK_OPERATION_SUCCESS;
}

void generate_key_from_mesh(u8 *key, int param)
{
    if (!key) return;
    u8 genkey[0x10];
    AES_ctx aes_ctx;
    int rounds = (param >> 1) + 1;

    memcpy(genkey, &g_mesh[(param & 1) * 0x10], 0x10);
    AES_set_key(&aes_ctx, &g_mesh[0x20], 128);

    for (int i = 0; i < rounds; i++)
    {
        AES_encrypt(&aes_ctx, genkey, genkey);
    }
    memcpy(key, genkey, 0x10);
}

void decrypt_kirk16_private(u8 *dA_out, const u8 *dA_enc)
{
    if (!dA_out || !dA_enc) return;
    u8 genkey[0x10];
    AES_ctx aes_ctx;

    generate_key_from_mesh(genkey, 3);
    AES_set_key(&aes_ctx, genkey, 128);
    AES_cbc_decrypt(&aes_ctx, dA_enc, dA_out, 0x20);
}

void encrypt_kirk16_private(u8 *dA_out, const u8 *dA_dec)
{
    if (!dA_out || !dA_dec) return;
    u8 genkey[0x10];
    AES_ctx aes_ctx;

    generate_key_from_mesh(genkey, 3);
    AES_set_key(&aes_ctx, genkey, 128);
    AES_cbc_encrypt(&aes_ctx, dA_dec, dA_out, 0x20);
}

void init_mesh(void)
{
    u8 fuseid[8];
    u8 subkey_1[0x10], subkey_2[0x10];
    AES_ctx aes_ctx;
    memset(g_mesh, 0, 0x40);

    fuseid[7] = (u8)(g_fuse90 & 0xFF);
    fuseid[6] = (u8)((g_fuse90 >> 8) & 0xFF);
    fuseid[5] = (u8)((g_fuse90 >> 16) & 0xFF);
    fuseid[4] = (u8)((g_fuse90 >> 24) & 0xFF); 
    fuseid[3] = (u8)(g_fuse94 & 0xFF);
    fuseid[2] = (u8)((g_fuse94 >> 8) & 0xFF);
    fuseid[1] = (u8)((g_fuse94 >> 16) & 0xFF);
    fuseid[0] = (u8)((g_fuse94 >> 24) & 0xFF);

    AES_set_key(&aes_ctx, MASTER_KEY, 128);  

    for (int i = 0; i < 0x10; i++)
    {
        subkey_2[i] = subkey_1[i] = fuseid[i % 8];
    }

    for (int i = 0; i < 3; i++)
    {
        AES_encrypt(&aes_ctx, subkey_1, subkey_1);
        AES_decrypt(&aes_ctx, subkey_2, subkey_2);
    }

    AES_set_key(&aes_ctx, subkey_1, 128);

    for (int i = 0; i < 3; i++)
    {
        for (int k = 0; k < 3; k++)
        {
            AES_encrypt(&aes_ctx, subkey_2, subkey_2);
        }
        memcpy(&g_mesh[i * 0x10], subkey_2, 0x10);
    }
}

int kirk_CMD16(u8* outbuff, const u8* inbuff)
{
    if (!outbuff || !inbuff) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0 || !g_rng.seeded) return KIRK_NOT_INITIALIZED;

    u8 dec_private[0x20];
    u8 sig_r[20];
    u8 sig_s[20];
    const KIRK_CMD16_BUFFER *signbuf = (const KIRK_CMD16_BUFFER *)inbuff;
    ECDSA_SIG *sig = (ECDSA_SIG *)outbuff;

    decrypt_kirk16_private(dec_private, signbuf->enc_private);
    if (!kirk_is_valid_curve2_scalar(dec_private)) return KIRK_SIG_CHECK_INVALID;
    memset(&dec_private[0x14], 0, 0xC);

    ecdsa_set_curve(ec_p, ec_a, ec_b2, ec_N2, Gx2, Gy2);
    ecdsa_set_priv(dec_private);
    ecdsa_sign(signbuf->message_hash, sig_r, sig_s);
    memcpy(sig->r, sig_r, 20);
    memcpy(sig->s, sig_s, 20);
    return KIRK_OPERATION_SUCCESS;
}

int kirk_CMD17(const u8* inbuff)
{
    if (!inbuff) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0) return KIRK_NOT_INITIALIZED;

    const KIRK_CMD17_BUFFER *sig = (const KIRK_CMD17_BUFFER *)inbuff;
    ecdsa_set_curve(ec_p, ec_a, ec_b2, ec_N2, Gx2, Gy2);
    ecdsa_set_pub(sig->public_key.x);

    if (ecdsa_verify(sig->message_hash, sig->signature.r, sig->signature.s))
    {
        return KIRK_OPERATION_SUCCESS;
    }
    return KIRK_SIG_CHECK_INVALID;
}

int kirk_CMD18(const u8* inbuff)
{
    if (!inbuff) return KIRK_INVALID_SIZE;
    if (is_kirk_initialized == 0) return KIRK_NOT_INITIALIZED;

    u8 cmac_hash[0x10];
    u8 key[0x10];
    AES_ctx cmackey;

    generate_key_from_mesh(key, 4);
    AES_set_key(&cmackey, key, 128);
    AES_CMAC(&cmackey, inbuff, 0xA8, cmac_hash);

    if (memcmp(cmac_hash, inbuff + 0xA8, 16) != 0) return KIRK_SIG_CHECK_INVALID;
    return KIRK_OPERATION_SUCCESS;
}

int kirk_init(void)
{
    return kirk_init2((const u8*)"Lazy Dev should have initialized!", 33, 0xBABEF00D, 0xDEADBEEF);
}

int kirk_init2(const u8 *rnd_seed, u32 seed_size, u32 fuseid_90, u32 fuseid_94)
{
    KIRK_CMD15_BUFFER cmd15_in;
    KIRK_CMD15_BUFFER cmd15_out;

    g_fuse90 = fuseid_90;
    g_fuse94 = fuseid_94;
    init_mesh();
    AES_set_key(&aes_kirk1, keyvault[2], 128);
    memset(&g_rng, 0, sizeof(g_rng));
    is_kirk_initialized = 1;

    /* Seed the hardware FIPS 186-2 PRNG via CMD15 (0x0F) */
    memset(&cmd15_in, 0, sizeof(cmd15_in));
    if (seed_size > 0 && rnd_seed != NULL)
    {
        SHA_CTX sha;
        SHAInit(&sha);
        SHAUpdate(&sha, rnd_seed, (int)seed_size);
        SHAFinal(cmd15_in.seed, &sha);
    }

    return kirk_CMD15((u8*)&cmd15_out, (const u8*)&cmd15_in);
}

int kirk_init_from_cmd15(const u8 *cmd15_out, u32 fuseid_90, u32 fuseid_94)
{
    if (!cmd15_out) return KIRK_INVALID_SIZE;

    u8 resp_copy[sizeof(KIRK_CMD15_BUFFER)];
    u8 pck6[16];
    u8 keyseed_init[16];
    AES_ctx aes_pck6;

    memcpy(resp_copy, cmd15_out, sizeof(resp_copy));

    g_fuse90 = fuseid_90;
    g_fuse94 = fuseid_94;
    init_mesh();
    AES_set_key(&aes_kirk1, keyvault[2], 128);

    /* Reconstruct post-0x0F internal SRAM keyseed_0 = AES_ECB(PCK_6, 0^64 || C_0) and XKEY_0 */
    generate_key_from_mesh(pck6, 6);
    memset(keyseed_init, 0, 8);
    memcpy(keyseed_init + 8, resp_copy, 8);
    AES_set_key(&aes_pck6, pck6, 128);
    AES_encrypt(&aes_pck6, keyseed_init, g_rng.keyseed);

    memcpy(g_rng.xkey, resp_copy + 8, 20);
    g_rng.seeded = 1;
    is_kirk_initialized = 1;

    return KIRK_OPERATION_SUCCESS;
}

const u8* kirk_4_7_get_key(int key_type)
{
    if (key_type < 0 || key_type >= 0x80) return NULL;
    return keyvault[key_type + 4];
}

void hex_dump(const char* str, const u8* buf, int size)
{
    if (!buf || size <= 0) return;
    if (str) printf("%s:", str);

    for (int i = 0; i < size; i++) {
        if ((i % 16) == 0) {
            printf("\n%4X:", i);
        }
        printf(" %02X", buf[i]);
    }
    printf("\n\n");
}

int sceUtilsBufferCopyWithRange(u8* outbuff, int outsize, const u8* inbuff, int insize, int cmd)
{
    (void)outsize;
    switch(cmd)
    {
        case KIRK_CMD_0_DEVKIT_DECRYPT:     return kirk_CMD0(outbuff, inbuff);
        case KIRK_CMD_1_DECRYPT_VERIFY:     return kirk_CMD1(outbuff, inbuff);
        case KIRK_CMD_2:                    return kirk_CMD2(outbuff, inbuff);
        case KIRK_CMD_3_DECRYPT_VERIFY:     return kirk_CMD3(outbuff, inbuff);
        case KIRK_CMD_ENCRYPT_IV_0:         return kirk_CMD4(outbuff, inbuff);
        case KIRK_CMD_DECRYPT_IV_0:         return kirk_CMD7(outbuff, inbuff);
        case KIRK_CMD_ENCRYPT_IV_FUSE:      return kirk_CMD5(outbuff, inbuff);
        case KIRK_CMD_DECRYPT_IV_FUSE:      return kirk_CMD8(outbuff, inbuff);
        case KIRK_CMD_ENCRYPT_IV_USER:      return kirk_CMD6(outbuff, inbuff);
        case KIRK_CMD_DECRYPT_IV_USER:      return kirk_CMD9(outbuff, inbuff);
        case KIRK_CMD_PRIV_SIGN_CHECK:      return kirk_CMD10(inbuff);
        case KIRK_CMD_SHA1_HASH:            return kirk_CMD11(outbuff, inbuff);
        case KIRK_CMD_ECDSA_GEN_KEYS:       return kirk_CMD12(outbuff);
        case KIRK_CMD_ECDSA_MULTIPLY_POINT: return kirk_CMD13(outbuff, inbuff);
        case KIRK_CMD_PRNG:                 return kirk_CMD14(outbuff);
        case KIRK_CMD_15:                   return kirk_CMD15(outbuff, inbuff);
        case KIRK_CMD_ECDSA_SIGN:           return kirk_CMD16(outbuff, inbuff);
        case KIRK_CMD_ECDSA_VERIFY:         return kirk_CMD17(inbuff);
        case KIRK_CMD_CERT_VERIFY:          return kirk_CMD18(inbuff);
        case KIRK_CMD_1_ENCRYPT:            return kirk_CMD1ENC(outbuff, inbuff, insize, 1);
        case KIRK_CMD_3_ENCRYPT:            return kirk_CMD3ENC(outbuff, inbuff, insize, 1);
        default:                            return KIRK_INVALID_OPERATION;
    }
}
