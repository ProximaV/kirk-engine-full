// Test harness for kirk engine

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../libkirk/kirk_engine.h"
#include "../libkirk/AES.h"
#include "../libkirk/SHA1.h"
#include "../libkirk/ecdsa.h"

unsigned char kirk7tests[0x80][0x10] = {
	{0x4C, 0x64, 0xBD, 0xF4, 0x98, 0x3A, 0xAE, 0xAB, 0x5E, 0x96, 0x7C, 0xE2, 0xE7, 0xBE, 0x10, 0x78},
	{0xCF, 0xED, 0x17, 0xE0, 0x89, 0x7C, 0x23, 0xF3, 0xFB, 0xDD, 0x13, 0x45, 0x12, 0xEC, 0x63, 0x61},
	{0x5F, 0x57, 0x6F, 0xB1, 0xF7, 0x5A, 0x8D, 0xFD, 0x65, 0xE2, 0xF1, 0xCA, 0xA9, 0xE3, 0xBE, 0x56},
	{0xE4, 0x8B, 0x57, 0x4C, 0x6E, 0xAF, 0x62, 0x51, 0x5C, 0x44, 0x52, 0x1D, 0xBA, 0x7D, 0xD4, 0x32},
	{0xC1, 0xBC, 0x73, 0x75, 0x8B, 0xEB, 0x7F, 0x27, 0x0A, 0xC5, 0x91, 0x61, 0x5F, 0xE0, 0xC9, 0x90},
	{0x2C, 0x54, 0x90, 0x63, 0x0A, 0x9E, 0x20, 0xF1, 0xD0, 0xA2, 0xFD, 0xC6, 0xE6, 0x4D, 0xAF, 0xF2},
	{0x3D, 0x15, 0x52, 0x25, 0x03, 0xE1, 0x20, 0x55, 0x47, 0x33, 0x5D, 0xE3, 0xF0, 0xE7, 0x94, 0x5E},
	{0xCE, 0xC2, 0xC1, 0xD9, 0x89, 0xF7, 0x97, 0xF2, 0xE4, 0xBC, 0xBF, 0x19, 0x70, 0x7E, 0xC4, 0x38},
	{0x85, 0x0D, 0x65, 0x85, 0x4F, 0xB6, 0xA9, 0xB5, 0x76, 0x2D, 0xA8, 0xB0, 0xAB, 0xF2, 0x3E, 0xD4},
	{0xCB, 0x3C, 0x6B, 0xA6, 0xCF, 0x5D, 0x26, 0xF7, 0x83, 0x3E, 0xF5, 0x54, 0x4B, 0x0A, 0x5D, 0xCF},
	{0xE9, 0xD1, 0xEE, 0x42, 0x8D, 0xDA, 0x45, 0xE7, 0x9B, 0xA2, 0x7C, 0xD4, 0xE1, 0x0D, 0xAB, 0xFA},
	{0x74, 0xB0, 0x85, 0xE2, 0x0F, 0xA2, 0x6F, 0x77, 0x6A, 0x62, 0xA9, 0xF6, 0x0D, 0x7A, 0x58, 0xFA},
	{0x56, 0x2D, 0xD2, 0xAD, 0x83, 0xFA, 0x7B, 0x61, 0x22, 0x63, 0xC6, 0x87, 0x8B, 0x49, 0x14, 0x97},
	{0x86, 0x0A, 0x8A, 0x65, 0xC0, 0xDF, 0x9C, 0x5A, 0xCF, 0x95, 0x13, 0xC7, 0xF9, 0x87, 0xE0, 0xB4},
	{0x39, 0x74, 0x44, 0xE0, 0x21, 0xB1, 0x79, 0x8A, 0x6D, 0x1E, 0x4E, 0x5B, 0x88, 0x47, 0x09, 0x43},
	{0x2C, 0x58, 0x69, 0x93, 0x9F, 0xEF, 0x36, 0xB8, 0xA9, 0x67, 0x06, 0xD5, 0x6F, 0x3A, 0xC6, 0xED},
	{0x96, 0xAD, 0xF5, 0x4E, 0x2B, 0x1B, 0x11, 0x43, 0x01, 0x69, 0xDA, 0xFA, 0x2B, 0x22, 0xEF, 0x8E},
	{0x90, 0xE6, 0xBB, 0x58, 0x5D, 0xBC, 0x22, 0x2B, 0x1E, 0x26, 0x86, 0xB5, 0x99, 0xDB, 0x6F, 0x91},
	{0x25, 0xF1, 0x3A, 0x74, 0x00, 0x24, 0x14, 0x2C, 0xDB, 0xE7, 0x1D, 0x18, 0x12, 0x96, 0x41, 0x5A},
	{0x51, 0xB2, 0x01, 0x86, 0x94, 0x21, 0xFA, 0xD3, 0x14, 0x6B, 0xFC, 0x89, 0x2F, 0xDC, 0x99, 0x44},
	{0x56, 0xB7, 0xD4, 0xDC, 0x83, 0x6E, 0x97, 0x49, 0xC4, 0x6D, 0xFA, 0x72, 0xA9, 0x74, 0x03, 0xC5},
	{0xBB, 0x94, 0x0C, 0x19, 0xF3, 0x1F, 0x66, 0x1F, 0x8A, 0x79, 0xC2, 0xCF, 0x8E, 0x0B, 0x01, 0x21},
	{0xCD, 0x80, 0x17, 0x39, 0xFA, 0x57, 0x3D, 0x73, 0x0E, 0xBB, 0x9C, 0xB7, 0xD3, 0x5F, 0x59, 0xF9},
	{0x3A, 0xA2, 0x57, 0x16, 0xCA, 0xA1, 0xC5, 0x2E, 0x06, 0xD2, 0x31, 0xF7, 0xC9, 0xE8, 0x51, 0x66},
	{0xA8, 0x12, 0x30, 0xB3, 0xBA, 0x02, 0x5F, 0x3D, 0x99, 0x33, 0x01, 0x4D, 0x6B, 0xD9, 0x2E, 0x3E},
	{0x79, 0x9A, 0x56, 0x66, 0x1F, 0xFA, 0x69, 0xAC, 0xA0, 0x58, 0x49, 0x51, 0xEF, 0x1D, 0xA1, 0xDD},
	{0x85, 0x40, 0x2B, 0x91, 0x3E, 0xEC, 0x68, 0x60, 0x87, 0x71, 0xBF, 0xEA, 0x74, 0xFB, 0x10, 0x3A},
	{0x2F, 0xA8, 0x12, 0xB3, 0x68, 0xB1, 0x44, 0xCF, 0x09, 0xC4, 0xDE, 0x4C, 0xF9, 0x00, 0x60, 0xE7},
	{0xC9, 0x2A, 0xD2, 0x53, 0x5D, 0x3C, 0xD6, 0xB2, 0x9E, 0x41, 0x21, 0xFF, 0x1D, 0xAE, 0x19, 0x16},
	{0x22, 0x02, 0x56, 0x57, 0xD0, 0x37, 0x5A, 0x7E, 0x75, 0xD4, 0x5E, 0x7D, 0xFA, 0x99, 0x6B, 0x51},
	{0x4F, 0x94, 0xD2, 0x3C, 0x13, 0x04, 0x67, 0x17, 0x24, 0xC6, 0x33, 0xBA, 0xDA, 0x1D, 0xBE, 0x3D},
	{0xA9, 0x7C, 0xD8, 0xAD, 0x00, 0xC9, 0x00, 0x3C, 0xCA, 0xDA, 0x02, 0x24, 0x28, 0x3E, 0xD8, 0xA0},
	{0xBD, 0x91, 0x2E, 0xD1, 0x3A, 0x8B, 0x66, 0x95, 0x51, 0x78, 0x7B, 0xFC, 0x76, 0x44, 0xB0, 0x9D},
	{0xDD, 0x48, 0xB4, 0xCD, 0x61, 0x6F, 0xA7, 0xF9, 0x19, 0x4B, 0xDC, 0xD7, 0x6E, 0x05, 0x3E, 0x56},
	{0x64, 0x41, 0x49, 0xED, 0x1F, 0x4B, 0xF6, 0x1C, 0xCB, 0xF3, 0x97, 0xB3, 0x7B, 0xEE, 0x8D, 0x7F},
	{0x15, 0x34, 0x82, 0xF0, 0x78, 0x4C, 0xED, 0x7F, 0x2D, 0xBB, 0x8A, 0xE9, 0xED, 0xFA, 0xBE, 0x9B},
	{0xE5, 0x48, 0xFD, 0xE9, 0x70, 0x47, 0x05, 0x27, 0x1C, 0x50, 0x25, 0x77, 0x76, 0xCA, 0x52, 0x52},
	{0x9A, 0x91, 0xEC, 0x08, 0x3E, 0x92, 0xB5, 0xC6, 0x8A, 0x30, 0xB8, 0x92, 0x6C, 0x44, 0x9B, 0x1E},
	{0x0E, 0x0D, 0xE0, 0x0E, 0x0F, 0x94, 0xDC, 0x0D, 0x83, 0x33, 0x27, 0x74, 0xA8, 0x27, 0x47, 0xE7},
	{0xC5, 0x57, 0xF8, 0xA0, 0xC6, 0x88, 0xCE, 0x9A, 0x59, 0x1B, 0x91, 0x4E, 0x07, 0x2E, 0xD6, 0xEA},
	{0x4D, 0x1C, 0x49, 0xF8, 0xFA, 0xC4, 0x04, 0x31, 0xC5, 0x26, 0x17, 0x27, 0x0A, 0x40, 0xE3, 0xEF},
	{0x4C, 0x5A, 0x7F, 0x60, 0x40, 0x61, 0xDD, 0xD3, 0xC2, 0x32, 0x86, 0x06, 0x37, 0xD8, 0xEE, 0xC7},
	{0x08, 0x58, 0x03, 0x35, 0x24, 0x0D, 0x55, 0x34, 0xD8, 0x62, 0xC2, 0x18, 0xAA, 0xDD, 0x76, 0xE9},
	{0x33, 0x9E, 0x5A, 0xDB, 0xB3, 0x43, 0x29, 0xA1, 0x2F, 0xD1, 0x78, 0x33, 0xDD, 0x8F, 0xD3, 0x83},
	{0x33, 0xB4, 0xBC, 0xD6, 0xF5, 0xD7, 0x52, 0x1A, 0xB0, 0xC4, 0x4C, 0x80, 0x79, 0x6E, 0x26, 0x93},
	{0x2D, 0xC4, 0x4E, 0x3E, 0xF4, 0xC4, 0xD9, 0x74, 0x71, 0x1F, 0x6D, 0x47, 0xC9, 0x8B, 0x28, 0x5F},
	{0xFE, 0x24, 0x95, 0x25, 0x3E, 0x16, 0x63, 0x83, 0x57, 0x6D, 0xB1, 0xE5, 0x5F, 0xEE, 0x70, 0x59},
	{0xF3, 0xD3, 0x7B, 0x50, 0x03, 0xBF, 0x66, 0xB3, 0x87, 0xD2, 0xD2, 0x98, 0x9F, 0x0C, 0x01, 0x27},
	{0xA8, 0xD1, 0x44, 0xF9, 0x38, 0x0F, 0xDD, 0x0D, 0x24, 0xF4, 0xCD, 0x62, 0x19, 0x95, 0x54, 0x6F},
	{0xD5, 0x17, 0xAD, 0x00, 0xEC, 0x29, 0x2E, 0x43, 0x9C, 0x4D, 0x96, 0xB3, 0x81, 0x3F, 0xD3, 0xDC},
	{0x23, 0xF5, 0xCB, 0xC6, 0x7B, 0x71, 0x53, 0x3F, 0x5C, 0xD3, 0x0F, 0x1F, 0x71, 0x83, 0x11, 0xB7},
	{0x67, 0x3E, 0x09, 0xC3, 0xFC, 0xC3, 0x69, 0x52, 0xAC, 0x1A, 0x9F, 0xF5, 0xCA, 0xDD, 0xFE, 0xFF},
	{0x4C, 0xF6, 0x07, 0xD1, 0xFA, 0x6E, 0xA3, 0x4F, 0x93, 0x39, 0x85, 0x93, 0x5A, 0xF6, 0x84, 0xCD},
	{0x17, 0x89, 0x41, 0x2F, 0xD4, 0xDC, 0x92, 0x65, 0x29, 0xC2, 0x4F, 0x68, 0x65, 0x60, 0xD7, 0x80},
	{0xF0, 0x3C, 0x4A, 0x41, 0xEB, 0xC1, 0xA4, 0x6F, 0x27, 0x52, 0x9D, 0xFD, 0x98, 0x36, 0xDE, 0x7B},
	{0xFA, 0xCC, 0xEB, 0x2C, 0x25, 0x65, 0xDD, 0x6E, 0x22, 0x4D, 0xD9, 0x08, 0x5A, 0x33, 0x04, 0x86},
	{0xBB, 0xCF, 0xA2, 0x1C, 0x1C, 0xA0, 0xA1, 0x38, 0xD2, 0xA2, 0x7F, 0xCF, 0x2E, 0x15, 0x45, 0xBE},
	{0x43, 0xD3, 0x48, 0x89, 0x9C, 0xD8, 0x39, 0x5C, 0x26, 0x80, 0x62, 0xE7, 0xDA, 0xDD, 0x8F, 0xE4},
	{0xD8, 0xE6, 0x35, 0xBD, 0x03, 0x21, 0x58, 0x27, 0x21, 0xA0, 0xD0, 0xDC, 0x49, 0x10, 0x01, 0x36},
	{0x67, 0xE5, 0x65, 0x30, 0xDA, 0x8D, 0x49, 0xB3, 0x4E, 0x42, 0x2E, 0xC6, 0xF0, 0x71, 0xF1, 0xAF},
	{0xA9, 0xCB, 0x6D, 0x33, 0xF3, 0x30, 0x91, 0xCF, 0x40, 0x42, 0xD0, 0x73, 0xCD, 0x58, 0x7D, 0x5D},
	{0x15, 0x58, 0xC7, 0x3F, 0xDF, 0xB8, 0xF2, 0x78, 0x4D, 0x79, 0x1A, 0xF9, 0x2D, 0x55, 0x6C, 0x2F},
	{0xF2, 0x01, 0x71, 0xB9, 0x29, 0xE0, 0x90, 0x84, 0xAC, 0x75, 0xB1, 0x95, 0xF4, 0x5A, 0xDD, 0x10},
	{0xFC, 0x1E, 0xDB, 0xE5, 0x34, 0xE6, 0x15, 0x62, 0x19, 0x7F, 0x92, 0x6C, 0x09, 0x52, 0xB1, 0xAE},
	{0x8D, 0x67, 0x88, 0xC6, 0x29, 0x3F, 0xB0, 0x7B, 0x23, 0x60, 0x32, 0xD2, 0x2C, 0x98, 0x32, 0x66},
	{0x97, 0x8B, 0xC1, 0xE2, 0x82, 0x4E, 0x86, 0x1A, 0xED, 0x0F, 0xBD, 0xD8, 0x85, 0xCF, 0x95, 0x20},
	{0xDB, 0x00, 0x10, 0xE5, 0xB7, 0xE9, 0x60, 0x6D, 0x3E, 0x72, 0xBA, 0x32, 0xC8, 0x43, 0xED, 0xB6},
	{0xF1, 0xDB, 0x06, 0x4C, 0x23, 0x88, 0xF5, 0xB7, 0xBC, 0x5F, 0x8A, 0x51, 0x6A, 0x8B, 0x85, 0x76},
	{0x6A, 0x6D, 0xFE, 0xBC, 0x7A, 0xD2, 0x6E, 0x30, 0xCF, 0xFC, 0x74, 0x01, 0x25, 0x86, 0x00, 0xF8},
	{0xA6, 0xA6, 0xE1, 0x57, 0xF2, 0xB4, 0x9A, 0xB2, 0x0A, 0x7B, 0x2E, 0x24, 0x5C, 0xC5, 0xAF, 0x00},
	{0xD8, 0x86, 0x95, 0x02, 0xB3, 0xE5, 0x06, 0x94, 0x52, 0x7B, 0xC4, 0x60, 0x27, 0x38, 0xDC, 0x69},
	{0x15, 0xE2, 0x85, 0x0C, 0x49, 0x65, 0xBF, 0x78, 0xF7, 0xA0, 0xDE, 0x8E, 0x07, 0x94, 0x17, 0x18},
	{0x32, 0x5B, 0x67, 0xD8, 0x74, 0xA0, 0x24, 0x21, 0x6D, 0xE2, 0x89, 0x69, 0x81, 0x9B, 0x30, 0x6D},
	{0x0F, 0x91, 0xF9, 0x51, 0xCA, 0x4A, 0xCF, 0x6E, 0xC2, 0x74, 0xF7, 0xA9, 0xEF, 0x3C, 0x9A, 0xD3},
	{0xFD, 0xB9, 0x85, 0x4F, 0x7C, 0xEA, 0x8B, 0xCB, 0x1C, 0x62, 0x65, 0x14, 0x87, 0x72, 0x74, 0x0F},
	{0x39, 0xBA, 0x18, 0xA7, 0xB8, 0xF8, 0xC5, 0xF9, 0x92, 0xB9, 0xF1, 0x64, 0x0A, 0xAB, 0x6B, 0x38},
	{0xF3, 0x2A, 0xDF, 0x3D, 0x97, 0x7D, 0x82, 0xEF, 0x1E, 0x27, 0xD4, 0xE6, 0xDA, 0xE1, 0xE5, 0x41},
	{0xFA, 0x3D, 0x7E, 0x21, 0xFE, 0xA9, 0xA0, 0x01, 0x20, 0xBF, 0x1A, 0xBE, 0x55, 0x21, 0xE4, 0x32},
	{0x08, 0x0B, 0xEC, 0x8B, 0x80, 0xEE, 0xF8, 0x1E, 0x20, 0x8E, 0xAB, 0x46, 0xD7, 0x66, 0x7A, 0xA6},
	{0xFA, 0x5F, 0xE5, 0xF2, 0xB2, 0x70, 0xCA, 0x4E, 0x81, 0xD3, 0x61, 0x89, 0x51, 0xD8, 0x05, 0xB0},
	{0xA8, 0x8E, 0xAD, 0xCC, 0x17, 0x49, 0xE8, 0x2E, 0x95, 0x04, 0x2F, 0x1F, 0x88, 0xA3, 0xF5, 0x71},
	{0xEC, 0xF9, 0xFC, 0x4D, 0xD8, 0x10, 0xD4, 0x07, 0x4A, 0x24, 0x31, 0x79, 0xAF, 0x78, 0xC8, 0xF9},
	{0xFF, 0xF8, 0xA1, 0x92, 0xEB, 0x72, 0xEE, 0x42, 0x5F, 0x30, 0x76, 0x4E, 0x50, 0xEB, 0x82, 0x5D},
	{0x9C, 0x3C, 0x4F, 0x4B, 0x30, 0xDC, 0x30, 0x25, 0xBE, 0xCE, 0xF1, 0xCC, 0x8E, 0x97, 0xBB, 0x75},
	{0x1C, 0x03, 0x4F, 0x75, 0xAE, 0x76, 0xC1, 0xC5, 0xE5, 0x63, 0x31, 0x72, 0xE5, 0xF0, 0xA2, 0x58},
	{0xC2, 0xF1, 0x20, 0x39, 0x6C, 0x6D, 0xA0, 0x12, 0x2C, 0x63, 0xFC, 0x17, 0x57, 0xA0, 0x71, 0x80},
	{0x3F, 0x16, 0x29, 0xB7, 0xAC, 0x3A, 0x97, 0x7B, 0x53, 0x98, 0xBD, 0x3B, 0xB2, 0x21, 0x5C, 0x8F},
	{0x07, 0x8F, 0xA2, 0xCB, 0x66, 0x9B, 0x4E, 0x16, 0x69, 0x02, 0x8B, 0xB1, 0x6B, 0x86, 0x4E, 0x9A},
	{0x5D, 0x63, 0xCB, 0x5D, 0xDB, 0xDC, 0xD2, 0xDC, 0xF6, 0x9C, 0xCC, 0x06, 0x43, 0xF0, 0x6A, 0xC3},
	{0x8A, 0x45, 0x36, 0xD8, 0x69, 0x59, 0xBC, 0xD4, 0xD3, 0x6A, 0xE3, 0x17, 0x32, 0x27, 0xE5, 0xC3},
	{0x04, 0xE5, 0xD1, 0x37, 0x26, 0x28, 0xF6, 0xA1, 0x27, 0x0C, 0xA6, 0x8E, 0xC5, 0x10, 0x86, 0x44},
	{0xC8, 0xE0, 0x4E, 0x7D, 0xBD, 0x8D, 0xF5, 0x35, 0x47, 0xD7, 0xA3, 0x3F, 0x1C, 0x91, 0x25, 0x53},
	{0xA7, 0x8C, 0xB7, 0xA3, 0xEF, 0x2E, 0x83, 0xC6, 0x8B, 0xF5, 0xF7, 0x5A, 0x87, 0x71, 0xEA, 0xDE},
	{0x8B, 0x2C, 0xB9, 0x14, 0xB7, 0xEC, 0x49, 0xD7, 0x94, 0x63, 0x8D, 0x4A, 0x0A, 0x8E, 0x09, 0x4A},
	{0x24, 0x62, 0xBC, 0x45, 0x43, 0x03, 0x91, 0x15, 0x0B, 0xF0, 0x65, 0xDC, 0xC7, 0x46, 0x96, 0x52},
	{0x00, 0x47, 0x05, 0x64, 0x7F, 0x4C, 0x42, 0xA9, 0x80, 0x42, 0x65, 0xC2, 0x58, 0x9E, 0xFD, 0x0D},
	{0xAC, 0xF3, 0x4B, 0xF8, 0xA0, 0x7D, 0xEA, 0xD9, 0x54, 0x44, 0x66, 0xE5, 0x04, 0xD5, 0xCD, 0xBF},
	{0xDE, 0x23, 0x4A, 0x27, 0x56, 0xA0, 0xB9, 0x79, 0x6E, 0x11, 0x4C, 0xC1, 0xF6, 0x44, 0x93, 0x27},
	{0x22, 0xA2, 0xF2, 0x80, 0x79, 0xDD, 0x7A, 0x95, 0xAD, 0xA7, 0xFE, 0x24, 0x03, 0xFF, 0x2E, 0x84},
	{0x6B, 0x9F, 0x15, 0xCC, 0x8C, 0x70, 0xDC, 0x35, 0x23, 0x3F, 0xD7, 0x6C, 0x10, 0x8C, 0x8E, 0x64},
	{0x13, 0xCA, 0xE5, 0xE5, 0x41, 0xD0, 0x08, 0xE4, 0xFD, 0x41, 0xB9, 0xCB, 0x8F, 0x5E, 0x32, 0x8F},
	{0xD3, 0x25, 0x32, 0x2D, 0x1E, 0xD6, 0xD0, 0x99, 0x23, 0xA5, 0x94, 0x98, 0x93, 0x43, 0x9D, 0x68},
	{0xE9, 0x4D, 0x73, 0x9D, 0x31, 0xF1, 0xF9, 0xB8, 0x9A, 0x50, 0x4C, 0x34, 0x3C, 0x4C, 0x95, 0x4C},
	{0xAE, 0xBB, 0xBA, 0x3D, 0x65, 0xB0, 0x74, 0x9A, 0x8A, 0x1B, 0x4C, 0xF4, 0x1B, 0x04, 0xD5, 0x5E},
	{0x8D, 0xAD, 0xEA, 0x39, 0x5C, 0x30, 0xBD, 0x70, 0x82, 0x6E, 0x1F, 0x9D, 0x12, 0x66, 0x37, 0xA1},
	{0x20, 0x73, 0x02, 0x9D, 0x54, 0x26, 0xD5, 0x19, 0xF2, 0x33, 0xAF, 0x75, 0x31, 0xDF, 0x2B, 0x47},
	{0x43, 0xD4, 0x38, 0xC8, 0xF3, 0x45, 0x43, 0x4F, 0x5C, 0xF7, 0xC5, 0xCF, 0x8E, 0xCD, 0xAC, 0x56},
	{0x7D, 0x27, 0xD5, 0x22, 0x85, 0x91, 0x98, 0xFD, 0x72, 0x2B, 0xDF, 0x45, 0x3E, 0xB8, 0x6A, 0x5D},
	{0x91, 0x91, 0x36, 0x18, 0x32, 0xD2, 0xC7, 0x3C, 0x0D, 0xD9, 0xD9, 0x10, 0xB7, 0xD3, 0x76, 0x0A},
	{0x87, 0x61, 0xB2, 0xCE, 0x41, 0x0E, 0x19, 0x4F, 0xF1, 0x64, 0x01, 0x1D, 0xAA, 0x6E, 0x5C, 0xFE},
	{0xB4, 0x31, 0x81, 0xFF, 0x7A, 0x3F, 0xE9, 0xD6, 0x1A, 0x05, 0x01, 0xA7, 0x29, 0xFF, 0x38, 0x47},
	{0x60, 0xB1, 0x29, 0x5D, 0x5B, 0x46, 0xE5, 0x28, 0x6E, 0x54, 0xC3, 0x46, 0xA3, 0xFE, 0xE1, 0x49},
	{0xE6, 0x48, 0x2D, 0xF1, 0x92, 0x39, 0x39, 0xB9, 0x3E, 0x55, 0xF2, 0xA5, 0xE0, 0x32, 0xAA, 0x6E},
	{0x0D, 0x9A, 0xD7, 0xDA, 0x54, 0x71, 0x7A, 0x53, 0xE0, 0xD7, 0xA3, 0xB1, 0xE6, 0xB8, 0x44, 0x98},
	{0x67, 0x22, 0xA5, 0x1F, 0x67, 0x6E, 0x36, 0xF9, 0x2D, 0x1F, 0x8D, 0xF4, 0xD7, 0x2A, 0x05, 0x2A},
	{0x85, 0xE5, 0x29, 0x1F, 0x7A, 0x74, 0x19, 0xE0, 0xB9, 0x41, 0x7D, 0x6F, 0xAC, 0xC8, 0xF4, 0xBB},
	{0xFA, 0x99, 0x6C, 0xA3, 0xDA, 0x3E, 0x49, 0xB7, 0xEE, 0x52, 0x6E, 0x5E, 0x78, 0x1B, 0x76, 0x0C},
	{0x9B, 0xFF, 0x19, 0x18, 0x0D, 0x9D, 0x54, 0xC4, 0x63, 0x9E, 0xD0, 0x5B, 0xF5, 0x0D, 0x13, 0x40},
	{0xC3, 0xF7, 0xFC, 0x1F, 0xA3, 0x93, 0x85, 0x36, 0xCE, 0x26, 0x8C, 0x9C, 0xD6, 0xEC, 0x3A, 0x0A},
	{0x0F, 0x92, 0xC6, 0xB3, 0xD0, 0x7A, 0x58, 0xA5, 0xB7, 0xB2, 0x96, 0x7B, 0x28, 0xF2, 0xE9, 0x7F},
	{0xF5, 0x9B, 0xEF, 0x7C, 0xF1, 0x99, 0x2F, 0x0E, 0x6C, 0x2C, 0xAA, 0xD1, 0x73, 0xFF, 0x1F, 0xA6},
	{0x8E, 0x5D, 0x53, 0x26, 0x37, 0x01, 0x50, 0x57, 0x02, 0x79, 0x94, 0x95, 0x99, 0x78, 0x37, 0x4A},
	{0xAA, 0xD9, 0xD6, 0x6A, 0xE5, 0xF4, 0x15, 0xF8, 0xE8, 0xA3, 0x51, 0x60, 0xD0, 0x56, 0x25, 0x18},
	{0xF4, 0xD2, 0x59, 0xC0, 0x8F, 0x69, 0xF8, 0x43, 0xE0, 0x7B, 0x15, 0x53, 0x84, 0xCB, 0x96, 0x78},
	{0x29, 0xFF, 0x56, 0xDE, 0x5F, 0xE0, 0x98, 0xD9, 0xFE, 0x6F, 0xF0, 0x64, 0xFE, 0x11, 0xC1, 0xAC},
	{0x9F, 0x0C, 0x7F, 0xDC, 0x2D, 0xDB, 0xCB, 0x33, 0xD9, 0x58, 0xE7, 0xEC, 0xC9, 0x37, 0xE0, 0xF6},
	{0xF6, 0x04, 0xC4, 0x4D, 0x65, 0xAA, 0x0D, 0x85, 0x7E, 0x5A, 0xAC, 0x70, 0x86, 0x89, 0x3F, 0x59},
	{0x82, 0x52, 0x0F, 0xFB, 0xD1, 0x31, 0xD6, 0xA4, 0x2D, 0x29, 0x52, 0xE1, 0xC9, 0x95, 0x21, 0xBE}
};


unsigned char sample_kirk1_ecdsa[320] =
{
    0x10, 0x6D, 0x65, 0x5D, 0xF7, 0xB4, 0xC0, 0x41, 0x5D, 0xAB, 0x17, 0x3C, 0xAE, 0x6D, 0xD8, 0xF2, 
    0x66, 0x4F, 0xE1, 0xF2, 0xE9, 0xD6, 0x63, 0x36, 0xF7, 0x33, 0x0B, 0xCA, 0xB9, 0x55, 0x6D, 0xB6, 
    0xEB, 0xE8, 0x05, 0xDC, 0xF5, 0x57, 0xE2, 0xF8, 0xC8, 0x1F, 0xD9, 0x5C, 0xB6, 0x0B, 0x60, 0x1B, 
    0xF0, 0x86, 0x2D, 0xDB, 0x1F, 0xCB, 0x4E, 0xAF, 0xCD, 0xE3, 0x88, 0xA6, 0x3C, 0x1D, 0x57, 0xDC, 
    0x5E, 0x94, 0xEE, 0xAC, 0x2E, 0x6C, 0x9F, 0x2E, 0x81, 0xC7, 0x1C, 0x58, 0x3A, 0xF1, 0x81, 0x74, 
    0xCB, 0xB5, 0xC6, 0x10, 0x4B, 0x09, 0xD1, 0x79, 0x08, 0xB8, 0xB7, 0x44, 0x92, 0x08, 0x5C, 0x23, 
    0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
    0x26, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
    0x7E, 0x50, 0x53, 0x50, 0x07, 0x10, 0x01, 0x00, 0x08, 0x01, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 
    0x65, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
    0xEE, 0x92, 0x8E, 0xAE, 0x50, 0xCA, 0x4E, 0x01, 0x19, 0x9C, 0x1C, 0xA6, 0x90, 0xB8, 0x61, 0x70, 
    0x0A, 0x95, 0x54, 0x57, 0x8F, 0xC5, 0xEF, 0x2C, 0xA2, 0x49, 0xA6, 0xB5, 0x08, 0xDF, 0x8C, 0x78, 
    0x2E, 0x38, 0x94, 0x28, 0x9B, 0xE1, 0x1F, 0xC4, 0xCE, 0x61, 0xDB, 0x32, 0x0B, 0x5E, 0x05, 0xF0, 
} ;

void testkirk3()
{
    unsigned char b1[] = {
    	0x90, 0xca, 0x46, 0xcf, 0x9f, 0x84, 0x8e, 0x2f, 0x08, 0x5e, 0xf1, 0x43, 0x00, 0xf5, 0x4e, 0x61, 
    	0xb9, 0x40, 0xa2, 0x0b, 0x8f, 0x76, 0x4b, 0x2c, 0x9a, 0x31, 0xe8, 0x0f, 0x22, 0x07, 0xc4, 0xf6, 
    	0xad, 0xd0, 0x91, 0xf0, 0x7a, 0x97, 0xa4, 0x82, 0xfb, 0xf6, 0x5e, 0xc3, 0x2f, 0x41, 0x1b, 0x2b, 
    	0xd9, 0x8d, 0xa7, 0xd0, 0xcc, 0xe1, 0x6c, 0x9e, 0xc7, 0x99, 0xd2, 0x72, 0x27, 0x9b, 0x99, 0x64, 
    	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
    	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
    	0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
    	0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
    	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
    	0xba, 0xbe, 0xf0, 0x0d, 0xac, 0xba, 0xbe, 0xf0, 0xba, 0xbe, 0xf0, 0x0d, 0xac, 0xba, 0xbe, 0xf0,  
    	0xba, 0xbe, 0xf0, 0x0d, 0xac, 0xba, 0xbe, 0xf0, 0xba, 0xbe, 0xf0, 0x0d, 0xac, 0xba, 0xbe, 0xf0, 
    	0xba, 0xbe, 0xf0, 0x0d, 0xac, 0xba, 0xbe, 0xf0, 0xba, 0xbe, 0xf0, 0x0d, 0xac, 0xba, 0xbe, 0xf0,  
    	0xba, 0xbe, 0xf0, 0x0d, 0xac, 0xba, 0xbe, 0xf0, 0xba, 0xbe, 0xf0, 0x0d, 0xac, 0xba, 0xbe, 0xf0,  
    	0xba, 0xbe, 0xf0, 0x0d, 0xac, 0xba, 0xbe, 0xf0, 0xba, 0xbe, 0xf0, 0x0d, 0xac, 0xba, 0xbe, 0xf0
    };
    sceUtilsBufferCopyWithRange(b1,0x90+0x50,b1,0x90+0x50,KIRK_CMD_3_ENCRYPT);
    hex_dump("Encrypted 3 ", b1,0x90+0x50);
    sceUtilsBufferCopyWithRange(b1,0x90+0x50,b1,0x90+0x50,3);
    hex_dump("Decrypted 3 ", b1,0x50);

}
void testkirk58()
{
    unsigned char testdata[0x100];
	memset(testdata,0,0x10+0x14);
	testdata[0] = 4;
	testdata[0xC] = 0x0;
	testdata[0xD] = 0x1;
	testdata[0x10] = 0x10;
	sceUtilsBufferCopyWithRange(testdata,0x24,testdata,0x24,0x5);    
	hex_dump("Encrypted 5 ", testdata,0x24);
	testdata[0] = 5;
	sceUtilsBufferCopyWithRange(testdata,0x24,testdata,0x24,0x8);    
	hex_dump("Decrypted 8 ", testdata,0x10);
	return;
}

void testkirk69()
{

    unsigned char testdata[0x100];
	memset(testdata,0,0x100);
	testdata[0] = 4;
	testdata[0xC] = 0x0;
	testdata[0xD] = 0x2;
	testdata[0x10] = 0x10;
	sceUtilsBufferCopyWithRange(testdata,0x34,testdata,0x44,0x6);    
	hex_dump("Encrypted 6 ", testdata,0x44);
	sceUtilsBufferCopyWithRange(testdata,0x44,testdata,0x10,0x9);    
	hex_dump("Decrypted 9 ", testdata,0x10);

}

void testkirk7() {
	unsigned char testdata[0x10+0x14];
	int i, count=0;
	//Use a 00 test vector
	for(i=0;i<0x80;i++) {
		memset(testdata,0,0x10+0x14);
		testdata[0] = 5;
		testdata[0xC] = (unsigned char)i;
		testdata[0x10] = 0x10;
		sceUtilsBufferCopyWithRange(testdata,0x24,testdata,0x10,0x7);
		if(memcmp(testdata, kirk7tests[i], 0x10) == 0 ){
			count++;
		} else {
			printf("WARNING! KIRK 7 Key 0x%x failed!\n",i);
		
		}
	}
	printf("0x%x keys passed the test\n", count);
		
}

void testkirk47(void) {
	unsigned char testdata[0x24];
	static const unsigned char original[0x10] = {
		'P','S','P',' ','K','i','r','k',' ','T','e','s','t',' ','4','!'
	};
	
	memset(testdata, 0, sizeof(testdata));
	testdata[0] = KIRK_MODE_ENCRYPT_CBC;
	testdata[0xC] = 0x03; // keyseed 3
	testdata[0x10] = 0x10; // 16 bytes
	memcpy(testdata + 0x14, original, 0x10);

	int res = sceUtilsBufferCopyWithRange(testdata, 0x24, testdata, 0x24, KIRK_CMD_ENCRYPT_IV_0);
	if (res != 0) {
		printf("KIRK 4 Encrypt FAIL: %d\n", res);
		return;
	}
	hex_dump("Encrypted 4", testdata + 0x14, 0x10);

	testdata[0] = KIRK_MODE_DECRYPT_CBC;
	res = sceUtilsBufferCopyWithRange(testdata, 0x24, testdata, 0x24, KIRK_CMD_DECRYPT_IV_0);
	if (res != 0) {
		printf("KIRK 7 Decrypt FAIL: %d\n", res);
		return;
	}
	hex_dump("Decrypted 7", testdata, 0x10);

	if (memcmp(testdata, original, 0x10) == 0) {
		printf("KIRK 4/7 Encrypt/Decrypt Roundtrip SUCCESS!\n");
	} else {
		printf("KIRK 4/7 Encrypt/Decrypt Roundtrip FAIL!\n");
	}
}

void testkirk1_and_10(void) {
	unsigned char buf[0x1000];
	const char *secret = "Kirk engine refactored and fully verified!";
	int secret_len = (int)strlen(secret) + 1;
	
	memset(buf, 0, sizeof(buf));
	KIRK_CMD1_HEADER *hdr = (KIRK_CMD1_HEADER*)buf;
	hdr->mode = KIRK_MODE_CMD1;
	hdr->data_size = secret_len;
	hdr->data_offset = 0;
	memcpy(buf + 0x90, secret, secret_len);

	int res = sceUtilsBufferCopyWithRange(buf, sizeof(buf), buf, 0x90 + secret_len, KIRK_CMD_1_ENCRYPT);
	if (res != 0) {
		printf("KIRK 1 Encrypt FAIL: %d\n", res);
		return;
	}
	printf("KIRK 1 Encrypt SUCCESS\n");

	res = sceUtilsBufferCopyWithRange(0, 0, buf, 0x90 + secret_len, KIRK_CMD_PRIV_SIGN_CHECK);
	if (res == 0) {
		printf("KIRK 10 Private Signature Check SUCCESS!\n");
	} else {
		printf("KIRK 10 Private Signature Check FAIL: %d\n", res);
	}

	res = sceUtilsBufferCopyWithRange(buf, sizeof(buf), buf, 0x90 + secret_len, KIRK_CMD_1_DECRYPT_VERIFY);
	if (res != 0) {
		printf("KIRK 1 Decrypt FAIL: %d\n", res);
		return;
	}
	if (strcmp((char*)buf, secret) == 0) {
		printf("KIRK 1 Decrypted matches: \"%s\"\n", (char*)buf);
	} else {
		printf("KIRK 1 Decrypted MISMATCH!\n");
	}
}

int testkirk1_ecdsa(void) {
	u8 in_buf[0x200];
	u8 enc_buf[0x200];
	u8 dec_buf[0x200];
	const char *payload = "KIRK 1 ECDSA generated & validated payload test vector!";
	const u8 predata_tag[16] = {'~','P','S','P','_','C','M','D','1','_','E','C','D','S','A','!'};
	const u8 aes_key[16] = {
		0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
		0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01
	};
	int payload_len = (int)strlen(payload) + 1;
	int data_offset = 0x20;
	int total_in_size = 0x90 + data_offset + payload_len;
	int res;

	// 1. Out-of-place generation with generate_trash = 0 (preserves pre-data)
	memset(in_buf, 0, sizeof(in_buf));
	memset(enc_buf, 0, sizeof(enc_buf));
	memset(dec_buf, 0, sizeof(dec_buf));

	KIRK_CMD1_ECDSA_HEADER *ehdr = (KIRK_CMD1_ECDSA_HEADER*)in_buf;
	memcpy(ehdr->AES_key, aes_key, 16);
	ehdr->mode = KIRK_MODE_CMD1;
	ehdr->ecdsa_hash = 1;
	ehdr->data_size = (u32)payload_len;
	ehdr->data_offset = (u32)data_offset;
	memcpy(in_buf + 0x90, predata_tag, sizeof(predata_tag));
	memcpy(in_buf + 0x90 + data_offset, payload, (size_t)payload_len);

	res = kirk_CMD1ENC(enc_buf, in_buf, total_in_size, 0);
	if (res != KIRK_OPERATION_SUCCESS) {
		printf("KIRK 1 ECDSA out-of-place kirk_CMD1ENC FAIL (%d)\n", res);
		return -1;
	}
	if (memcmp(enc_buf + 0x90, predata_tag, sizeof(predata_tag)) != 0) {
		printf("KIRK 1 ECDSA pre-data preservation FAIL\n");
		return -1;
	}
	hex_dump("KIRK 1 ECDSA Generated Header", enc_buf, 0x90);

	// Verify standalone signature check via KIRK 10
	res = sceUtilsBufferCopyWithRange(0, 0, enc_buf, sizeof(enc_buf), KIRK_CMD_PRIV_SIGN_CHECK);
	if (res != KIRK_OPERATION_SUCCESS) {
		printf("KIRK 10 Private Signature Check on KIRK 1 ECDSA FAIL (%d)\n", res);
		return -1;
	}
	printf("KIRK 10 Private Signature Check on KIRK 1 ECDSA: PASS\n");

	// Negative check 1: tamper header metadata
	enc_buf[0x80] ^= 0x01;
	res = sceUtilsBufferCopyWithRange(dec_buf, sizeof(dec_buf), enc_buf, sizeof(enc_buf), KIRK_CMD_1_DECRYPT_VERIFY);
	enc_buf[0x80] ^= 0x01;
	if (res != KIRK_HEADER_HASH_INVALID) {
		printf("KIRK 1 ECDSA header tamper check FAIL (got %d, expected %d)\n", res, KIRK_HEADER_HASH_INVALID);
		return -1;
	}

	// Negative check 2: tamper header signature R
	((KIRK_CMD1_ECDSA_HEADER*)enc_buf)->header_sig_r[0] ^= 0x80;
	res = sceUtilsBufferCopyWithRange(dec_buf, sizeof(dec_buf), enc_buf, sizeof(enc_buf), KIRK_CMD_1_DECRYPT_VERIFY);
	((KIRK_CMD1_ECDSA_HEADER*)enc_buf)->header_sig_r[0] ^= 0x80;
	if (res != KIRK_HEADER_HASH_INVALID) {
		printf("KIRK 1 ECDSA header_sig tamper check FAIL (got %d, expected %d)\n", res, KIRK_HEADER_HASH_INVALID);
		return -1;
	}

	// Negative check 3: tamper encrypted payload byte
	enc_buf[0x90 + data_offset] ^= 0x01;
	res = sceUtilsBufferCopyWithRange(dec_buf, sizeof(dec_buf), enc_buf, sizeof(enc_buf), KIRK_CMD_1_DECRYPT_VERIFY);
	enc_buf[0x90 + data_offset] ^= 0x01;
	if (res != KIRK_DATA_HASH_INVALID) {
		printf("KIRK 1 ECDSA payload tamper check FAIL (got %d, expected %d)\n", res, KIRK_DATA_HASH_INVALID);
		return -1;
	}

	// Negative check 4: tamper data signature S
	((KIRK_CMD1_ECDSA_HEADER*)enc_buf)->data_sig_s[19] ^= 0x01;
	res = sceUtilsBufferCopyWithRange(dec_buf, sizeof(dec_buf), enc_buf, sizeof(enc_buf), KIRK_CMD_1_DECRYPT_VERIFY);
	((KIRK_CMD1_ECDSA_HEADER*)enc_buf)->data_sig_s[19] ^= 0x01;
	if (res != KIRK_DATA_HASH_INVALID) {
		printf("KIRK 1 ECDSA data_sig tamper check FAIL (got %d, expected %d)\n", res, KIRK_DATA_HASH_INVALID);
		return -1;
	}
	printf("KIRK 1 ECDSA tamper rejection checks (header/sig/payload): PASS\n");

	// Decrypt & verify out-of-place buffer
	res = sceUtilsBufferCopyWithRange(dec_buf, sizeof(dec_buf), enc_buf, sizeof(enc_buf), KIRK_CMD_1_DECRYPT_VERIFY);
	if (res != KIRK_OPERATION_SUCCESS || memcmp(dec_buf, payload, (size_t)payload_len) != 0) {
		printf("KIRK 1 ECDSA Decrypt/Verify FAIL (res=%d)\n", res);
		return -1;
	}

	// 2. In-place generation via sceUtilsBufferCopyWithRange (generate_trash = 1) + in-place decrypt
	res = sceUtilsBufferCopyWithRange(in_buf, sizeof(in_buf), in_buf, total_in_size, KIRK_CMD_1_ENCRYPT);
	if (res != KIRK_OPERATION_SUCCESS) {
		printf("KIRK 1 ECDSA in-place encrypt FAIL (%d)\n", res);
		return -1;
	}
	res = sceUtilsBufferCopyWithRange(in_buf, sizeof(in_buf), in_buf, sizeof(in_buf), KIRK_CMD_1_DECRYPT_VERIFY);
	if (res != KIRK_OPERATION_SUCCESS || memcmp(in_buf, payload, (size_t)payload_len) != 0) {
		printf("KIRK 1 ECDSA in-place Decrypt/Verify FAIL (res=%d)\n", res);
		return -1;
	}

	printf("KIRK 1 ECDSA Generation & Validation Roundtrip SUCCESS: \"%s\"\n", (char*)in_buf);
	return 0;
}

int testkirk3_ecdsa(void) {
	u8 in_buf[0x200];
	u8 enc_buf[0x200];
	u8 dec_buf[0x200];
	const char *payload = "KIRK 3 ECDSA per-console encrypted & signed test vector!";
	const u8 predata_tag[16] = {'~','P','S','P','_','C','M','D','3','_','E','C','D','S','A','!'};
	const u8 aes_key[16] = {
		0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18,
		0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F, 0x90
	};
	int payload_len = (int)strlen(payload) + 1;
	int data_offset = 0x20;
	int total_in_size = 0x90 + data_offset + payload_len;
	int res;

	// 1. Out-of-place generation with generate_trash = 0
	memset(in_buf, 0, sizeof(in_buf));
	memset(enc_buf, 0, sizeof(enc_buf));
	memset(dec_buf, 0, sizeof(dec_buf));

	KIRK_CMD1_ECDSA_HEADER *ehdr = (KIRK_CMD1_ECDSA_HEADER*)in_buf;
	memcpy(ehdr->AES_key, aes_key, 16);
	ehdr->mode = KIRK_MODE_CMD3;
	ehdr->ecdsa_hash = 1;
	ehdr->data_size = (u32)payload_len;
	ehdr->data_offset = (u32)data_offset;
	memcpy(in_buf + 0x90, predata_tag, sizeof(predata_tag));
	memcpy(in_buf + 0x90 + data_offset, payload, (size_t)payload_len);

	res = kirk_CMD3ENC(enc_buf, in_buf, total_in_size, 0);
	if (res != KIRK_OPERATION_SUCCESS) {
		printf("KIRK 3 ECDSA out-of-place kirk_CMD3ENC FAIL (%d)\n", res);
		return -1;
	}
	if (memcmp(enc_buf + 0x90, predata_tag, sizeof(predata_tag)) != 0) {
		printf("KIRK 3 ECDSA pre-data preservation FAIL\n");
		return -1;
	}
	hex_dump("KIRK 3 ECDSA Generated Header", enc_buf, 0x90);

	// Verify standalone signature check via KIRK 10
	res = sceUtilsBufferCopyWithRange(0, 0, enc_buf, sizeof(enc_buf), KIRK_CMD_PRIV_SIGN_CHECK);
	if (res != KIRK_OPERATION_SUCCESS) {
		printf("KIRK 10 Private Signature Check on KIRK 3 ECDSA FAIL (%d)\n", res);
		return -1;
	}
	printf("KIRK 10 Private Signature Check on KIRK 3 ECDSA: PASS\n");

	// Negative check 1: wrong command (passing CMD3 block to CMD1)
	res = sceUtilsBufferCopyWithRange(dec_buf, sizeof(dec_buf), enc_buf, sizeof(enc_buf), KIRK_CMD_1_DECRYPT_VERIFY);
	if (res != KIRK_INVALID_MODE) {
		printf("KIRK 3 ECDSA cross-mode check FAIL (got %d, expected %d)\n", res, KIRK_INVALID_MODE);
		return -1;
	}

	// Negative check 2: tamper header metadata
	enc_buf[0x80] ^= 0x01;
	res = sceUtilsBufferCopyWithRange(dec_buf, sizeof(dec_buf), enc_buf, sizeof(enc_buf), KIRK_CMD_3_DECRYPT_VERIFY);
	enc_buf[0x80] ^= 0x01;
	if (res != KIRK_HEADER_HASH_INVALID) {
		printf("KIRK 3 ECDSA header tamper check FAIL (got %d, expected %d)\n", res, KIRK_HEADER_HASH_INVALID);
		return -1;
	}

	// Negative check 3: tamper header signature S
	((KIRK_CMD1_ECDSA_HEADER*)enc_buf)->header_sig_s[0] ^= 0x80;
	res = sceUtilsBufferCopyWithRange(dec_buf, sizeof(dec_buf), enc_buf, sizeof(enc_buf), KIRK_CMD_3_DECRYPT_VERIFY);
	((KIRK_CMD1_ECDSA_HEADER*)enc_buf)->header_sig_s[0] ^= 0x80;
	if (res != KIRK_HEADER_HASH_INVALID) {
		printf("KIRK 3 ECDSA header_sig tamper check FAIL (got %d, expected %d)\n", res, KIRK_HEADER_HASH_INVALID);
		return -1;
	}

	// Negative check 4: tamper encrypted payload byte
	enc_buf[0x90 + data_offset] ^= 0x01;
	res = sceUtilsBufferCopyWithRange(dec_buf, sizeof(dec_buf), enc_buf, sizeof(enc_buf), KIRK_CMD_3_DECRYPT_VERIFY);
	enc_buf[0x90 + data_offset] ^= 0x01;
	if (res != KIRK_DATA_HASH_INVALID) {
		printf("KIRK 3 ECDSA payload tamper check FAIL (got %d, expected %d)\n", res, KIRK_DATA_HASH_INVALID);
		return -1;
	}

	// Negative check 5: tamper data signature R
	((KIRK_CMD1_ECDSA_HEADER*)enc_buf)->data_sig_r[19] ^= 0x01;
	res = sceUtilsBufferCopyWithRange(dec_buf, sizeof(dec_buf), enc_buf, sizeof(enc_buf), KIRK_CMD_3_DECRYPT_VERIFY);
	((KIRK_CMD1_ECDSA_HEADER*)enc_buf)->data_sig_r[19] ^= 0x01;
	if (res != KIRK_DATA_HASH_INVALID) {
		printf("KIRK 3 ECDSA data_sig tamper check FAIL (got %d, expected %d)\n", res, KIRK_DATA_HASH_INVALID);
		return -1;
	}
	printf("KIRK 3 ECDSA tamper rejection checks (mode/header/sig/payload): PASS\n");

	// Decrypt & verify out-of-place buffer
	res = sceUtilsBufferCopyWithRange(dec_buf, sizeof(dec_buf), enc_buf, sizeof(enc_buf), KIRK_CMD_3_DECRYPT_VERIFY);
	if (res != KIRK_OPERATION_SUCCESS || memcmp(dec_buf, payload, (size_t)payload_len) != 0) {
		printf("KIRK 3 ECDSA Decrypt/Verify FAIL (res=%d)\n", res);
		return -1;
	}

	// 2. In-place generation via sceUtilsBufferCopyWithRange (generate_trash = 1) + in-place decrypt
	res = sceUtilsBufferCopyWithRange(in_buf, sizeof(in_buf), in_buf, total_in_size, KIRK_CMD_3_ENCRYPT);
	if (res != KIRK_OPERATION_SUCCESS) {
		printf("KIRK 3 ECDSA in-place encrypt FAIL (%d)\n", res);
		return -1;
	}
	res = sceUtilsBufferCopyWithRange(in_buf, sizeof(in_buf), in_buf, sizeof(in_buf), KIRK_CMD_3_DECRYPT_VERIFY);
	if (res != KIRK_OPERATION_SUCCESS || memcmp(in_buf, payload, (size_t)payload_len) != 0) {
		printf("KIRK 3 ECDSA in-place Decrypt/Verify FAIL (res=%d)\n", res);
		return -1;
	}

	printf("KIRK 3 ECDSA Generation & Validation Roundtrip SUCCESS: \"%s\"\n", (char*)in_buf);
	return 0;
}

void testkirk18(void) {
	unsigned char cert[0xB8];
	unsigned char key[16];
	AES_ctx ctx;
	
	memset(cert, 0x5A, 0xA8);
	generate_key_from_mesh(key, 4);
	AES_set_key(&ctx, key, 128);
	AES_CMAC(&ctx, cert, 0xA8, cert + 0xA8);

	int res = sceUtilsBufferCopyWithRange(0, 0, cert, 0xB8, KIRK_CMD_CERT_VERIFY);
	if (res == 0) {
		printf("KIRK 18 Certificate Verify SUCCESS!\n");
	} else {
		printf("KIRK 18 Certificate Verify FAIL: %d\n", res);
	}

	cert[0] ^= 1;
	res = sceUtilsBufferCopyWithRange(0, 0, cert, 0xB8, KIRK_CMD_CERT_VERIFY);
	if (res != 0) {
		printf("KIRK 18 Tampered Certificate Rejected as expected (%d)\n", res);
	} else {
		printf("KIRK 18 Tampered Certificate FAILED TO REJECT!\n");
	}
}

void test_ecc_curve(void) {
	extern ec_point_t base_point;
	u8 point[40];
	static const u8 kirk3_pub[40] = {
		0x91, 0x5D, 0xEF, 0xBD, 0x37, 0x89, 0x71, 0xEA,
		0x0C, 0x04, 0x1B, 0xC9, 0xEA, 0x55, 0xBF, 0x5E,
		0x18, 0x03, 0x43, 0xF5,
		0xE7, 0x69, 0x21, 0x2F, 0xAA, 0x85, 0xE9, 0x46,
		0x30, 0x57, 0x27, 0xFB, 0x74, 0xE7, 0x31, 0x8E,
		0xC2, 0xF4, 0x64, 0xDB
	};

	bigint_to_hexbuf(point, &base_point.x, 20);
	bigint_to_hexbuf(point + 20, &base_point.y, 20);

	if (point_is_on_curve(point)) {
		printf("Base Point is on curve: PASS\n");
	} else {
		printf("Base Point is on curve: FAIL\n");
	}

	if (point_is_on_curve(kirk3_pub)) {
		printf("KIRK3 Public Key Point (Px3, Py3) is on curve: PASS\n");
	} else {
		printf("KIRK3 Public Key Point (Px3, Py3) is on curve: FAIL\n");
	}

	point[39] ^= 1;
	if (!point_is_on_curve(point)) {
		printf("Corrupted Point rejected: PASS\n");
	} else {
		printf("Corrupted Point rejected: FAIL\n");
	}
}

typedef struct {
	u8 pck6[16];
	u8 keyseed[16];
	u8 xkey[20];
} rng_predictor_t;

static void test_add160_be(const u8 a[20], const u8 b[20], u32 carry, u8 out[20]) {
	for (int i = 19; i >= 0; i--) {
		u32 sum = (u32)a[i] + (u32)b[i] + carry;
		out[i] = (u8)sum;
		carry = sum >> 8;
	}
}

static void predictor_init_from_cmd15(rng_predictor_t *pred, const u8 pck6[16], const u8 cmd15_out[28]) {
	u8 keyseed_init[16];
	AES_ctx aes;

	memcpy(pred->pck6, pck6, 16);
	memset(keyseed_init, 0, 8);
	memcpy(keyseed_init + 8, cmd15_out, 8);
	AES_set_key(&aes, pred->pck6, 128);
	AES_encrypt(&aes, keyseed_init, pred->keyseed);
	memcpy(pred->xkey, cmd15_out + 8, 20);
}

static void predictor_step(rng_predictor_t *pred, u8 prng_out[20]) {
	u8 xseed[20];
	u8 xval[20];
	AES_ctx aes;

	AES_set_key(&aes, pred->pck6, 128);
	AES_encrypt(&aes, pred->keyseed, pred->keyseed);
	memset(xseed, 0, 4);
	memcpy(xseed + 4, pred->keyseed, 16);

	test_add160_be(pred->xkey, xseed, 0, xval);
	kirk_fips186_2_g_sha1(xval, prng_out);
	test_add160_be(pred->xkey, prng_out, 1, pred->xkey);
}

static void predictor_gen_random(rng_predictor_t *pred, int use_user_curve, u8 out_20b[20]) {
	static const u32 kirk1_np[5]  = {0xFFFFFFFFu, 0xFFFFFFFFu, 0x0001B5C6u, 0x17F290EAu, 0xE1DBAD8Fu};
	static const u32 kirk11_np[5] = {0xFFFFFFFFu, 0xFFFFFFFEu, 0xFFFFB5AEu, 0x3C523E63u, 0x944F2127u};
	const u32 *mod = use_user_curve ? kirk11_np : kirk1_np;
	u8 draw320[40];

	do {
		predictor_step(pred, draw320 + 0);
		predictor_step(pred, draw320 + 20);
		kirk_mod320_160_be(draw320, mod, out_20b);
	} while (out_20b[0] == 0 && out_20b[1] == 0 && out_20b[2] == 0 && out_20b[3] == 0);
}

int test_kirk_rng_and_cmd15(void) {
	/* 1. Mask-ROM FIPS 186-2 PRNG KAT (sub_24EC @ 0x24EC) */
	static const u8 kat_xkey[20] = {
		0xF0, 0x67, 0xCF, 0x18, 0x1F, 0x10, 0x16, 0x85,
		0x11, 0xD8, 0x48, 0x3C, 0xF3, 0xE5, 0x53, 0x8F,
		0x41, 0x51, 0x17, 0xCB
	};
	static const u8 kat_xseed[20] = {
		0x12, 0x15, 0x35, 0x24, 0xC0, 0x89, 0x5E, 0x81,
		0x84, 0x84, 0xD6, 0x09, 0xB1, 0xF0, 0x56, 0x63,
		0x06, 0xB9, 0x7B, 0x0D
	};
	static const u8 kat_exp_result[20] = {
		0x1D, 0xF5, 0x0B, 0x98, 0x7D, 0x6C, 0x23, 0x69,
		0x17, 0x94, 0xAF, 0x3B, 0xAB, 0x98, 0xA1, 0x28,
		0x4C, 0xD5, 0x3D, 0x2D
	};
	static const u8 kat_exp_xkey[20] = {
		0x0E, 0x5C, 0xDA, 0xB0, 0x9C, 0x7C, 0x39, 0xEE,
		0x29, 0x6C, 0xF7, 0x78, 0x9F, 0x7D, 0xF4, 0xB7,
		0x8E, 0x26, 0x54, 0xF9
	};
	u8 kat_xval[20], kat_res[20], kat_new_xkey[20];
	test_add160_be(kat_xkey, kat_xseed, 0, kat_xval);
	kirk_fips186_2_g_sha1(kat_xval, kat_res);
	test_add160_be(kat_xkey, kat_res, 1, kat_new_xkey);
	if (memcmp(kat_res, kat_exp_result, 20) != 0 || memcmp(kat_new_xkey, kat_exp_xkey, 20) != 0) {
		printf("Mask-ROM FIPS 186-2 PRNG KAT (sub_24EC) FAIL!\n");
		return -1;
	}
	printf("Mask-ROM FIPS 186-2 PRNG KAT (sub_24EC): PASS\n");

	/* 2. Mask-ROM 320-bit MATH Modular Reduction KATs (sub_25EC @ 0x25EC) */
	static const u8 math_kat1_div[40] = {
		0x2C, 0x6C, 0x32, 0x46, 0xFC, 0xED, 0xB0, 0x54, 0x6F, 0x96, 0x9B, 0x86, 0x19, 0xD0, 0x3B, 0xF8,
		0xE1, 0x6B, 0x88, 0xCA, 0x7B, 0x31, 0xAC, 0xF2, 0xC8, 0x00, 0xAF, 0xA8, 0xC1, 0x94, 0x5F, 0xA1,
		0x27, 0x19, 0xC7, 0xF1, 0xC7, 0xC9, 0x9B, 0xB7
	};
	static const u32 math_kat1_mod[5] = {
		0xE5D8C140u, 0xE15A3BE2u, 0x38D81BD7u, 0x7229B1B8u, 0x008A143Du
	};
	static const u8 math_kat1_exp[20] = {
		0x5B, 0xA7, 0xB7, 0x3F, 0x60, 0xC6, 0xFA, 0x94,
		0x87, 0xA6, 0x18, 0x58, 0x63, 0x50, 0xA9, 0x02,
		0x5C, 0x17, 0x13, 0xAE
	};
	static const u8 math_kat2_div[40] = {
		0xFE, 0xA5, 0x4C, 0x79, 0x8E, 0xAC, 0x6E, 0x6A, 0x78, 0xF1, 0x42, 0x31, 0x68, 0x7F, 0xAE, 0xA7,
		0x86, 0x5F, 0xAC, 0x87, 0x6E, 0x8A, 0x7F, 0x6A, 0x76, 0xE5, 0xAF, 0xA9, 0xC8, 0x7F, 0xE8, 0x7A,
		0x56, 0xB9, 0xA8, 0x7E, 0x18, 0x75, 0x6F, 0xFE
	};
	static const u32 math_kat2_mod[5] = {0u, 0u, 0u, 0u, 3u};
	static const u8 math_kat2_exp[20] = {
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
	};
	u8 math_out[20];
	kirk_mod320_160_be(math_kat1_div, math_kat1_mod, math_out);
	if (memcmp(math_out, math_kat1_exp, 20) != 0) {
		printf("Mask-ROM MATH KAT 1 (sub_25EC) FAIL!\n");
		return -1;
	}
	kirk_mod320_160_be(math_kat2_div, math_kat2_mod, math_out);
	if (memcmp(math_out, math_kat2_exp, 20) != 0) {
		printf("Mask-ROM MATH KAT 2 (sub_25EC) FAIL!\n");
		return -1;
	}
	printf("Mask-ROM 320-bit MATH KATs (sub_25EC): PASS\n");

	/* 3. Test kirk_CMD15 (0x0F) 64-bit big-endian counter carry + TRNG entropy export */
	u32 saved_trng[8];
	static const u32 custom_trng[8] = {
		0xCAFEBABEu, 0x01234567u, 0x89ABCDEFu, 0xFEDCBA98u,
		0x76543210u, 0xDEADC0DEu, 0x13579BDFu, 0x2468ACE0u
	};
	static const u8 exp_c0[8] = {0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00};
	KIRK_CMD15_BUFFER cmd15_in, cmd15_out;
	u8 pck6[16];
	rng_predictor_t pred;

	kirk_get_trng_regs(saved_trng);
	kirk_set_trng_regs(custom_trng);

	/* Counter = 0x00000001_FFFFFFFF -> must increment to 0x00000002_00000000 */
	cmd15_in.counter[0] = 0x00; cmd15_in.counter[1] = 0x00;
	cmd15_in.counter[2] = 0x00; cmd15_in.counter[3] = 0x01;
	cmd15_in.counter[4] = 0xFF; cmd15_in.counter[5] = 0xFF;
	cmd15_in.counter[6] = 0xFF; cmd15_in.counter[7] = 0xFF;
	for (int i = 0; i < 20; i++) cmd15_in.seed[i] = (u8)(0x30 + i);

	int res = sceUtilsBufferCopyWithRange((u8*)&cmd15_out, sizeof(cmd15_out),
	                                      (const u8*)&cmd15_in, sizeof(cmd15_in), KIRK_CMD_15);
	kirk_set_trng_regs(saved_trng);
	if (res != KIRK_OPERATION_SUCCESS || memcmp(cmd15_out.counter, exp_c0, 8) != 0) {
		printf("KIRK_CMD_15 counter increment / execution FAIL (res=%d)\n", res);
		return -1;
	}
	hex_dump("KIRK 15 Output (C_0 || XKEY_0)", (const u8*)&cmd15_out, sizeof(cmd15_out));

	/* 4. State-synchronized prediction across CMD14, CMD4 (unaligned), CMD5, CMD6 (in-place unaligned), CMD12, CMD16 */
	generate_key_from_mesh(pck6, 6);
	predictor_init_from_cmd15(&pred, pck6, (const u8*)&cmd15_out);

	/* 4a. Predict CMD14 (0x0E) */
	u8 actual_rnd[20], pred_rnd[20];
	res = sceUtilsBufferCopyWithRange(actual_rnd, sizeof(actual_rnd), 0, 0, KIRK_CMD_PRNG);
	predictor_gen_random(&pred, 1, pred_rnd);
	if (res != KIRK_OPERATION_SUCCESS || memcmp(actual_rnd, pred_rnd, 20) != 0) {
		printf("State-sync CMD14 prediction #1 FAIL!\n");
		return -1;
	}

	/* 4b. CMD4 (0x04) with unaligned 21-byte payload (verifies 1 PRNG step + sub_438 tail padding) */
	u8 cmd4_buf[0x14 + 0x20];
	u8 cmd4_dec[21];
	u8 pred_step_out[20];
	static const char msg21_str[] = "KIRK4_UNALIGNED_21B!!";
	const u8 *msg21 = (const u8*)msg21_str;
	memset(cmd4_buf, 0, sizeof(cmd4_buf));
	KIRK_AES128CBC_HEADER *h4 = (KIRK_AES128CBC_HEADER*)cmd4_buf;
	h4->mode = KIRK_MODE_ENCRYPT_CBC;
	h4->keyseed = 0x05;
	h4->data_size = 21;
	memcpy(cmd4_buf + 0x14, msg21, 21);

	res = sceUtilsBufferCopyWithRange(cmd4_buf, sizeof(cmd4_buf), cmd4_buf, 0x14 + 21, KIRK_CMD_ENCRYPT_IV_0);
	predictor_step(&pred, pred_step_out);
	if (res != KIRK_OPERATION_SUCCESS) {
		printf("CMD4 unaligned encrypt FAIL (%d)\n", res);
		return -1;
	}
	/* Verify exact sub_438 tail padding on block 1 (rem = 5 -> word_base = 4: bytes 5..7 = prng[1..3], 8..15 = prng[4..11]) */
	{
		AES_ctx k4_ctx;
		u8 exp_b0[16], exp_b1_in[16], exp_b1[16];
		AES_set_key(&k4_ctx, kirk_4_7_get_key(0x05), 128);
		AES_encrypt(&k4_ctx, msg21, exp_b0);
		memcpy(exp_b1_in, msg21 + 16, 5);
		for (int j = 5; j < 16; j++) exp_b1_in[j] = pred_step_out[j - 4];
		for (int j = 0; j < 16; j++) exp_b1_in[j] ^= exp_b0[j];
		AES_encrypt(&k4_ctx, exp_b1_in, exp_b1);
		if (memcmp(cmd4_buf + 0x14, exp_b0, 16) != 0 || memcmp(cmd4_buf + 0x24, exp_b1, 16) != 0) {
			printf("CMD4 sub_438 PRNG partial-block padding mismatch!\n");
			return -1;
		}
	}
	res = sceUtilsBufferCopyWithRange(cmd4_dec, sizeof(cmd4_dec), cmd4_buf, sizeof(cmd4_buf), KIRK_CMD_DECRYPT_IV_0);
	if (res != KIRK_OPERATION_SUCCESS || memcmp(cmd4_dec, msg21, 21) != 0) {
		printf("CMD4/CMD7 unaligned 21-byte roundtrip FAIL!\n");
		return -1;
	}

	/* 4c. CMD5 (0x05) -> 1 PRNG step */
	u8 cmd5_buf[0x24];
	memset(cmd5_buf, 0xAB, sizeof(cmd5_buf));
	KIRK_AES128CBC_HEADER *h5 = (KIRK_AES128CBC_HEADER*)cmd5_buf;
	h5->mode = KIRK_MODE_ENCRYPT_CBC;
	h5->unk_4 = 0;
	h5->unk_8 = 0;
	h5->keyseed = 0x100;
	h5->data_size = 16;
	res = sceUtilsBufferCopyWithRange(cmd5_buf, sizeof(cmd5_buf), cmd5_buf, sizeof(cmd5_buf), KIRK_CMD_ENCRYPT_IV_FUSE);
	predictor_step(&pred, pred_step_out);
	if (res != KIRK_OPERATION_SUCCESS) {
		printf("CMD5 FAIL (%d)\n", res);
		return -1;
	}

	/* 4d. CMD6 (0x06) in-place on 35-byte (>16, unaligned) payload -> 2 PRNG steps, Step 1 uses PRNG_RESULT[4..19] */
	u8 cmd6_buf[0x34 + 0x30];
	u8 cmd6_dec[35];
	u8 pred_p1[20], pred_p2[20], pck2[16], exp_enc_seed[16];
	static const char msg35_str[] = "KIRK6_INPLACE_MULTI_BLOCK_35_BYTES!";
	const u8 *msg35 = (const u8*)msg35_str;
	memset(cmd6_buf, 0, sizeof(cmd6_buf));
	KIRK_AES128CBC_USER_HEADER *h6 = (KIRK_AES128CBC_USER_HEADER*)cmd6_buf;
	h6->mode = KIRK_MODE_ENCRYPT_CBC;
	h6->keyseed = 0x200;
	h6->data_size = 35;
	for (int i = 0; i < 16; i++) h6->userkey[i] = (u8)(0x80 + i);
	memcpy(cmd6_buf + 0x24, msg35, 35);

	res = sceUtilsBufferCopyWithRange(cmd6_buf, sizeof(cmd6_buf), cmd6_buf, 0x24 + 35, KIRK_CMD_ENCRYPT_IV_USER);
	predictor_step(&pred, pred_p1);
	predictor_step(&pred, pred_p2);
	generate_key_from_mesh(pck2, 2);
	{
		AES_ctx pck2_ctx;
		AES_set_key(&pck2_ctx, pck2, 128);
		AES_encrypt(&pck2_ctx, pred_p1 + 4, exp_enc_seed);
	}
	if (res != KIRK_OPERATION_SUCCESS || memcmp(cmd6_buf + 0x24, exp_enc_seed, 16) != 0) {
		printf("CMD6 PRNG_RESULT[4..19] seed block mismatch (res=%d)!\n", res);
		return -1;
	}
	res = sceUtilsBufferCopyWithRange(cmd6_dec, sizeof(cmd6_dec), cmd6_buf, sizeof(cmd6_buf), KIRK_CMD_DECRYPT_IV_USER);
	if (res != KIRK_OPERATION_SUCCESS || memcmp(cmd6_dec, msg35, 35) != 0) {
		printf("CMD6/CMD9 in-place 35-byte roundtrip FAIL (res=%d)!\n", res);
		return -1;
	}

	/* 4e. CMD12 (0x0C) ECDSA Keygen -> 2 PRNG steps (mod KIRK11_NP) */
	KIRK_CMD12_BUFFER kp12;
	u8 pred_priv[20];
	res = sceUtilsBufferCopyWithRange((u8*)&kp12, sizeof(kp12), 0, 0, KIRK_CMD_ECDSA_GEN_KEYS);
	predictor_gen_random(&pred, 1, pred_priv);
	if (res != KIRK_OPERATION_SUCCESS || memcmp(kp12.private_key, pred_priv, 20) != 0) {
		printf("State-sync CMD12 private key prediction FAIL!\n");
		return -1;
	}

	/* 4f. CMD16 (0x10) ECDSA Sign -> 2 PRNG steps (mod KIRK11_NP) directly for nonce k */
	KIRK_CMD16_BUFFER req16;
	ECDSA_SIG sig16, exp_sig16;
	KIRK_CMD17_BUFFER req17;
	u8 pred_k[20];
	encrypt_kirk16_private(req16.enc_private, kp12.private_key);
	for (int i = 0; i < 20; i++) req16.message_hash[i] = (u8)(0x55 ^ i);

	res = sceUtilsBufferCopyWithRange((u8*)&sig16, sizeof(sig16), (const u8*)&req16, sizeof(req16), KIRK_CMD_ECDSA_SIGN);
	predictor_gen_random(&pred, 1, pred_k);
	if (res != KIRK_OPERATION_SUCCESS) {
		printf("CMD16 sign FAIL (%d)\n", res);
		return -1;
	}
	/* Verify signature via CMD17 (which also sets active curve to Curve 2) */
	memcpy(&req17.public_key, &kp12.public_key, sizeof(ECDSA_POINT));
	memcpy(req17.message_hash, req16.message_hash, 20);
	memcpy(&req17.signature, &sig16, sizeof(ECDSA_SIG));
	res = sceUtilsBufferCopyWithRange(0, 0, (const u8*)&req17, sizeof(req17), KIRK_CMD_ECDSA_VERIFY);
	if (res != KIRK_OPERATION_SUCCESS) {
		printf("CMD16/CMD17 verification FAIL (%d)\n", res);
		return -1;
	}
	/* Verify exact nonce k matches hardware gen_random_bytes */
	ecdsa_set_priv(kp12.private_key);
	if (!ecdsa_sign_with_nonce(req16.message_hash, pred_k, exp_sig16.r, exp_sig16.s) ||
	    memcmp(&sig16, &exp_sig16, sizeof(ECDSA_SIG)) != 0) {
		printf("CMD16 hardware nonce k prediction mismatch!\n");
		return -1;
	}

	/* 4g. Final CMD14 (0x0E) after CMD4 + CMD5 + CMD6 + CMD12 + CMD16 -> zero state drift */
	res = sceUtilsBufferCopyWithRange(actual_rnd, sizeof(actual_rnd), 0, 0, KIRK_CMD_PRNG);
	predictor_gen_random(&pred, 1, pred_rnd);
	if (res != KIRK_OPERATION_SUCCESS || memcmp(actual_rnd, pred_rnd, 20) != 0) {
		printf("Final state-sync CMD14 prediction after mixed traffic FAIL!\n");
		return -1;
	}

	/* 5. Test kirk_init_from_cmd15(): exact state replay from fuses + 0x0F response without calling 0x0F or TRNG */
	if (kirk_init_from_cmd15(NULL, 0x11223344u, 0x55667788u) != KIRK_INVALID_SIZE) {
		printf("kirk_init_from_cmd15 NULL check FAIL!\n");
		return -1;
	}
	{
		static const u32 dev_trng[8] = {
			0x9F8E7D6Cu, 0x5B4A3928u, 0x1706F5E4u, 0xD3C2B1A0u,
			0x0F1E2D3Cu, 0x4B5A6978u, 0x8796A5B4u, 0xC3D2E1F0u
		};
		static const u32 zero_trng[8] = {0, 0, 0, 0, 0, 0, 0, 0};
		const u32 dev_fuse90 = 0x89ABCDEFu;
		const u32 dev_fuse94 = 0x01234567u;
		KIRK_CMD15_BUFFER dev_0xf_in, dev_0xf_resp;
		u8 dev_r14_a[20], rep_r14_a[20];
		u8 dev_cmd4[0x14 + 0x20], rep_cmd4[0x14 + 0x20];
		u8 dev_cmd6[0x34 + 0x20], rep_cmd6[0x34 + 0x20];
		KIRK_CMD12_BUFFER dev_kp, rep_kp;
		KIRK_CMD16_BUFFER dev_sreq, rep_sreq;
		ECDSA_SIG dev_sig, rep_sig;
		u8 dev_r14_b[20], rep_r14_b[20];

		/* Simulate real device seeding via 0x0F with private hardware TRNG entropy */
		kirk_set_trng_regs(dev_trng);
		kirk_init2((const u8*)"device boot", 11, dev_fuse90, dev_fuse94);
		memset(&dev_0xf_in, 0x42, sizeof(dev_0xf_in));
		if (kirk_CMD15((u8*)&dev_0xf_resp, (const u8*)&dev_0xf_in) != KIRK_OPERATION_SUCCESS) {
			kirk_set_trng_regs(saved_trng);
			printf("Device 0x0F capture FAIL!\n");
			return -1;
		}

		/* Capture outputs across mixed commands on the simulated device */
		kirk_CMD14(dev_r14_a);

		memset(dev_cmd4, 0, sizeof(dev_cmd4));
		((KIRK_AES128CBC_HEADER*)dev_cmd4)->mode = KIRK_MODE_ENCRYPT_CBC;
		((KIRK_AES128CBC_HEADER*)dev_cmd4)->keyseed = 0x12;
		((KIRK_AES128CBC_HEADER*)dev_cmd4)->data_size = 19;
		memcpy(dev_cmd4 + 0x14, "DEVICE_CMD4_19BYTES", 19);
		kirk_CMD4(dev_cmd4, dev_cmd4);

		memset(dev_cmd6, 0, sizeof(dev_cmd6));
		((KIRK_AES128CBC_USER_HEADER*)dev_cmd6)->mode = KIRK_MODE_ENCRYPT_CBC;
		((KIRK_AES128CBC_USER_HEADER*)dev_cmd6)->keyseed = 0x200;
		((KIRK_AES128CBC_USER_HEADER*)dev_cmd6)->data_size = 17;
		memset(((KIRK_AES128CBC_USER_HEADER*)dev_cmd6)->userkey, 0x77, 16);
		memcpy(dev_cmd6 + 0x24, "DEVICE_CMD6_17B!!", 17);
		kirk_CMD6(dev_cmd6, dev_cmd6);

		kirk_CMD12((u8*)&dev_kp);
		encrypt_kirk16_private(dev_sreq.enc_private, dev_kp.private_key);
		memset(dev_sreq.message_hash, 0xA5, 20);
		kirk_CMD16((u8*)&dev_sig, (const u8*)&dev_sreq);
		kirk_CMD14(dev_r14_b);

		/* Wipe state with unrelated fuses and zeroed TRNG, then restore strictly via kirk_init_from_cmd15 */
		kirk_set_trng_regs(zero_trng);
		kirk_init();
		res = kirk_init_from_cmd15((const u8*)&dev_0xf_resp, dev_fuse90, dev_fuse94);
		if (res != KIRK_OPERATION_SUCCESS) {
			kirk_set_trng_regs(saved_trng);
			printf("kirk_init_from_cmd15 FAIL (%d)\n", res);
			return -1;
		}

		/* Replay identical command stream without calling 0x0F or using TRNG */
		kirk_CMD14(rep_r14_a);

		memset(rep_cmd4, 0, sizeof(rep_cmd4));
		((KIRK_AES128CBC_HEADER*)rep_cmd4)->mode = KIRK_MODE_ENCRYPT_CBC;
		((KIRK_AES128CBC_HEADER*)rep_cmd4)->keyseed = 0x12;
		((KIRK_AES128CBC_HEADER*)rep_cmd4)->data_size = 19;
		memcpy(rep_cmd4 + 0x14, "DEVICE_CMD4_19BYTES", 19);
		kirk_CMD4(rep_cmd4, rep_cmd4);

		memset(rep_cmd6, 0, sizeof(rep_cmd6));
		((KIRK_AES128CBC_USER_HEADER*)rep_cmd6)->mode = KIRK_MODE_ENCRYPT_CBC;
		((KIRK_AES128CBC_USER_HEADER*)rep_cmd6)->keyseed = 0x200;
		((KIRK_AES128CBC_USER_HEADER*)rep_cmd6)->data_size = 17;
		memset(((KIRK_AES128CBC_USER_HEADER*)rep_cmd6)->userkey, 0x77, 16);
		memcpy(rep_cmd6 + 0x24, "DEVICE_CMD6_17B!!", 17);
		kirk_CMD6(rep_cmd6, rep_cmd6);

		kirk_CMD12((u8*)&rep_kp);
		encrypt_kirk16_private(rep_sreq.enc_private, rep_kp.private_key);
		memset(rep_sreq.message_hash, 0xA5, 20);
		kirk_CMD16((u8*)&rep_sig, (const u8*)&rep_sreq);
		kirk_CMD14(rep_r14_b);

		kirk_set_trng_regs(saved_trng);
		kirk_init2((const u8*)"This is my test seed", 20, 0x12345678, 0xabcd);

		if (memcmp(dev_r14_a, rep_r14_a, 20) != 0 ||
		    memcmp(dev_cmd4, rep_cmd4, sizeof(dev_cmd4)) != 0 ||
		    memcmp(dev_cmd6, rep_cmd6, sizeof(dev_cmd6)) != 0 ||
		    memcmp(&dev_kp, &rep_kp, sizeof(dev_kp)) != 0 ||
		    memcmp(&dev_sig, &rep_sig, sizeof(dev_sig)) != 0 ||
		    memcmp(dev_r14_b, rep_r14_b, 20) != 0) {
			printf("kirk_init_from_cmd15 exact device state replay MISMATCH!\n");
			return -1;
		}
		printf("kirk_init_from_cmd15 Exact Device State Replay (no 0x0F / no TRNG): PASS\n");
	}

	printf("KIRK 15 & State-Synchronized PRNG Prediction (CMD14/4/5/6/12/16): PASS\n");
	return 0;
}

int test_rom_audit_fixes_and_cmd2(void) {
	int res;

	/* 1. Dispatcher unknown command must return KIRK_INVALID_OPERATION (0x0D) */
	res = sceUtilsBufferCopyWithRange(NULL, 0, NULL, 0, 0x99);
	if (res != KIRK_INVALID_OPERATION) {
		printf("Dispatcher invalid command return code FAIL (got 0x%X, expected 0x%X)\n", res, KIRK_INVALID_OPERATION);
		return -1;
	}

	/* 2. kirk_CMD0 (kbooti): length == 0 -> KIRK_DATA_SIZE_ZERO, CMAC over src+0x10 (align_16(len)+2), exact len decrypt */
	{
		u8 kb_buf[0x12 + 0x20];
		u8 kb_out[32];
		u8 zero_key[16] = {0};
		static const char kb_msg_str[] = "KBOOTI_EXACT_19B!!!";
		const u8 *kb_msg = (const u8*)kb_msg_str;
		AES_ctx body_ctx, cmac_ctx;

		memset(kb_buf, 0, sizeof(kb_buf));
		if (sceUtilsBufferCopyWithRange(kb_out, sizeof(kb_out), kb_buf, sizeof(kb_buf), KIRK_CMD_0_DEVKIT_DECRYPT) != KIRK_DATA_SIZE_ZERO) {
			printf("kirk_CMD0 length==0 check FAIL!\n");
			return -1;
		}

		/* Build valid 19-byte kbooti image under placeholder keyvault[0]/keyvault[1] = {0} */
		KIRK_KBOOTI_HEADER *kb_hdr = (KIRK_KBOOTI_HEADER*)kb_buf;
		kb_hdr->length = 19;
		memcpy(kb_buf + 0x12, kb_msg, 19);
		AES_set_key(&body_ctx, zero_key, 128);
		AES_cbc_encrypt(&body_ctx, kb_buf + 0x12, kb_buf + 0x12, 32);

		AES_set_key(&cmac_ctx, zero_key, 128);
		AES_CMAC(&cmac_ctx, kb_buf + 0x10, 32 + 2, kb_hdr->cmac);

		memset(kb_out, 0xCC, sizeof(kb_out));
		res = sceUtilsBufferCopyWithRange(kb_out, sizeof(kb_out), kb_buf, sizeof(kb_buf), KIRK_CMD_0_DEVKIT_DECRYPT);
		if (res != KIRK_OPERATION_SUCCESS || memcmp(kb_out, kb_msg, 19) != 0 || kb_out[19] != 0xCC) {
			printf("kirk_CMD0 hardware CMAC/decrypt exact-length check FAIL (res=%d)!\n", res);
			return -1;
		}
		printf("KIRK 0 Hardware CMAC Layout & Exact-Length Decrypt: PASS\n");
	}

	/* 3. kirk_CMD4 g_kirk4_strict_mode toggle & CMD4..9 keyseed bit-masking (0x0300 / 0xFF) */
	{
		u8 cbc_buf[0x24];
		memset(cbc_buf, 0, sizeof(cbc_buf));
		KIRK_AES128CBC_HEADER *h = (KIRK_AES128CBC_HEADER*)cbc_buf;
		h->mode = KIRK_MODE_ENCRYPT_CBC;
		h->data_size = 16;

		/* Default g_kirk4_strict_mode == 0 (open range 0x00..0x7F) */
		if (g_kirk4_strict_mode != 0) {
			printf("g_kirk4_strict_mode default value FAIL!\n");
			return -1;
		}
		h->keyseed = (int)0xDEAD0045u; /* upper bits ignored, (seed & 0x0300)==0, slot = 0x45 */
		if (kirk_CMD4(cbc_buf, cbc_buf) != KIRK_OPERATION_SUCCESS) {
			printf("kirk_CMD4 open-range / upper-bit mask check FAIL!\n");
			return -1;
		}
		if (kirk_CMD7(cbc_buf, cbc_buf) != KIRK_OPERATION_SUCCESS) {
			printf("kirk_CMD7 upper-bit mask decrypt check FAIL!\n");
			return -1;
		}

		/* Slot >= 0x80 in open mode -> KIRK_INVALID_SEED_CODE (0x0E) for CMD4, KIRK_INVALID_SIZE (0x0F) for CMD7 */
		h->mode = KIRK_MODE_ENCRYPT_CBC;
		h->keyseed = 0x80;
		if (kirk_CMD4(cbc_buf, cbc_buf) != KIRK_INVALID_SEED_CODE) {
			printf("kirk_CMD4 slot 0x80 error code FAIL!\n");
			return -1;
		}
		h->mode = KIRK_MODE_DECRYPT_CBC;
		if (kirk_CMD7(cbc_buf, cbc_buf) != KIRK_INVALID_SIZE) {
			printf("kirk_CMD7 slot 0x80 error code FAIL!\n");
			return -1;
		}

		/* Non-zero selector bits (seed & 0x0300) != 0 -> KIRK_INVALID_MODE (0x02) for both CMD4 and CMD7 */
		h->mode = KIRK_MODE_ENCRYPT_CBC;
		h->keyseed = 0x100;
		if (kirk_CMD4(cbc_buf, cbc_buf) != KIRK_INVALID_MODE) {
			printf("kirk_CMD4 keyseed 0x100 mode check FAIL!\n");
			return -1;
		}
		h->mode = KIRK_MODE_DECRYPT_CBC;
		if (kirk_CMD7(cbc_buf, cbc_buf) != KIRK_INVALID_MODE) {
			printf("kirk_CMD7 keyseed 0x100 mode check FAIL!\n");
			return -1;
		}

		/* Strict mask-ROM ceiling g_kirk4_strict_mode = 1 -> slots 0x00..0x3F allowed, 0x40 rejected with 0x0E */
		g_kirk4_strict_mode = 1;
		h->mode = KIRK_MODE_ENCRYPT_CBC;
		h->keyseed = 0x3F;
		res = kirk_CMD4(cbc_buf, cbc_buf);
		h->mode = KIRK_MODE_ENCRYPT_CBC;
		h->keyseed = 0x40;
		int res_40 = kirk_CMD4(cbc_buf, cbc_buf);
		g_kirk4_strict_mode = 0;
		if (res != KIRK_OPERATION_SUCCESS || res_40 != KIRK_INVALID_SEED_CODE) {
			printf("g_kirk4_strict_mode ceiling toggle FAIL (0x3F->%d, 0x40->%d)!\n", res, res_40);
			return -1;
		}

		/* CMD5/CMD8 ignore low byte & upper bits when (seed & 0x0300) == 0x0100 */
		h->mode = KIRK_MODE_ENCRYPT_CBC;
		h->keyseed = (int)0xBEEF012Au;
		if (kirk_CMD5(cbc_buf, cbc_buf) != KIRK_OPERATION_SUCCESS ||
		    kirk_CMD8(cbc_buf, cbc_buf) != KIRK_OPERATION_SUCCESS) {
			printf("kirk_CMD5/8 keyseed bit-mask check FAIL!\n");
			return -1;
		}
		printf("KIRK 4..9 Keyseed Bit-Masking & g_kirk4_strict_mode Toggle: PASS\n");
	}

	/* 4. kirk_CMD2 (0x02): Mode-2 -> Mode-3 re-encryption (CMAC & ECDSA out), unaligned data_offset, CMD10 header-only, PRNG sync */
	{
		static const char cmd2_msg_str[] = "KIRK2_TO_KIRK3_UNALIGNED!"; /* 25 bytes */
		const u8 *cmd2_msg = (const u8*)cmd2_msg_str;
		const u32 data_size = 25;
		const u32 data_offset = 6; /* unaligned data_offset -> tests get_offset_30 align_16(0x30 + 25 + 6) = 0x50! */
		const int chk_size = 32;
		const int data_hash_len = 0x30 + 32; /* round_up(25 + 6, 16) = 32 */
		u8 slot3_zero[16] = {0};
		u8 plain_keys[32];
		u8 mode2_cmac_in[0x100];
		u8 mode2_ecdsa_in[0x100];
		u8 mode3_out[0x100];
		u8 hdr_only[0x90];
		u8 dec_out[32];
		KIRK_CMD15_BUFFER seed_in, seed_out;
		u8 pck6[16], prng_tmp[20], pred_k_hdr[20], pred_k_data[20], actual_0xe[20], pred_0xe[20];
		rng_predictor_t pred;
		AES_ctx body_ctx, cmac_ctx, slot3_ctx;

		for (int i = 0; i < 32; i++) plain_keys[i] = (u8)(0x10 + i);

		/* Build valid Mode-2 CMAC input block encrypted under keyvault[3] ({0}) */
		memset(mode2_cmac_in, 0, sizeof(mode2_cmac_in));
		KIRK_CMD1_HEADER *m2h = (KIRK_CMD1_HEADER*)mode2_cmac_in;
		m2h->mode = KIRK_MODE_CMD2;
		m2h->ecdsa_hash = 0x00; /* bit 0 = CMAC input, bit 1 = CMAC output */
		m2h->data_size = data_size;
		m2h->data_offset = data_offset;
		memcpy(mode2_cmac_in + 0x90 + data_offset, cmd2_msg, data_size);

		AES_set_key(&body_ctx, plain_keys, 128);
		AES_cbc_encrypt(&body_ctx, mode2_cmac_in + 0x90 + data_offset, mode2_cmac_in + 0x90 + data_offset, chk_size);

		AES_set_key(&cmac_ctx, plain_keys + 16, 128);
		AES_CMAC(&cmac_ctx, mode2_cmac_in + 0x60, 0x30, m2h->CMAC_header_hash);
		AES_CMAC(&cmac_ctx, mode2_cmac_in + 0x60, data_hash_len, m2h->CMAC_data_hash);

		AES_set_key(&slot3_ctx, slot3_zero, 128);
		AES_cbc_encrypt(&slot3_ctx, plain_keys, mode2_cmac_in, 32);

		/* Also build Mode-2 block with ecdsa_hash = 0x02 (CMAC input -> ECDSA output!) */
		memcpy(mode2_ecdsa_in, mode2_cmac_in, sizeof(mode2_cmac_in));
		KIRK_CMD1_HEADER *m2e = (KIRK_CMD1_HEADER*)mode2_ecdsa_in;
		m2e->ecdsa_hash = 0x02;
		AES_CMAC(&cmac_ctx, mode2_ecdsa_in + 0x60, 0x30, m2e->CMAC_header_hash);
		AES_CMAC(&cmac_ctx, mode2_ecdsa_in + 0x60, data_hash_len, m2e->CMAC_data_hash);
		AES_cbc_encrypt(&slot3_ctx, plain_keys, mode2_ecdsa_in, 32);

		/* Reseed PRNG via CMD15 and attach predictor */
		memset(&seed_in, 0x5C, sizeof(seed_in));
		kirk_CMD15((u8*)&seed_out, (const u8*)&seed_in);
		generate_key_from_mesh(pck6, 6);
		predictor_init_from_cmd15(&pred, pck6, (const u8*)&seed_out);

		/* 4a. Run CMD2 in CMAC output mode (consumes exact 3 PRNG steps) */
		res = sceUtilsBufferCopyWithRange(mode3_out, sizeof(mode3_out), mode2_cmac_in, sizeof(mode2_cmac_in), KIRK_CMD_2);
		predictor_step(&pred, prng_tmp); /* Step 1: body key */
		predictor_step(&pred, prng_tmp); /* Step 2: CMAC key */
		predictor_step(&pred, prng_tmp); /* Step 3: do_aes_0_IV */
		if (res != KIRK_OPERATION_SUCCESS || ((KIRK_CMD1_HEADER*)mode3_out)->mode != KIRK_MODE_CMD3) {
			printf("kirk_CMD2 CMAC output mode FAIL (res=%d)\n", res);
			return -1;
		}
		/* Standalone 0x90-byte header must pass kirk_CMD10 without body bytes */
		memcpy(hdr_only, mode3_out, 0x90);
		if (kirk_CMD10(hdr_only) != KIRK_OPERATION_SUCCESS) {
			printf("kirk_CMD10 header-only verification on CMD2 CMAC output FAIL!\n");
			return -1;
		}
		memset(dec_out, 0xEE, sizeof(dec_out));
		if (kirk_CMD3(dec_out, mode3_out) != KIRK_OPERATION_SUCCESS ||
		    memcmp(dec_out, cmd2_msg, data_size) != 0 || dec_out[data_size] != 0xEE) {
			printf("kirk_CMD3 decrypt of CMD2 CMAC output FAIL!\n");
			return -1;
		}

		/* 4b. Run CMD2 in ECDSA output mode (in_flags = 0x02 -> out_flags = 0x03; consumes exact 6 PRNG steps) */
		res = sceUtilsBufferCopyWithRange(mode3_out, sizeof(mode3_out), mode2_ecdsa_in, sizeof(mode2_ecdsa_in), KIRK_CMD_2);
		predictor_step(&pred, prng_tmp);          /* Step 1: body key */
		predictor_step(&pred, prng_tmp);          /* Step 2: do_aes_0_IV */
		predictor_gen_random(&pred, 0, pred_k_hdr);  /* Steps 3..4: header ECDSA k (mod KIRK1_NP) */
		predictor_gen_random(&pred, 0, pred_k_data); /* Steps 5..6: data ECDSA k (mod KIRK1_NP) */
		if (res != KIRK_OPERATION_SUCCESS ||
		    ((KIRK_CMD1_HEADER*)mode3_out)->mode != KIRK_MODE_CMD3 ||
		    ((KIRK_CMD1_HEADER*)mode3_out)->ecdsa_hash != 0x03) {
			printf("kirk_CMD2 ECDSA output mode FAIL (res=%d, flags=0x%02X)\n",
			       res, ((KIRK_CMD1_HEADER*)mode3_out)->ecdsa_hash);
			return -1;
		}
		/* Standalone 0x90-byte header with ecdsa_hash == 0x03 (bit 0 set!) must pass kirk_CMD10 */
		memcpy(hdr_only, mode3_out, 0x90);
		if (kirk_CMD10(hdr_only) != KIRK_OPERATION_SUCCESS) {
			printf("kirk_CMD10 header-only verification on CMD2 ECDSA output (flags=0x03) FAIL!\n");
			return -1;
		}
		memset(dec_out, 0xDD, sizeof(dec_out));
		if (kirk_CMD3(dec_out, mode3_out) != KIRK_OPERATION_SUCCESS ||
		    memcmp(dec_out, cmd2_msg, data_size) != 0 || dec_out[data_size] != 0xDD) {
			printf("kirk_CMD3 decrypt of CMD2 ECDSA output (flags=0x03, unaligned offset) FAIL!\n");
			return -1;
		}

		/* Verify zero PRNG drift after CMD2 CMAC (3 steps) + CMD2 ECDSA (6 steps) */
		kirk_CMD14(actual_0xe);
		predictor_gen_random(&pred, 1, pred_0xe);
		if (memcmp(actual_0xe, pred_0xe, 20) != 0) {
			printf("PRNG state sync after CMD2 CMAC + CMD2 ECDSA FAIL!\n");
			return -1;
		}
		printf("KIRK 2 (CMAC & ECDSA Re-Sign, Unaligned Offset, CMD10 Header-Only, PRNG Sync): PASS\n");
	}

	/* 5. kirk_CMD17 (0x11) invalid-curve public key rejection */
	{
		KIRK_CMD17_BUFFER bad_ver;
		memset(&bad_ver, 0, sizeof(bad_ver));
		bad_ver.signature.r[19] = 1;
		bad_ver.signature.s[19] = 1;
		/* (0, 0) is not on Curve 0x11 */
		if (kirk_CMD17((const u8*)&bad_ver) != KIRK_SIG_CHECK_INVALID) {
			printf("kirk_CMD17 off-curve (0,0) public key rejection FAIL!\n");
			return -1;
		}
		printf("KIRK 17 Off-Curve Public Key Rejection: PASS\n");
	}

	return 0;
}

void run_benchmarks(void) {
	printf("\n================ Running Performance Benchmarks ================\n");
	clock_t start, end;
	double elapsed;

	#define BENCH_BLOCK_SIZE (64 * 1024)
	#define BENCH_AES_ITERS  200
	u8 *data = (u8*)malloc(BENCH_BLOCK_SIZE);
	if (data) {
		AES_ctx ctx;
		u8 key[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
		memset(data, 0x42, BENCH_BLOCK_SIZE);
		AES_set_key(&ctx, key, 128);

		start = clock();
		for (int i = 0; i < BENCH_AES_ITERS; i++) {
			AES_cbc_encrypt(&ctx, data, data, BENCH_BLOCK_SIZE);
		}
		end = clock();
		elapsed = (double)(end - start) / CLOCKS_PER_SEC;
		double mb = (double)(BENCH_BLOCK_SIZE * BENCH_AES_ITERS) / (1024.0 * 1024.0);
		printf("AES-128 CBC Encrypt: %.2f MB in %.3f s -> %.2f MB/s\n", mb, elapsed, mb / elapsed);

		start = clock();
		for (int i = 0; i < BENCH_AES_ITERS; i++) {
			AES_cbc_decrypt(&ctx, data, data, BENCH_BLOCK_SIZE);
		}
		end = clock();
		elapsed = (double)(end - start) / CLOCKS_PER_SEC;
		printf("AES-128 CBC Decrypt: %.2f MB in %.3f s -> %.2f MB/s\n", mb, elapsed, mb / elapsed);
		free(data);
	}

	#define BENCH_SHA_ITERS 200
	data = (u8*)malloc(BENCH_BLOCK_SIZE);
	if (data) {
		u8 digest[20];
		memset(data, 0x37, BENCH_BLOCK_SIZE);
		SHA_CTX sha;

		start = clock();
		for (int i = 0; i < BENCH_SHA_ITERS; i++) {
			SHAInit(&sha);
			SHAUpdate(&sha, data, BENCH_BLOCK_SIZE);
			SHAFinal(digest, &sha);
		}
		end = clock();
		elapsed = (double)(end - start) / CLOCKS_PER_SEC;
		double mb = (double)(BENCH_BLOCK_SIZE * BENCH_SHA_ITERS) / (1024.0 * 1024.0);
		printf("SHA-1 Hash:         %.2f MB in %.3f s -> %.2f MB/s\n", mb, elapsed, mb / elapsed);
		free(data);
	}

	#define BENCH_EC_ITERS 20
	u8 keypair[0x3C];
	u8 sig_buf[0x28];
	u8 hash[20] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20};

	start = clock();
	for (int i = 0; i < BENCH_EC_ITERS; i++) {
		sceUtilsBufferCopyWithRange(keypair, 0x3C, 0, 0, KIRK_CMD_ECDSA_GEN_KEYS);
	}
	end = clock();
	elapsed = (double)(end - start) / CLOCKS_PER_SEC;
	printf("ECDSA KeyGen:       %d ops in %.3f s -> %.1f ops/s\n", BENCH_EC_ITERS, elapsed, BENCH_EC_ITERS / elapsed);

	KIRK_CMD16_BUFFER sign_req;
	encrypt_kirk16_private(sign_req.enc_private, keypair);
	memcpy(sign_req.message_hash, hash, 20);

	start = clock();
	for (int i = 0; i < BENCH_EC_ITERS; i++) {
		sceUtilsBufferCopyWithRange(sig_buf, 0x28, (u8*)&sign_req, 0x34, KIRK_CMD_ECDSA_SIGN);
	}
	end = clock();
	elapsed = (double)(end - start) / CLOCKS_PER_SEC;
	printf("ECDSA Sign:         %d ops in %.3f s -> %.1f ops/s\n", BENCH_EC_ITERS, elapsed, BENCH_EC_ITERS / elapsed);

	KIRK_CMD17_BUFFER ver_req;
	memcpy(ver_req.public_key.x, keypair + 0x14, 0x28);
	memcpy(ver_req.message_hash, hash, 20);
	memcpy(ver_req.signature.r, sig_buf, 0x28);

	start = clock();
	for (int i = 0; i < BENCH_EC_ITERS; i++) {
		sceUtilsBufferCopyWithRange(0, 0, (u8*)&ver_req, 0x64, KIRK_CMD_ECDSA_VERIFY);
	}
	end = clock();
	elapsed = (double)(end - start) / CLOCKS_PER_SEC;
	printf("ECDSA Verify:       %d ops in %.3f s -> %.1f ops/s\n", BENCH_EC_ITERS, elapsed, BENCH_EC_ITERS / elapsed);
	printf("================================================================\n\n");
}
int main(int argc, char  *argv[])
{
	(void)argc;
	(void)argv;
	int res;
	u8 rnd[0x14];
	u8 rndbig[0x80];
	u8 keypair[0x3C];
	u8 newpoint[0x28];
	u8 mult_test[0x3c];
	u8 testsig[0x1000];
	u8 correct_sha1[0x14] = { 0xDE, 0x8A, 0x84, 0x7B, 0xFF, 0x8C, 0x34, 0x3D, 0x69,0xB8,
				0x53,0xA2,0x15, 0xE6, 0xEE, 0x77, 0x5E,0xF2, 0xEF, 0x96 };
	u8 test17_fullsig[0x64];
	KIRK_CMD16_BUFFER ecdsa_sign;
	ECDSA_SIG signature;
	KIRK_CMD17_BUFFER ecdsa_test;
	// My private RIF
	
	// From NPEH90049 Demo NPUMDIMG Header SHA1 of 0xD8 bytes
	u8 test17_hash[0x14]= {
		0x2C, 0x39, 0xC1, 0x46, 0x22, 0xD5, 0x55, 0x02,
		0x3A, 0x03, 0xB1, 0x2D, 0x17, 0x00, 0x00, 0x36,
		0x8C, 0x28, 0xBD, 0x50
	};

	// From NPEH90049 Demo NPUMDIMG Header at offset 0xD8
	u8 test17_sig[0x28] = {
		0x4B, 0xBC, 0xBC, 0xB5, 0x01, 0x70, 0xCD, 0x23,
		0x20, 0x6F, 0x51, 0x9A, 0xBE, 0xD7, 0xD8, 0xCC,
		0x04, 0x56, 0x4C, 0x9E, 0x17, 0xE0, 0x1E, 0x2E,
		0x63, 0x12, 0x38, 0x60, 0x58, 0x0B, 0x21, 0x84,
		0x9F, 0x52, 0x13, 0xF1, 0x31, 0x2C, 0x6A, 0xBC
	};

	// Public NPUMDIMG Key from np9660.prx
	u8 rif_public[0x28] = {
		0x01, 0x21, 0xEA, 0x6E, 0xCD, 0xB2, 0x3A, 0x3E,
		0x23, 0x75, 0x67, 0x1C, 0x53, 0x62, 0xE8, 0xE2,
		0x8B, 0x1E, 0x78, 0x3B, 0x1A, 0x27, 0x32, 0x15,
		0x8B, 0x8C, 0xED, 0x98, 0x46, 0x6C, 0x18, 0xA3,
		0xAC, 0x3B, 0x11, 0x06, 0xAF, 0xB4, 0xEC, 0x3B

	};


	printf("Starting Test Harness...\n");

	printf("Generating a kirk 1 sig...\n");
	memset(testsig,0,0x1000);

	strcpy((char*)testsig,"This is a test.");
	
	// In the real world, you should use a secure way of generated a nice chunk of random data.
	// There are good OS-specific ways available on each platform normally. Use those!
	//
	// The two values for the fuse id can be grabbed from your personal device
	// by reading BC100090 for the first value and BC100094 for the second value.
	// Process them as u32 so the endian order stays correct.
	kirk_init2((u8*)"This is my test seed",20,0x12345678, 0xabcd  ); 

	//kirk_init();
	printf("Testing Kirk 7\n");
	testkirk7();
	printf("Testing Kirk 4 and 7 Roundtrip\n");
	testkirk47();
	printf("Testing Kirk 5 and 8\n");
	testkirk58();
	printf("Testing Kirk 6 and 9\n");
	testkirk69();
	printf("Testing Kirk 3\n");
	testkirk3();
	printf("Testing Kirk 1 Encrypt/Decrypt and Kirk 10 Signature Check\n");
	testkirk1_and_10();
	printf("Testing Kirk 18 Certificate Verification\n");
	testkirk18();
	memset(rnd,0,0x14);
	memset(rndbig,0,0x80);
	sceUtilsBufferCopyWithRange(testsig,0x1000,testsig,0x1000,0);
	hex_dump("Signed", testsig,0x100);
	rndbig[0]= 0x20;
	hex_dump("KIRK 11 buff", rndbig,0x24);
	sceUtilsBufferCopyWithRange(rnd,0x14,rndbig,0x24,0xB);
	hex_dump("SHA1 Result", rnd,0x14);
	if(memcmp(rnd,correct_sha1,0x14) == 0 ) {
		printf("SHA1 of 0x20 00s is correct!\n");
	} else {
		printf("SHA1 failed!\n");
		return -1;
	}

	// Test Random Generator
	printf("\nGenerating 2 random numbers...\n");
	sceUtilsBufferCopyWithRange(rndbig,0x77,0,0,0xE);
	hex_dump("Big Random Number", rndbig, 0x77);
		
	sceUtilsBufferCopyWithRange(rnd,0x14,0,0,0xE);
	hex_dump("Random Number", rnd, 0x14);
	
	// Test Key Pair Generator
	printf("\nGenerating a new ECDSA keypair...\n");
	sceUtilsBufferCopyWithRange(keypair,0x3C,0,0,0xC);
	hex_dump("Private Key", keypair, 0x14);
	hex_dump("Public Key", keypair+0x14, 0x28);
	
	// Test Point Multiplication
	printf("\nMultiplying the Public Key by the Random Number...\n");
	memcpy(mult_test,rnd,0x14);
	memcpy(mult_test+0x14,keypair+0x14,0x28);
	sceUtilsBufferCopyWithRange(newpoint,0x28,mult_test,0x3C,0xD);
	hex_dump("New point", newpoint, 0x28);
	
	printf("Testing a known valid ECDSA signature...\n");
	memcpy(test17_fullsig, rif_public,0x28);
	memcpy(test17_fullsig+0x28, test17_hash,0x14);
	memcpy(test17_fullsig+0x3C, test17_sig,0x28);
	res=sceUtilsBufferCopyWithRange(0,0,test17_fullsig,0x64,0x11);
	printf("Signature check returned %d\n", res);
	if(res) {
		printf("Signature FAIL!\n");
	} else {
		printf("Signature VALID!\n");
	}
	printf("\nTesting ECDSA signing with ECDSA key pair...\n");
	encrypt_kirk16_private(ecdsa_sign.enc_private,keypair);
	hex_dump("Encrypted Private", ecdsa_sign.enc_private, 0x20);
	//Test with a message hash of all 00s
	memset(ecdsa_sign.message_hash,0,0x14);
	sceUtilsBufferCopyWithRange(signature.r,0x28,ecdsa_sign.enc_private,0x34,0x10);
	
	printf("\nChecking signature and Message hash...\n");
	hex_dump("Signature R", signature.r, 0x14);
	hex_dump("Signature S", signature.s, 0x14);
	hex_dump("Message hash", ecdsa_sign.message_hash,0x14);
	
	printf("\nUsing Public key...\n");
	hex_dump("Public.x", keypair+0x14,0x14);
	hex_dump("Public.y", keypair+0x28,0x14);
	// Build ecdsa verify message block
	memcpy(ecdsa_test.public_key.x,keypair+0x14,0x14);
	memcpy(ecdsa_test.public_key.y,keypair+0x28,0x14);
	memcpy(ecdsa_test.message_hash,ecdsa_sign.message_hash,0x14);
	memcpy(ecdsa_test.signature.r,signature.r,0x14);
	memcpy(ecdsa_test.signature.s,signature.s,0x14);
	
	res=sceUtilsBufferCopyWithRange(0,0,(u8*)ecdsa_test.public_key.x,0x64,0x11);
	printf("Signature check returned %d\n", res);
	if(res) {
		printf("Signature FAIL!\n");
	} else {
		printf("Signature VALID!\n");
	}	
	printf("\nTesting Kirk1 ECDSA Generation and Validation...\n");
	if (testkirk1_ecdsa() != 0) {
		return -1;
	}

	printf("\nTesting Kirk3 ECDSA Generation and Validation...\n");
	if (testkirk3_ecdsa() != 0) {
		return -1;
	}

	printf("\nTesting Known Sample Kirk1 ECDSA Verification and Decryption...\n");
	res = sceUtilsBufferCopyWithRange(0, 0, sample_kirk1_ecdsa, 320, KIRK_CMD_PRIV_SIGN_CHECK);
	if (res != KIRK_OPERATION_SUCCESS) {
		printf("Kirk10 ECDSA Private Signature Check FAIL (%d)!\n", res);
		return -1;
	}
	u8 preserved_byte_38 = sample_kirk1_ecdsa[0x26];
	res = sceUtilsBufferCopyWithRange(sample_kirk1_ecdsa, 320, (u8*)sample_kirk1_ecdsa, 320, 0x1);
	printf("Signature check returned %d\n", res);
	if (res || memcmp(sample_kirk1_ecdsa, "This is a proper ECDSA signed message!", 0x26) != 0 ||
	    sample_kirk1_ecdsa[0x26] != preserved_byte_38) {
		printf("Signature / Exact-Length Decrypt FAIL!\n");
		return -1;
	} else {
		printf("Signature VALID!\n");
	}
	printf("%.*s\n", 0x26, (const char*)sample_kirk1_ecdsa);

	printf("\nTesting ECC Point on Curve...\n");
	test_ecc_curve();

	printf("\nTesting KIRK 15 (0x0F) and Mask-ROM FIPS 186-2 PRNG State Synchronization...\n");
	if (test_kirk_rng_and_cmd15() != 0) {
		return -1;
	}

	printf("\nTesting Mask-ROM Audit Fixes and KIRK 2 Re-Signing...\n");
	if (test_rom_audit_fixes_and_cmd2() != 0) {
		return -1;
	}

	// Run performance benchmarks
	run_benchmarks();

	return 0;
}

