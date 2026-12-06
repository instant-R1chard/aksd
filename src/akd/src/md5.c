/*
 * 轻量 MD5（RFC 1321），仅用于加速鉴权 sign 计算。
 * 不引入 mbedtls/openssl 依赖——OpenWrt 精简镜像里这两个库不一定存在，
 * 而签名只需要一次 16 字节摘要，自带实现最稳。
 */
#define _GNU_SOURCE
#include "md5.h"

#include <stdint.h>
#include <string.h>

typedef struct {
    uint32_t a, b, c, d;
    uint64_t bitlen;
    unsigned char block[64];
    size_t block_len;
} md5_ctx_t;

static const uint32_t K[64] = {
    0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu,
    0xf57c0fafu, 0x4787c62au, 0xa8304613u, 0xfd469501u,
    0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu,
    0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u,
    0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau,
    0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
    0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu,
    0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au,
    0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu,
    0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u,
    0x289b7ec6u, 0xeaa127fau, 0xd4ef3085u, 0x04881d05u,
    0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
    0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u,
    0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
    0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u,
    0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u
};

static const unsigned char S[64] = {
     7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,
     5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,
     4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,
     6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21
};

#define ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

static void md5_init(md5_ctx_t *c)
{
    c->a = 0x67452301u;
    c->b = 0xefcdab89u;
    c->c = 0x98badcfeu;
    c->d = 0x10325476u;
    c->bitlen = 0;
    c->block_len = 0;
}

static void md5_block(md5_ctx_t *c, const unsigned char *p)
{
    uint32_t m[16];
    for (int i = 0; i < 16; i++) {
        m[i] = (uint32_t)p[i * 4] |
               ((uint32_t)p[i * 4 + 1] << 8) |
               ((uint32_t)p[i * 4 + 2] << 16) |
               ((uint32_t)p[i * 4 + 3] << 24);
    }
    uint32_t a = c->a, b = c->b, cc = c->c, d = c->d;
    for (int i = 0; i < 64; i++) {
        uint32_t f;
        int g;
        if (i < 16) {
            f = (b & cc) | (~b & d);
            g = i;
        } else if (i < 32) {
            f = (d & b) | (~d & cc);
            g = (5 * i + 1) % 16;
        } else if (i < 48) {
            f = b ^ cc ^ d;
            g = (3 * i + 5) % 16;
        } else {
            f = cc ^ (b | ~d);
            g = (7 * i) % 16;
        }
        uint32_t tmp = d;
        d = cc;
        cc = b;
        b = b + ROTL(a + f + K[i] + m[g], S[i]);
        a = tmp;
    }
    c->a += a;
    c->b += b;
    c->c += cc;
    c->d += d;
}

static void md5_update(md5_ctx_t *c, const unsigned char *data, size_t len)
{
    c->bitlen += (uint64_t)len * 8;
    while (len > 0) {
        size_t take = 64 - c->block_len;
        if (take > len) {
            take = len;
        }
        memcpy(c->block + c->block_len, data, take);
        c->block_len += take;
        data += take;
        len -= take;
        if (c->block_len == 64) {
            md5_block(c, c->block);
            c->block_len = 0;
        }
    }
}

static void md5_final(md5_ctx_t *c, unsigned char out[16])
{
    uint64_t bits = c->bitlen;
    unsigned char pad = 0x80;
    md5_update(c, &pad, 1);
    unsigned char zero = 0;
    while (c->block_len != 56) {
        md5_update(c, &zero, 1);
    }
    unsigned char tail[8];
    for (int i = 0; i < 8; i++) {
        tail[i] = (unsigned char)(bits >> (8 * i));
    }
    md5_update(c, tail, 8); /* 触发最后一块 */

    uint32_t w[4] = { c->a, c->b, c->c, c->d };
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            out[i * 4 + j] = (unsigned char)(w[i] >> (8 * j));
        }
    }
}

void akd_md5(const unsigned char *data, size_t len, unsigned char out[16])
{
    md5_ctx_t c;
    md5_init(&c);
    md5_update(&c, data, len);
    md5_final(&c, out);
}
