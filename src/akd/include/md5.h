#ifndef AKD_MD5_H
#define AKD_MD5_H

#include <stddef.h>

/* 标准 MD5（RFC 1321）。用于加速鉴权签名，对齐 AKKernel FUN_1001cb90
 * （逆向已证实该函数即 MD5：魔数与 K 表齐全，SHA-1/SHA-256 常量缺失）。
 * 小端输出 16 字节摘要，调用方自行转大写十六进制。 */
void akd_md5(const unsigned char *data, size_t len, unsigned char out[16]);

#endif /* AKD_MD5_H */
