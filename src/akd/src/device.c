#define _GNU_SOURCE
#include "akd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static long long mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000L;
}

void akd_bits(akd_ctx_t *ctx, char *out, size_t out_size)
{
    long long v;
    if (strcmp(ctx->cfg.bits_mode, "mono") == 0) {
        long long ticks = mono_ms() * 10000LL;
        long long base = 0;
        static long long s_base = 0;
        if (!s_base) {
            s_base = ticks;
        }
        base = s_base;
        v = (ticks - base) / 10000LL;
        v = ((v ^ (v >> 17)) & 0x7fffffff);
    } else {
        v = akd_epoch_ms() & 0x7fffffff;
    }
    snprintf(out, out_size, "%lld", v);
}

int akd_device_init(akd_ctx_t *ctx)
{
    akd_mkdir_p(ctx->cfg.data_dir);

    size_t size = 0;
    char *text = akd_read_file(ctx->device_path, &size);
    if (text) {
        json_object *root = akd_json_parse(text);
        free(text);
        if (root) {
            akd_json_str(root, "guid", ctx->guid, sizeof(ctx->guid));
            akd_json_str(root, "machine_id", ctx->machine_id, sizeof(ctx->machine_id));
            json_object_put(root);
        }
    }

    bool dirty = false;
    if (!ctx->guid[0]) {
        akd_uuid(ctx->guid, sizeof(ctx->guid));
        dirty = true;
    }
    if (!ctx->machine_id[0]) {
        char hex[33] = {0};
        akd_random_hex(hex, sizeof(hex));
        snprintf(ctx->machine_id, sizeof(ctx->machine_id), "%s", hex);
        dirty = true;
    }

    if (dirty) {
        json_object *root = json_object_new_object();
        json_object_object_add(root, "guid", json_object_new_string(ctx->guid));
        json_object_object_add(root, "machine_id", json_object_new_string(ctx->machine_id));
        const char *out = json_object_to_json_string_ext(root, JSON_C_TO_STRING_PRETTY);
        akd_write_file(ctx->device_path, out, strlen(out));
        json_object_put(root);
    }

    akd_log(ctx, "device guid=%s machine_id=%s", ctx->guid, ctx->machine_id);
    return 0;
}
