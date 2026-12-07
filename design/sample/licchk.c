#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static const unsigned char k_blob[] = {0x13,0x36,0x3c,0x3a,0x31,0x2c,0x3a,0x7f,0x10,0x14,0x73,0x7f,0x28,0x3a,0x33,0x3c,0x30,0x32,0x3a,0x7f,0x3d,0x3e,0x3c,0x34,0x71,0x00};

static uint32_t checksum(const char *s) {
    uint32_t h = 5381;
    while (*s) h = (h << 5) + h + (unsigned char)*s++;
    return h;
}

static void decrypt(char *out, const unsigned char *in, size_t n, unsigned char key) {
    for (size_t i = 0; i < n; i++) out[i] = in[i] ^ key;
    out[n] = 0;
}

static int parse_key(const char *key, uint32_t parts[4]) {
    if (strlen(key) != 19) return -1;
    for (int i = 0; i < 4; i++) {
        char buf[5];
        memcpy(buf, key + i * 5, 4);
        buf[4] = 0;
        if (i < 3 && key[i * 5 + 4] != '-') return -2;
        char *end;
        parts[i] = (uint32_t)strtoul(buf, &end, 16);
        if (*end) return -3;
    }
    return 0;
}

static int verify(const char *user, const char *key) {
    uint32_t parts[4];
    int rc = parse_key(key, parts);
    if (rc) return rc;
    uint32_t h = checksum(user);
    if ((parts[0] ^ parts[1]) != (h & 0xffff)) return -4;
    if (((parts[2] * 33 + parts[3]) & 0xffff) != (h >> 16)) return -5;
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <user> <XXXX-XXXX-XXXX-XXXX>\n", argv[0]);
        return 2;
    }
    int rc = verify(argv[1], argv[2]);
    if (rc) {
        printf("invalid key (%d)\n", rc);
        return 1;
    }
    char msg[sizeof k_blob];
    decrypt(msg, k_blob, sizeof k_blob - 1, 0x5f);
    puts(msg);
    return 0;
}
