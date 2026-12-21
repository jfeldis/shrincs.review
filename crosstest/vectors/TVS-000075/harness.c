/* TVS-000075 harness — TASK-116133. Calls the PINNED routines directly:
 * p521_eckey_pubkey_parse / p521_eckey_pubkey_serialize (P521_PUBKEY_MODE_PACKED)
 * from p521/src/eckey_impl.h at clone commit 5576d1d (blob ffa2d7c4 verified).
 * Reads "<id> <hex>" lines from stdin; prints "<id> len=N parse=0|1 ser=0|1 outlen=N out=<hex>".
 */
#include <stdio.h>
#include <string.h>
#include "p521_impl.h"

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int main(void) {
    char line[1024];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *sp = strchr(line, ' ');
        char id[80];
        unsigned char buf[140];
        size_t len = 0, i;
        const char *hex;
        p521_ge elem;
        int ok;
        if (sp == NULL) continue;
        {
            size_t idl = (size_t)(sp - line);
            if (idl >= sizeof(id)) idl = sizeof(id) - 1;
            memcpy(id, line, idl);
            id[idl] = '\0';
        }
        hex = sp + 1;
        while (*hex != '\0' && *hex != '\n' && *hex != '\r') {
            int hi = hexval((unsigned char)hex[0]);
            int lo = hexval((unsigned char)hex[1]);
            if (hi < 0 || lo < 0) break;
            buf[len++] = (unsigned char)((hi << 4) | lo);
            hex += 2;
        }
        p521_ge_set_infinity(&elem);
        ok = p521_eckey_pubkey_parse(&elem, buf, len);
        printf("%s len=%zu parse=%d", id, len, ok);
        if (ok) {
            unsigned char out[140];
            size_t outlen = 0;
            int sok = p521_eckey_pubkey_serialize(&elem, out, &outlen, P521_PUBKEY_MODE_PACKED);
            printf(" ser=%d outlen=%zu out=", sok, outlen);
            for (i = 0; i < outlen && i < 140; i++) printf("%02x", out[i]);
        }
        printf("\n");
        fflush(stdout);
        p521_ge_clear(&elem);
    }
    {
        /* infinity row: serialize_packed must refuse (eckey_impl.h L41-43, L82-84) */
        p521_ge inf;
        unsigned char out[140];
        size_t outlen = 0;
        int sok;
        p521_ge_set_infinity(&inf);
        sok = p521_eckey_pubkey_serialize(&inf, out, &outlen, P521_PUBKEY_MODE_PACKED);
        printf("inf ser=%d\n", sok);
        p521_ge_clear(&inf);
    }
    return 0;
}
