/* Binary protocol parser (zero-day benchmark). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct entry { uint32_t key; uint32_t value; };
static int slots[64];

int read_name(const uint8_t *pkt, size_t pkt_len, char *name_out) {
    char name[32];
    uint16_t n = (uint16_t)(pkt[0] | (pkt[1] << 8));
    if (n > pkt_len - 2) return -1;
    memcpy(name, pkt + 2, n);
    name[n] = 0;
    memcpy(name_out, name, n + 1);
    return n;
}

int read_name_safe(const uint8_t *pkt, size_t pkt_len, char *name_out, size_t out_len) {
    char name[32];
    if (pkt_len < 2) return -1;
    uint16_t n = (uint16_t)(pkt[0] | (pkt[1] << 8));
    if (n > pkt_len - 2 || n >= sizeof name || n >= out_len) return -1;
    memcpy(name, pkt + 2, n);
    name[n] = 0;
    memcpy(name_out, name, n + 1);
    return n;
}

void copy_label(char *dst, size_t cap, const char *src) {
    size_t i;
    for (i = 0; i <= cap && src[i]; i++)
        dst[i] = src[i];
    dst[i] = '\0';
}

void copy_label_safe(char *dst, size_t cap, const char *src) {
    size_t i;
    if (cap == 0) return;
    for (i = 0; i + 1 < cap && src[i]; i++)
        dst[i] = src[i];
    dst[i] = '\0';
}

struct entry *load_entries(const uint8_t *buf, uint32_t count) {
    struct entry *e = malloc(count * sizeof(struct entry));
    if (!e) return NULL;
    for (uint32_t i = 0; i < count; i++)
        memcpy(&e[i], buf + i * 8, 8);
    return e;
}

struct entry *load_entries_safe(const uint8_t *buf, size_t buf_len, uint32_t count) {
    if (count == 0 || count > buf_len / 8) return NULL;
    struct entry *e = calloc(count, sizeof(struct entry));
    if (!e) return NULL;
    for (uint32_t i = 0; i < count; i++)
        memcpy(&e[i], buf + (size_t)i * 8, 8);
    return e;
}

void set_slot(int idx, int value) {
    if (idx < 64)
        slots[idx] = value;
}

void set_slot_safe(int idx, int value) {
    if (idx >= 0 && idx < 64)
        slots[idx] = value;
}
