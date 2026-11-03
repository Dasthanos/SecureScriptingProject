#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void copy_name(const char *input) {
    char buf[16];
    strcpy(buf, input);
    printf("hello %s\n", buf);
}

void copy_name_safe(const char *input) {
    char buf[16];
    snprintf(buf, sizeof buf, "%s", input);
    printf("hello %s\n", buf);
}

void log_message(char *msg) {
    printf(msg);
}

int read_packet(char *src, size_t n) {
    char dst[64];
    memcpy(dst, src, n);
    return dst[0];
}

int read_packet_safe(char *src, size_t n) {
    char dst[64];
    if (n > sizeof dst) return -1;
    memcpy(dst, src, n);
    return dst[0];
}

void cleanup(char *p, int err) {
    free(p);
    if (err) {
        free(p);
    }
}
