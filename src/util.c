#include "citadel.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

size_t ctd_strlcpy(char *dst, const char *src, size_t dstsz) {
    size_t i = 0;
    if (dstsz == 0) {
        return src ? strlen(src) : 0;
    }
    if (!src) {
        dst[0] = '\0';
        return 0;
    }
    for (; i + 1 < dstsz && src[i]; i++) {
        dst[i] = src[i];
    }
    dst[i] = '\0';
    while (src[i]) {
        i++;
    }
    return i;
}

bool ctd_streq(const char *a, const char *b) {
    if (!a || !b) {
        return false;
    }
    return strcmp(a, b) == 0;
}

bool ctd_streq_ci(const char *a, const char *b) {
    if (!a || !b) {
        return false;
    }
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

bool ctd_starts_with(const char *s, const char *prefix) {
    if (!s || !prefix) {
        return false;
    }
    while (*prefix) {
        if (*s++ != *prefix++) {
            return false;
        }
    }
    return true;
}

bool ctd_is_token_text(const char *s) {
    if (!s || !*s) {
        return false;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (!(isalnum(*p) || *p == '_' || *p == '-' || *p == ':' || *p == ',' || *p == '.' || *p == '*')) {
            return false;
        }
    }
    return true;
}

void ctd_trim(char *s) {
    if (!s) {
        return;
    }
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    size_t start = 0;
    while (s[start] && isspace((unsigned char)s[start])) {
        start++;
    }
    if (start > 0) {
        memmove(s, s + start, strlen(s + start) + 1);
    }
}

void ctd_json_escape(const char *in, char *out, size_t outsz) {
    if (outsz == 0) {
        return;
    }
    size_t o = 0;
    if (!in) {
        out[0] = '\0';
        return;
    }
    for (size_t i = 0; in[i] && o + 1 < outsz; i++) {
        unsigned char c = (unsigned char)in[i];
        if ((c == '"' || c == '\\') && o + 2 < outsz) {
            out[o++] = '\\';
            out[o++] = (char)c;
        } else if (c >= 32 && c < 127) {
            out[o++] = (char)c;
        } else if (o + 6 < outsz) {
            int n = snprintf(out + o, outsz - o, "\\u%04x", c);
            if (n < 0) {
                break;
            }
            o += (size_t)n;
        }
    }
    out[o] = '\0';
}

bool ctd_parse_u32(const char *s, uint32_t *out) {
    if (!s || !*s || !out) {
        return false;
    }
    uint32_t value = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (!isdigit(*p)) {
            return false;
        }
        uint32_t digit = (uint32_t)(*p - '0');
        if (value > (UINT32_MAX - digit) / 10U) {
            return false;
        }
        value = value * 10U + digit;
    }
    *out = value;
    return true;
}

int ctd_safe_snprintf(char *dst, size_t dstsz, const char *fmt, ...) {
    if (!dst || dstsz == 0 || !fmt) {
        return -1;
    }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(dst, dstsz, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= dstsz) {
        dst[dstsz - 1] = '\0';
        return -1;
    }
    return n;
}

void ctd_hex(const uint8_t *in, size_t len, char *out, size_t outsz) {
    static const char hexdigits[] = "0123456789abcdef";
    if (!out || outsz == 0) {
        return;
    }
    size_t need = len * 2 + 1;
    if (!in || outsz < need) {
        out[0] = '\0';
        return;
    }
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hexdigits[(in[i] >> 4) & 0x0f];
        out[i * 2 + 1] = hexdigits[in[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + c - 'a';
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + c - 'A';
    }
    return -1;
}

bool ctd_hex_eq(const char *a, const uint8_t *bytes, size_t len) {
    if (!a || !bytes || strlen(a) != len * 2) {
        return false;
    }
    unsigned diff = 0;
    for (size_t i = 0; i < len; i++) {
        int hi = hex_value(a[i * 2]);
        int lo = hex_value(a[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        diff |= (unsigned)((uint8_t)((hi << 4) | lo) ^ bytes[i]);
    }
    return diff == 0;
}

void ctd_lower(char *s) {
    if (!s) {
        return;
    }
    for (; *s; s++) {
        *s = (char)tolower((unsigned char)*s);
    }
}
