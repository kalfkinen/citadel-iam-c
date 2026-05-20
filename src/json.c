#include "citadel.h"

#include <ctype.h>
#include <string.h>

static const char *skip_ws(const char *p) {
    while (*p && isspace((unsigned char)*p)) {
        p++;
    }
    return p;
}

static bool read_json_string(const char **pp, char *out, size_t outsz) {
    const char *p = *pp;
    if (*p != '"') {
        return false;
    }
    p++;
    size_t o = 0;
    while (*p && *p != '"') {
        unsigned char c = (unsigned char)*p++;
        if (c == '\\') {
            unsigned char e = (unsigned char)*p++;
            switch (e) {
                case '"':
                case '\\':
                case '/':
                    c = e;
                    break;
                case 'n':
                    c = '\n';
                    break;
                case 'r':
                    c = '\r';
                    break;
                case 't':
                    c = '\t';
                    break;
                default:
                    return false;
            }
        }
        if (c < 32) {
            return false;
        }
        if (o + 1 >= outsz) {
            return false;
        }
        out[o++] = (char)c;
    }
    if (*p != '"') {
        return false;
    }
    p++;
    out[o] = '\0';
    *pp = p;
    return true;
}

static bool find_key(const char *json, const char *key, const char **value) {
    const char *p = json;
    char found[MAX_JSON_VALUE];
    if (!json || !key || !value) {
        return false;
    }
    p = skip_ws(p);
    if (*p != '{') {
        return false;
    }
    p++;
    for (;;) {
        p = skip_ws(p);
        if (*p == '}') {
            return false;
        }
        if (!read_json_string(&p, found, sizeof(found))) {
            return false;
        }
        p = skip_ws(p);
        if (*p != ':') {
            return false;
        }
        p++;
        p = skip_ws(p);
        if (ctd_streq(found, key)) {
            *value = p;
            return true;
        }
        if (*p == '"') {
            char scratch[MAX_JSON_VALUE];
            if (!read_json_string(&p, scratch, sizeof(scratch))) {
                return false;
            }
        } else {
            while (*p && *p != ',' && *p != '}') {
                p++;
            }
        }
        p = skip_ws(p);
        if (*p == ',') {
            p++;
            continue;
        }
        if (*p == '}') {
            return false;
        }
        return false;
    }
}

bool json_get_string(const char *json, const char *key, char *out, size_t outsz) {
    const char *p = NULL;
    if (!find_key(json, key, &p)) {
        return false;
    }
    return read_json_string(&p, out, outsz);
}

bool json_get_int(const char *json, const char *key, int *out) {
    const char *p = NULL;
    if (!out || !find_key(json, key, &p)) {
        return false;
    }
    bool neg = false;
    if (*p == '-') {
        neg = true;
        p++;
    }
    if (!isdigit((unsigned char)*p)) {
        return false;
    }
    int value = 0;
    while (isdigit((unsigned char)*p)) {
        int d = *p++ - '0';
        if (value > (2147483647 - d) / 10) {
            return false;
        }
        value = value * 10 + d;
    }
    *out = neg ? -value : value;
    return true;
}
