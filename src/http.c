#include "citadel.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static bool parse_request_line(char *line, HttpRequest *req) {
    char *method = line;
    char *path = strchr(method, ' ');
    if (!path) {
        return false;
    }
    *path++ = '\0';
    char *version = strchr(path, ' ');
    if (!version) {
        return false;
    }
    *version++ = '\0';
    ctd_trim(method);
    ctd_trim(path);
    ctd_trim(version);
    if (strlen(method) >= sizeof(req->method) || strlen(path) >= sizeof(req->path) || strlen(version) >= sizeof(req->version)) {
        return false;
    }
    if (!ctd_streq(method, "GET") && !ctd_streq(method, "POST")) {
        return false;
    }
    ctd_strlcpy(req->method, method, sizeof(req->method));
    ctd_strlcpy(req->path, path, sizeof(req->path));
    ctd_strlcpy(req->version, version, sizeof(req->version));
    return true;
}

bool http_parse(const char *raw, size_t len, HttpRequest *req, char *err, size_t errsz) {
    if (!raw || !req || len >= MAX_REQ_BYTES) {
        ctd_safe_snprintf(err, errsz, "request too large");
        return false;
    }
    memset(req, 0, sizeof(*req));
    char scratch[MAX_REQ_BYTES + 1];
    memcpy(scratch, raw, len);
    scratch[len] = '\0';

    char *header_end = strstr(scratch, "\r\n\r\n");
    size_t sep_len = 4;
    if (!header_end) {
        header_end = strstr(scratch, "\n\n");
        sep_len = 2;
    }
    if (!header_end) {
        ctd_safe_snprintf(err, errsz, "missing header terminator");
        return false;
    }
    *header_end = '\0';
    char *body = header_end + sep_len;
    size_t body_len = len - (size_t)(body - scratch);
    if (body_len > MAX_BODY_BYTES) {
        ctd_safe_snprintf(err, errsz, "body too large");
        return false;
    }

    char *save = NULL;
    char *line = strtok_r(scratch, "\r\n", &save);
    if (!line || !parse_request_line(line, req)) {
        ctd_safe_snprintf(err, errsz, "bad request line");
        return false;
    }
    while ((line = strtok_r(NULL, "\r\n", &save)) != NULL) {
        if (req->header_count >= MAX_HEADERS) {
            ctd_safe_snprintf(err, errsz, "too many headers");
            return false;
        }
        char *colon = strchr(line, ':');
        if (!colon) {
            ctd_safe_snprintf(err, errsz, "bad header");
            return false;
        }
        *colon++ = '\0';
        ctd_trim(line);
        ctd_trim(colon);
        if (strlen(line) >= MAX_HEADER_NAME || strlen(colon) >= MAX_HEADER_VALUE) {
            ctd_safe_snprintf(err, errsz, "header too large");
            return false;
        }
        ctd_strlcpy(req->headers[req->header_count].name, line, MAX_HEADER_NAME);
        ctd_strlcpy(req->headers[req->header_count].value, colon, MAX_HEADER_VALUE);
        req->header_count++;
    }

    const char *cl = http_header(req, "Content-Length");
    if (ctd_streq(req->method, "POST")) {
        if (!cl) {
            ctd_safe_snprintf(err, errsz, "missing content length");
            return false;
        }
        uint32_t declared = 0;
        if (!ctd_parse_u32(cl, &declared) || declared > MAX_BODY_BYTES || declared > body_len) {
            ctd_safe_snprintf(err, errsz, "bad content length");
            return false;
        }
        body_len = declared;
    } else {
        body_len = 0;
    }
    memcpy(req->body, body, body_len);
    req->body[body_len] = '\0';
    req->body_len = body_len;
    return true;
}

const char *http_header(const HttpRequest *req, const char *name) {
    if (!req || !name) {
        return NULL;
    }
    for (size_t i = 0; i < req->header_count; i++) {
        if (ctd_streq_ci(req->headers[i].name, name)) {
            return req->headers[i].value;
        }
    }
    return NULL;
}

void http_json(HttpResponse *res, int status, const char *json_body) {
    if (!res) {
        return;
    }
    res->status = status;
    ctd_strlcpy(res->body, json_body ? json_body : "{\"ok\":false,\"error\":\"empty\"}", sizeof(res->body));
}

static const char *status_text(int status) {
    switch (status) {
        case 200:
            return "OK";
        case 201:
            return "Created";
        case 400:
            return "Bad Request";
        case 401:
            return "Unauthorized";
        case 403:
            return "Forbidden";
        case 404:
            return "Not Found";
        case 405:
            return "Method Not Allowed";
        case 413:
            return "Payload Too Large";
        default:
            return "Internal Server Error";
    }
}

bool http_send(int fd, const HttpResponse *res) {
    char header[512];
    size_t body_len = strlen(res->body);
    int n = snprintf(header, sizeof(header),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n\r\n",
                     res->status, status_text(res->status), body_len);
    if (n < 0 || (size_t)n >= sizeof(header)) {
        return false;
    }
    if (send(fd, header, (size_t)n, 0) < 0) {
        return false;
    }
    if (send(fd, res->body, body_len, 0) < 0) {
        return false;
    }
    return true;
}
