#ifndef CITADEL_H
#define CITADEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define CITADEL_VERSION "0.1.0"

#define MAX_REQ_BYTES 24576
#define MAX_BODY_BYTES 8192
#define MAX_METHOD 8
#define MAX_PATH 256
#define MAX_HEADER_NAME 48
#define MAX_HEADER_VALUE 512
#define MAX_HEADERS 32
#define MAX_RESPONSE 16384
#define MAX_JSON_VALUE 512
#define MAX_TOKEN 2048
#define MAX_ID 48
#define MAX_ROLE 32
#define MAX_SCOPE 512
#define MAX_AUDIT_EVENTS 128
#define MAX_AUDIT_MESSAGE 256

typedef struct {
    char name[MAX_HEADER_NAME];
    char value[MAX_HEADER_VALUE];
} Header;

typedef struct {
    char method[MAX_METHOD];
    char path[MAX_PATH];
    char version[16];
    Header headers[MAX_HEADERS];
    size_t header_count;
    char body[MAX_BODY_BYTES + 1];
    size_t body_len;
} HttpRequest;

typedef struct {
    int status;
    char body[MAX_RESPONSE];
} HttpResponse;

typedef struct {
    const char *id;
    const char *name;
} Tenant;

typedef struct {
    char id[MAX_ID];
    char password[MAX_ID];
    char tenant[MAX_ID];
    char role[MAX_ROLE];
    bool active;
} User;

typedef struct {
    const char *role;
    const char *scopes;
} RoleScope;

typedef struct {
    char subject[MAX_ID];
    char tenant[MAX_ID];
    char scopes[MAX_SCOPE];
    time_t exp;
    bool authenticated;
} AuthContext;

typedef struct {
    char tenant[MAX_ID];
    char actor[MAX_ID];
    char action[MAX_ID];
    char message[MAX_AUDIT_MESSAGE];
    time_t at;
} AuditEvent;

typedef struct {
    User users[16];
    size_t user_count;
    AuditEvent audit[MAX_AUDIT_EVENTS];
    size_t audit_count;
} Store;

typedef struct {
    const char *host;
    int port;
    Store store;
    const char *token_secret;
    bool privileged_mode;
    char privileged_note[128];
} ServerState;

typedef struct {
    char tenant[MAX_ID];
    char subject[MAX_ID];
    char action[MAX_ID];
    char resource[160];
    char reason[160];
    bool allowed;
} PolicyDecision;

typedef struct {
    uint8_t bytes[32];
} Sha256Digest;

/* util.c */
size_t ctd_strlcpy(char *dst, const char *src, size_t dstsz);
bool ctd_streq(const char *a, const char *b);
bool ctd_streq_ci(const char *a, const char *b);
bool ctd_starts_with(const char *s, const char *prefix);
bool ctd_is_token_text(const char *s);
void ctd_trim(char *s);
void ctd_json_escape(const char *in, char *out, size_t outsz);
bool ctd_parse_u32(const char *s, uint32_t *out);
int ctd_safe_snprintf(char *dst, size_t dstsz, const char *fmt, ...);
void ctd_hex(const uint8_t *in, size_t len, char *out, size_t outsz);
bool ctd_hex_eq(const char *a, const uint8_t *bytes, size_t len);
void ctd_lower(char *s);

/* sha256.c */
void sha256_digest(const uint8_t *data, size_t len, Sha256Digest *out);
void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, Sha256Digest *out);

/* json.c */
bool json_get_string(const char *json, const char *key, char *out, size_t outsz);
bool json_get_int(const char *json, const char *key, int *out);

/* http.c */
bool http_parse(const char *raw, size_t len, HttpRequest *req, char *err, size_t errsz);
const char *http_header(const HttpRequest *req, const char *name);
void http_json(HttpResponse *res, int status, const char *json_body);
bool http_send(int fd, const HttpResponse *res);

/* store.c */
void store_init(Store *store);
User *store_find_user(Store *store, const char *id);
const User *store_find_user_const(const Store *store, const char *id);
bool store_tenant_exists(const char *tenant);
const char *store_role_scopes(const char *role);
bool store_set_role(Store *store, const char *user_id, const char *tenant, const char *role);

/* audit.c */
void audit_add(Store *store, const char *tenant, const char *actor, const char *action, const char *message);
void audit_render_json(const Store *store, const char *tenant, char *out, size_t outsz);

/* auth.c */
bool auth_login(Store *store, const char *user, const char *password, const char *tenant, AuthContext *ctx);
bool auth_from_request(const ServerState *state, const HttpRequest *req, AuthContext *ctx, char *err, size_t errsz);
bool auth_issue_token(const ServerState *state, const AuthContext *ctx, int ttl, char *out, size_t outsz);
bool auth_parse_token(const ServerState *state, const char *token, AuthContext *ctx, char *err, size_t errsz);

/* policy.c */
bool policy_has_scope(const AuthContext *ctx, const char *required);
bool policy_authorize_request(const HttpRequest *req, const AuthContext *ctx, const char *path_tenant, const char *action, PolicyDecision *decision);
bool policy_evaluate_explicit(const AuthContext *ctx, const char *tenant, const char *action, const char *resource, PolicyDecision *decision);

/* router.c */
void route_request(ServerState *state, const HttpRequest *req, HttpResponse *res);

#endif
