#include "citadel.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void scopes_for_user(const User *u, char *out, size_t outsz) {
    const char *role_scopes = store_role_scopes(u->role);
    ctd_strlcpy(out, role_scopes, outsz);
}

bool auth_login(Store *store, const char *user, const char *password, const char *tenant, AuthContext *ctx) {
    if (!store || !user || !password || !tenant || !ctx) {
        return false;
    }
    const User *u = store_find_user_const(store, user);
    if (!u || !u->active || !ctd_streq(u->password, password) || !ctd_streq(u->tenant, tenant)) {
        return false;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctd_strlcpy(ctx->subject, u->id, sizeof(ctx->subject));
    ctd_strlcpy(ctx->tenant, u->tenant, sizeof(ctx->tenant));
    scopes_for_user(u, ctx->scopes, sizeof(ctx->scopes));
    ctx->exp = time(NULL) + 900;
    ctx->authenticated = true;
    return true;
}

static bool sign_token(const ServerState *state, const char *subject, const char *tenant, time_t exp, const char *scopes, Sha256Digest *sig) {
    char msg[1024];
    if (ctd_safe_snprintf(msg, sizeof(msg), "%s.%s.%ld.%s", subject, tenant, (long)exp, scopes) < 0) {
        return false;
    }
    hmac_sha256((const uint8_t *)state->token_secret, strlen(state->token_secret),
                (const uint8_t *)msg, strlen(msg), sig);
    return true;
}

bool auth_issue_token(const ServerState *state, const AuthContext *ctx, int ttl, char *out, size_t outsz) {
    if (!state || !ctx || !ctx->authenticated || !out) {
        return false;
    }
    if (ttl <= 0 || ttl > 3600) {
        ttl = 900;
    }
    time_t exp = time(NULL) + ttl;
    Sha256Digest sig;
    char sighex[65];
    if (!sign_token(state, ctx->subject, ctx->tenant, exp, ctx->scopes, &sig)) {
        return false;
    }
    ctd_hex(sig.bytes, sizeof(sig.bytes), sighex, sizeof(sighex));
    return ctd_safe_snprintf(out, outsz, "CIT1.%s.%s.%ld.%s.%s",
                             ctx->subject, ctx->tenant, (long)exp, ctx->scopes, sighex) >= 0;
}

static bool split_token(const char *token, char parts[6][MAX_SCOPE]) {
    char buf[MAX_TOKEN];
    ctd_strlcpy(buf, token, sizeof(buf));
    char *save = NULL;
    char *p = strtok_r(buf, ".", &save);
    for (size_t i = 0; i < 6; i++) {
        if (!p) {
            return false;
        }
        ctd_strlcpy(parts[i], p, MAX_SCOPE);
        p = strtok_r(NULL, ".", &save);
    }
    return p == NULL;
}

bool auth_parse_token(const ServerState *state, const char *token, AuthContext *ctx, char *err, size_t errsz) {
    if (!state || !token || !ctx || !ctd_is_token_text(token)) {
        ctd_safe_snprintf(err, errsz, "bad token");
        return false;
    }
    char parts[6][MAX_SCOPE];
    if (!split_token(token, parts) || !ctd_streq(parts[0], "CIT1")) {
        ctd_safe_snprintf(err, errsz, "bad token format");
        return false;
    }
    char *end = NULL;
    long exp_long = strtol(parts[3], &end, 10);
    if (!end || *end != '\0' || exp_long <= 0) {
        ctd_safe_snprintf(err, errsz, "bad expiry");
        return false;
    }
    time_t exp = (time_t)exp_long;
    if (exp < time(NULL)) {
        ctd_safe_snprintf(err, errsz, "expired");
        return false;
    }
    Sha256Digest expected;
    if (!sign_token(state, parts[1], parts[2], exp, parts[4], &expected) ||
        !ctd_hex_eq(parts[5], expected.bytes, sizeof(expected.bytes))) {
        ctd_safe_snprintf(err, errsz, "bad signature");
        return false;
    }
    const User *u = store_find_user_const(&state->store, parts[1]);
    if (!u || !u->active) {
        ctd_safe_snprintf(err, errsz, "unknown subject");
        return false;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctd_strlcpy(ctx->subject, parts[1], sizeof(ctx->subject));
    ctd_strlcpy(ctx->tenant, parts[2], sizeof(ctx->tenant));
    ctd_strlcpy(ctx->scopes, parts[4], sizeof(ctx->scopes));
    ctx->exp = exp;
    ctx->authenticated = true;
    return true;
}

bool auth_from_request(const ServerState *state, const HttpRequest *req, AuthContext *ctx, char *err, size_t errsz) {
    const char *auth = http_header(req, "Authorization");
    if (!auth || !ctd_starts_with(auth, "Bearer ")) {
        ctd_safe_snprintf(err, errsz, "missing bearer token");
        return false;
    }
    return auth_parse_token(state, auth + 7, ctx, err, errsz);
}
