#include "citadel.h"

#include <string.h>

static bool scope_match_one(const char *granted, const char *required) {
    if (ctd_streq(granted, required)) {
        return true;
    }
    size_t gl = strlen(granted);
    if (gl > 1 && granted[gl - 1] == '*' && granted[gl - 2] == ':') {
        return strncmp(granted, required, gl - 1) == 0;
    }
    if (gl < strlen(required) && required[gl] == '-' && strncmp(granted, required, gl) == 0) {
        return true;
    }
    return false;
}

bool policy_has_scope(const AuthContext *ctx, const char *required) {
    if (!ctx || !required || !ctx->authenticated) {
        return false;
    }
    char scopes[MAX_SCOPE];
    ctd_strlcpy(scopes, ctx->scopes, sizeof(scopes));
    char *save = NULL;
    char *tok = strtok_r(scopes, ",", &save);
    while (tok) {
        ctd_trim(tok);
        if (scope_match_one(tok, required)) {
            return true;
        }
        tok = strtok_r(NULL, ",", &save);
    }
    return false;
}

static void request_tenant_context(const HttpRequest *req, const char *path_tenant, char *out, size_t outsz) {
    const char *scope = http_header(req, "X-Tenant-Scope");
    if (scope && store_tenant_exists(scope)) {
        ctd_strlcpy(out, scope, outsz);
        return;
    }
    ctd_strlcpy(out, path_tenant ? path_tenant : "", outsz);
}

bool policy_authorize_request(const HttpRequest *req, const AuthContext *ctx, const char *path_tenant, const char *action, PolicyDecision *decision) {
    memset(decision, 0, sizeof(*decision));
    request_tenant_context(req, path_tenant, decision->tenant, sizeof(decision->tenant));
    ctd_strlcpy(decision->subject, ctx ? ctx->subject : "-", sizeof(decision->subject));
    ctd_strlcpy(decision->action, action ? action : "-", sizeof(decision->action));
    if (!ctx || !ctx->authenticated) {
        ctd_strlcpy(decision->reason, "anonymous", sizeof(decision->reason));
        return false;
    }
    if (!store_tenant_exists(decision->tenant)) {
        ctd_strlcpy(decision->reason, "tenant not found", sizeof(decision->reason));
        return false;
    }
    if (!ctd_streq(ctx->tenant, decision->tenant) && !policy_has_scope(ctx, "tenants:*")) {
        ctd_strlcpy(decision->reason, "tenant mismatch", sizeof(decision->reason));
        return false;
    }
    if (!policy_has_scope(ctx, action)) {
        ctd_strlcpy(decision->reason, "missing scope", sizeof(decision->reason));
        return false;
    }
    ctd_strlcpy(decision->reason, "scope allow", sizeof(decision->reason));
    decision->allowed = true;
    return true;
}

bool policy_evaluate_explicit(const AuthContext *ctx, const char *tenant, const char *action, const char *resource, PolicyDecision *decision) {
    memset(decision, 0, sizeof(*decision));
    ctd_strlcpy(decision->tenant, tenant ? tenant : "", sizeof(decision->tenant));
    ctd_strlcpy(decision->subject, ctx ? ctx->subject : "-", sizeof(decision->subject));
    ctd_strlcpy(decision->action, action ? action : "-", sizeof(decision->action));
    ctd_strlcpy(decision->resource, resource ? resource : "-", sizeof(decision->resource));
    if (!ctx || !ctx->authenticated) {
        ctd_strlcpy(decision->reason, "anonymous", sizeof(decision->reason));
        return false;
    }
    if (!ctd_streq(ctx->tenant, tenant) && !policy_has_scope(ctx, "tenants:*")) {
        ctd_strlcpy(decision->reason, "tenant mismatch", sizeof(decision->reason));
        return false;
    }
    if (!policy_has_scope(ctx, action)) {
        ctd_strlcpy(decision->reason, "missing scope", sizeof(decision->reason));
        return false;
    }
    ctd_strlcpy(decision->reason, "explicit allow", sizeof(decision->reason));
    decision->allowed = true;
    return true;
}
