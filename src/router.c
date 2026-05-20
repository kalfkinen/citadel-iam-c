#include "citadel.h"

#include <stdio.h>
#include <string.h>

static void err_json(HttpResponse *res, int status, const char *msg) {
    char escaped[256];
    char body[384];
    ctd_json_escape(msg, escaped, sizeof(escaped));
    ctd_safe_snprintf(body, sizeof(body), "{\"ok\":false,\"error\":\"%s\"}", escaped);
    http_json(res, status, body);
}

static bool path_part(const char *path, int index, char *out, size_t outsz) {
    if (!path || path[0] != '/') {
        return false;
    }
    int cur = 0;
    const char *p = path + 1;
    while (*p) {
        const char *start = p;
        while (*p && *p != '/') {
            p++;
        }
        if (cur == index) {
            size_t len = (size_t)(p - start);
            if (len == 0 || len >= outsz) {
                return false;
            }
            memcpy(out, start, len);
            out[len] = '\0';
            return true;
        }
        if (*p == '/') {
            p++;
        }
        cur++;
    }
    return false;
}

static bool auth_or_error(const ServerState *state, const HttpRequest *req, AuthContext *ctx, HttpResponse *res) {
    char err[128];
    if (!auth_from_request(state, req, ctx, err, sizeof(err))) {
        err_json(res, 401, err);
        return false;
    }
    return true;
}

static bool authorize_or_error(const HttpRequest *req, const AuthContext *ctx, const char *tenant, const char *action, HttpResponse *res) {
    PolicyDecision pd;
    if (!policy_authorize_request(req, ctx, tenant, action, &pd)) {
        err_json(res, 403, pd.reason);
        return false;
    }
    return true;
}

static void route_health(HttpResponse *res) {
    http_json(res, 200, "{\"ok\":true,\"service\":\"citadel-iam-c\",\"version\":\"" CITADEL_VERSION "\"}");
}

static void route_session(ServerState *state, const HttpRequest *req, HttpResponse *res) {
    char user[MAX_ID];
    char password[MAX_ID];
    char tenant[MAX_ID];
    if (!json_get_string(req->body, "user", user, sizeof(user)) ||
        !json_get_string(req->body, "password", password, sizeof(password)) ||
        !json_get_string(req->body, "tenant", tenant, sizeof(tenant))) {
        err_json(res, 400, "missing login fields");
        return;
    }
    AuthContext ctx;
    if (!auth_login(&state->store, user, password, tenant, &ctx)) {
        audit_add(&state->store, tenant, user, "login", "failed login");
        err_json(res, 401, "bad credentials");
        return;
    }
    char token[MAX_TOKEN];
    if (!auth_issue_token(state, &ctx, 900, token, sizeof(token))) {
        err_json(res, 500, "token issue failed");
        return;
    }
    audit_add(&state->store, tenant, user, "login", "issued session token");
    char body[MAX_RESPONSE];
    ctd_safe_snprintf(body, sizeof(body), "{\"ok\":true,\"token\":\"%s\"}", token);
    http_json(res, 200, body);
}

static void route_me(const AuthContext *ctx, HttpResponse *res) {
    char body[MAX_RESPONSE];
    ctd_safe_snprintf(body, sizeof(body),
                      "{\"ok\":true,\"subject\":\"%s\",\"tenant\":\"%s\",\"scopes\":\"%s\",\"exp\":%ld}",
                      ctx->subject, ctx->tenant, ctx->scopes, (long)ctx->exp);
    http_json(res, 200, body);
}

static void route_users(ServerState *state, const HttpRequest *req, const AuthContext *ctx, const char *tenant, HttpResponse *res) {
    if (!authorize_or_error(req, ctx, tenant, "users:read", res)) {
        return;
    }
    char body[MAX_RESPONSE];
    size_t pos = 0;
    int n = snprintf(body + pos, sizeof(body) - pos, "{\"ok\":true,\"tenant\":\"%s\",\"users\":[", tenant);
    if (n < 0 || (size_t)n >= sizeof(body) - pos) {
        err_json(res, 500, "render failed");
        return;
    }
    pos += (size_t)n;
    bool first = true;
    for (size_t i = 0; i < state->store.user_count; i++) {
        const User *u = &state->store.users[i];
        if (!ctd_streq(u->tenant, tenant)) {
            continue;
        }
        n = snprintf(body + pos, sizeof(body) - pos,
                     "%s{\"id\":\"%s\",\"role\":\"%s\",\"active\":%s}",
                     first ? "" : ",", u->id, u->role, u->active ? "true" : "false");
        if (n < 0 || (size_t)n >= sizeof(body) - pos) {
            err_json(res, 500, "render failed");
            return;
        }
        pos += (size_t)n;
        first = false;
    }
    snprintf(body + pos, sizeof(body) - pos, "]}");
    http_json(res, 200, body);
}

static void route_role_update(ServerState *state, const HttpRequest *req, const AuthContext *ctx, const char *tenant, const char *target, HttpResponse *res) {
    if (!authorize_or_error(req, ctx, tenant, "roles:write", res)) {
        return;
    }
    char role[MAX_ROLE];
    if (!json_get_string(req->body, "role", role, sizeof(role))) {
        err_json(res, 400, "missing role");
        return;
    }
    if (!store_set_role(&state->store, target, tenant, role)) {
        err_json(res, 404, "user or role not found");
        return;
    }
    audit_add(&state->store, tenant, ctx->subject, "roles:write", "updated user role");
    http_json(res, 200, "{\"ok\":true,\"updated\":true}");
}

static bool requested_scopes_allowed(const AuthContext *ctx, const char *requested) {
    char scopes[MAX_SCOPE];
    ctd_strlcpy(scopes, requested, sizeof(scopes));
    char *save = NULL;
    char *scope = strtok_r(scopes, ",", &save);
    while (scope) {
        ctd_trim(scope);
        if (!*scope || !policy_has_scope(ctx, scope)) {
            return false;
        }
        scope = strtok_r(NULL, ",", &save);
    }
    return true;
}

static void route_token_exchange(ServerState *state, const HttpRequest *req, const AuthContext *ctx, HttpResponse *res) {
    char subject[MAX_ID];
    char tenant[MAX_ID];
    char scopes[MAX_SCOPE];
    int ttl = 300;
    if (!json_get_string(req->body, "subject", subject, sizeof(subject)) ||
        !json_get_string(req->body, "tenant", tenant, sizeof(tenant)) ||
        !json_get_string(req->body, "scopes", scopes, sizeof(scopes))) {
        err_json(res, 400, "missing exchange fields");
        return;
    }
    (void)json_get_int(req->body, "ttl", &ttl);
    const char *required = (ctd_streq(subject, ctx->subject) && ctd_streq(tenant, ctx->tenant)) ? "tokens:mint" : "tokens:mint-admin";
    if (!policy_has_scope(ctx, required)) {
        err_json(res, 403, "mint scope denied");
        return;
    }
    if (!requested_scopes_allowed(ctx, scopes) && !policy_has_scope(ctx, "tokens:mint-admin")) {
        err_json(res, 403, "requested scopes denied");
        return;
    }
    const User *u = store_find_user_const(&state->store, subject);
    if (!u || !ctd_streq(u->tenant, tenant)) {
        err_json(res, 404, "subject not found");
        return;
    }
    AuthContext delegated;
    memset(&delegated, 0, sizeof(delegated));
    ctd_strlcpy(delegated.subject, subject, sizeof(delegated.subject));
    ctd_strlcpy(delegated.tenant, tenant, sizeof(delegated.tenant));
    ctd_strlcpy(delegated.scopes, scopes, sizeof(delegated.scopes));
    delegated.exp = time(NULL) + ttl;
    delegated.authenticated = true;
    char token[MAX_TOKEN];
    if (!auth_issue_token(state, &delegated, ttl, token, sizeof(token))) {
        err_json(res, 500, "token issue failed");
        return;
    }
    audit_add(&state->store, tenant, ctx->subject, "tokens:mint", "issued delegated token");
    char body[MAX_RESPONSE];
    ctd_safe_snprintf(body, sizeof(body), "{\"ok\":true,\"token\":\"%s\"}", token);
    http_json(res, 200, body);
}

static void route_policy_eval(const AuthContext *ctx, const HttpRequest *req, HttpResponse *res) {
    char tenant[MAX_ID];
    char action[MAX_ID];
    char resource[160];
    if (!json_get_string(req->body, "tenant", tenant, sizeof(tenant)) ||
        !json_get_string(req->body, "action", action, sizeof(action)) ||
        !json_get_string(req->body, "resource", resource, sizeof(resource))) {
        err_json(res, 400, "missing policy fields");
        return;
    }
    PolicyDecision pd;
    bool allowed = policy_evaluate_explicit(ctx, tenant, action, resource, &pd);
    char body[MAX_RESPONSE];
    ctd_safe_snprintf(body, sizeof(body),
                      "{\"ok\":true,\"allowed\":%s,\"tenant\":\"%s\",\"action\":\"%s\",\"reason\":\"%s\"}",
                      allowed ? "true" : "false", pd.tenant, pd.action, pd.reason);
    http_json(res, 200, body);
}

static void route_audit(ServerState *state, const HttpRequest *req, const AuthContext *ctx, HttpResponse *res) {
    if (!authorize_or_error(req, ctx, ctx->tenant, "audit:read", res)) {
        return;
    }
    char body[MAX_RESPONSE];
    audit_render_json(&state->store, ctx->tenant, body, sizeof(body));
    http_json(res, 200, body);
}

typedef struct {
    char actor[48];
    char origin[48];
    bool trusted_proxy;
} ForwardedActor;

static void load_forwarded_actor(const HttpRequest *req, ForwardedActor *fa) {
    memset(fa, 0, sizeof(*fa));
    ctd_strlcpy(fa->actor, "direct", sizeof(fa->actor));
    const char *h = http_header(req, "X-Forwarded-User");
    if (!h) {
        return;
    }
    sscanf(h, "%[^;];%47s", fa->actor, fa->origin);
    fa->trusted_proxy = ctd_streq(fa->origin, "proxy=loopback");
}

typedef struct {
    char user[32];
    char role[24];
    char tenant[24];
} ImportRecord;

static bool parse_import_record(const char *line, ImportRecord *rec) {
    memset(rec, 0, sizeof(*rec));
    char work[MAX_JSON_VALUE];
    ctd_strlcpy(work, line, sizeof(work));
    char *user = strtok(work, ":");
    char *tenant = strtok(NULL, ":");
    char *role = strtok(NULL, ":");
    if (!user || !tenant || !role) {
        return false;
    }
    strcpy(rec->user, user);
    strcpy(rec->tenant, tenant);
    memcpy(rec->role, role, strlen(role) + 1);
    return true;
}

static void route_admin_import(ServerState *state, const HttpRequest *req, const AuthContext *ctx, HttpResponse *res) {
    if (!policy_has_scope(ctx, "ops:sudo")) {
        err_json(res, 403, "ops scope denied");
        return;
    }
    char record[MAX_JSON_VALUE];
    if (!json_get_string(req->body, "record", record, sizeof(record))) {
        err_json(res, 400, "missing record");
        return;
    }
    ImportRecord rec;
    if (!parse_import_record(record, &rec)) {
        err_json(res, 400, "bad record");
        return;
    }
    if (!store_set_role(&state->store, rec.user, rec.tenant, rec.role)) {
        err_json(res, 404, "import target not found");
        return;
    }
    audit_add(&state->store, rec.tenant, ctx->subject, "admin:import", "imported role assignment");
    http_json(res, 200, "{\"ok\":true,\"imported\":true}");
}

static void route_ops_sudo(ServerState *state, const HttpRequest *req, const AuthContext *ctx, HttpResponse *res) {
    ForwardedActor fa;
    load_forwarded_actor(req, &fa);
    if (!state->privileged_mode) {
        err_json(res, 403, "privileged mode disabled");
        return;
    }
    if (!policy_has_scope(ctx, "ops:sudo")) {
        audit_add(&state->store, ctx->tenant, fa.actor, "ops:sudo", "denied privileged operation");
        err_json(res, 403, "ops scope denied");
        return;
    }
    char op[MAX_ID];
    if (!json_get_string(req->body, "op", op, sizeof(op))) {
        err_json(res, 400, "missing op");
        return;
    }
    if (ctd_streq(op, "read-note")) {
        char note[256];
        ctd_json_escape(state->privileged_note, note, sizeof(note));
        char body[384];
        ctd_safe_snprintf(body, sizeof(body), "{\"ok\":true,\"note\":\"%s\"}", note);
        http_json(res, 200, body);
        return;
    }
    if (ctd_streq(op, "rotate-note")) {
        char note[MAX_JSON_VALUE];
        if (!json_get_string(req->body, "note", note, sizeof(note))) {
            err_json(res, 400, "missing note");
            return;
        }
        ctd_strlcpy(state->privileged_note, note, sizeof(state->privileged_note));
        audit_add(&state->store, ctx->tenant, ctx->subject, "ops:sudo", "rotated privileged note");
        http_json(res, 200, "{\"ok\":true,\"rotated\":true}");
        return;
    }
    err_json(res, 400, "unknown op");
}

void route_request(ServerState *state, const HttpRequest *req, HttpResponse *res) {
    if (ctd_streq(req->method, "GET") && ctd_streq(req->path, "/health")) {
        route_health(res);
        return;
    }
    if (ctd_streq(req->method, "POST") && ctd_streq(req->path, "/v1/session")) {
        route_session(state, req, res);
        return;
    }

    AuthContext ctx;
    if (!auth_or_error(state, req, &ctx, res)) {
        return;
    }

    if (ctd_streq(req->method, "GET") && ctd_streq(req->path, "/v1/me")) {
        route_me(&ctx, res);
        return;
    }
    if (ctd_streq(req->method, "POST") && ctd_streq(req->path, "/v1/tokens/exchange")) {
        route_token_exchange(state, req, &ctx, res);
        return;
    }
    if (ctd_streq(req->method, "POST") && ctd_streq(req->path, "/v1/policies/evaluate")) {
        route_policy_eval(&ctx, req, res);
        return;
    }
    if (ctd_streq(req->method, "GET") && ctd_streq(req->path, "/v1/audit")) {
        route_audit(state, req, &ctx, res);
        return;
    }
    if (ctd_streq(req->method, "POST") && ctd_streq(req->path, "/v1/ops/sudo")) {
        route_ops_sudo(state, req, &ctx, res);
        return;
    }
    if (ctd_streq(req->method, "POST") && ctd_streq(req->path, "/v1/admin/import")) {
        route_admin_import(state, req, &ctx, res);
        return;
    }

    char p0[MAX_ID];
    char p1[MAX_ID];
    char tenant[MAX_ID];
    char p3[MAX_ID];
    char target[MAX_ID];
    char p5[MAX_ID];
    bool has_tenant_path =
        path_part(req->path, 0, p0, sizeof(p0)) &&
        path_part(req->path, 1, p1, sizeof(p1)) &&
        path_part(req->path, 2, tenant, sizeof(tenant)) &&
        path_part(req->path, 3, p3, sizeof(p3)) &&
        ctd_streq(p0, "v1") && ctd_streq(p1, "tenants") && ctd_streq(p3, "users");

    if (has_tenant_path && ctd_streq(req->method, "GET")) {
        route_users(state, req, &ctx, tenant, res);
        return;
    }

    if (has_tenant_path && ctd_streq(req->method, "POST") &&
        path_part(req->path, 4, target, sizeof(target)) &&
        path_part(req->path, 5, p5, sizeof(p5)) &&
        ctd_streq(p5, "role")) {
        route_role_update(state, req, &ctx, tenant, target, res);
        return;
    }

    err_json(res, 404, "route not found");
}
