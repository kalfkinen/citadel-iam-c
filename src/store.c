#include "citadel.h"

#include <string.h>

static const Tenant tenants[] = {
    {"acme", "Acme Labs"},
    {"globex", "Globex Corporation"},
    {"infra", "Platform Operations"},
};

static const RoleScope roles[] = {
    {"viewer", "users:read,policy:evaluate"},
    {"auditor", "users:read,audit:read,policy:evaluate"},
    {"admin", "users:read,users:write,roles:write,audit:read,tokens:mint,policy:evaluate"},
    {"service_reporter", "users:read,audit:read,tokens:mint,policy:evaluate"},
    {"platform_admin", "users:read,users:write,roles:write,audit:read,tokens:mint,tokens:mint-admin,ops:sudo,policy:evaluate,tenants:*"},
};

void store_init(Store *store) {
    memset(store, 0, sizeof(*store));
    const User seed[] = {
        {"alice", "alice-pass", "acme", "viewer", true},
        {"bob", "bob-pass", "acme", "admin", true},
        {"carol", "carol-pass", "globex", "admin", true},
        {"svc-report", "report-pass", "acme", "service_reporter", true},
        {"root-ops", "ops-pass", "infra", "platform_admin", true},
    };
    for (size_t i = 0; i < sizeof(seed) / sizeof(seed[0]); i++) {
        store->users[store->user_count++] = seed[i];
    }
}

User *store_find_user(Store *store, const char *id) {
    if (!store || !id) {
        return NULL;
    }
    for (size_t i = 0; i < store->user_count; i++) {
        if (ctd_streq(store->users[i].id, id)) {
            return &store->users[i];
        }
    }
    return NULL;
}

const User *store_find_user_const(const Store *store, const char *id) {
    if (!store || !id) {
        return NULL;
    }
    for (size_t i = 0; i < store->user_count; i++) {
        if (ctd_streq(store->users[i].id, id)) {
            return &store->users[i];
        }
    }
    return NULL;
}

bool store_tenant_exists(const char *tenant) {
    if (!tenant) {
        return false;
    }
    for (size_t i = 0; i < sizeof(tenants) / sizeof(tenants[0]); i++) {
        if (ctd_streq(tenants[i].id, tenant)) {
            return true;
        }
    }
    return false;
}

const char *store_role_scopes(const char *role) {
    if (!role) {
        return "";
    }
    for (size_t i = 0; i < sizeof(roles) / sizeof(roles[0]); i++) {
        if (ctd_streq(roles[i].role, role)) {
            return roles[i].scopes;
        }
    }
    return "";
}

bool store_set_role(Store *store, const char *user_id, const char *tenant, const char *role) {
    User *u = store_find_user(store, user_id);
    if (!u || !ctd_streq(u->tenant, tenant) || !*store_role_scopes(role)) {
        return false;
    }
    ctd_strlcpy(u->role, role, sizeof(u->role));
    return true;
}
