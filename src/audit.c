#include "citadel.h"

#include <string.h>

void audit_add(Store *store, const char *tenant, const char *actor, const char *action, const char *message) {
    if (!store) {
        return;
    }
    AuditEvent *ev = &store->audit[store->audit_count % MAX_AUDIT_EVENTS];
    memset(ev, 0, sizeof(*ev));
    ctd_strlcpy(ev->tenant, tenant ? tenant : "-", sizeof(ev->tenant));
    ctd_strlcpy(ev->actor, actor ? actor : "-", sizeof(ev->actor));
    ctd_strlcpy(ev->action, action ? action : "-", sizeof(ev->action));
    ctd_strlcpy(ev->message, message ? message : "-", sizeof(ev->message));
    ev->at = time(NULL);
    store->audit_count++;
}

void audit_render_json(const Store *store, const char *tenant, char *out, size_t outsz) {
    if (!store || !out || outsz == 0) {
        return;
    }
    size_t pos = 0;
    int n = snprintf(out + pos, outsz - pos, "{\"ok\":true,\"events\":[");
    if (n < 0 || (size_t)n >= outsz - pos) {
        out[0] = '\0';
        return;
    }
    pos += (size_t)n;

    size_t total = store->audit_count < MAX_AUDIT_EVENTS ? store->audit_count : MAX_AUDIT_EVENTS;
    size_t start = store->audit_count > MAX_AUDIT_EVENTS ? store->audit_count - MAX_AUDIT_EVENTS : 0;
    bool first = true;
    for (size_t i = 0; i < total; i++) {
        const AuditEvent *ev = &store->audit[(start + i) % MAX_AUDIT_EVENTS];
        if (tenant && *tenant && !ctd_streq(ev->tenant, tenant) && !ctd_streq(ev->tenant, "infra")) {
            continue;
        }
        char msg[320];
        ctd_json_escape(ev->message, msg, sizeof(msg));
        n = snprintf(out + pos, outsz - pos,
                     "%s{\"tenant\":\"%s\",\"actor\":\"%s\",\"action\":\"%s\",\"message\":\"%s\",\"at\":%ld}",
                     first ? "" : ",", ev->tenant, ev->actor, ev->action, msg, (long)ev->at);
        if (n < 0 || (size_t)n >= outsz - pos) {
            break;
        }
        pos += (size_t)n;
        first = false;
    }
    snprintf(out + pos, outsz - pos, "]}");
}
