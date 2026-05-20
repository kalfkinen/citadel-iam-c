#include "citadel.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t running = 1;

static void on_signal(int signo) {
    (void)signo;
    running = 0;
}

static void install_stop_handler(int signo) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(signo, &sa, NULL);
}

static int listen_socket(const char *host, int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        fprintf(stderr, "bad host: %s\n", host);
        close(fd);
        return -1;
    }
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }
    if (listen(fd, 64) < 0) {
        perror("listen");
        close(fd);
        return -1;
    }
    return fd;
}

static void handle_client(ServerState *state, int cfd) {
    char raw[MAX_REQ_BYTES];
    ssize_t n = recv(cfd, raw, sizeof(raw) - 1, 0);
    if (n <= 0) {
        close(cfd);
        return;
    }
    HttpRequest req;
    HttpResponse res;
    char err[128];
    if (!http_parse(raw, (size_t)n, &req, err, sizeof(err))) {
        char body[256];
        char esc[160];
        ctd_json_escape(err, esc, sizeof(esc));
        ctd_safe_snprintf(body, sizeof(body), "{\"ok\":false,\"error\":\"%s\"}", esc);
        http_json(&res, 400, body);
        http_send(cfd, &res);
        close(cfd);
        return;
    }
    route_request(state, &req, &res);
    http_send(cfd, &res);
    close(cfd);
}

int main(int argc, char **argv) {
    const char *host = argc > 1 ? argv[1] : "127.0.0.1";
    int port = argc > 2 ? atoi(argv[2]) : 8088;
    bool pseudo_sudo = false;
    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--pseudo-sudo") == 0) {
            pseudo_sudo = true;
        }
    }
    if (port <= 0 || port > 65535) {
        fprintf(stderr, "bad port\n");
        return 2;
    }

    ServerState state;
    memset(&state, 0, sizeof(state));
    state.host = host;
    state.port = port;
    state.token_secret = "citadel-local-dev-key-rotate-in-prod";
    state.privileged_mode = pseudo_sudo;
    ctd_strlcpy(state.privileged_note, "break-glass recovery seed is sealed", sizeof(state.privileged_note));
    store_init(&state.store);
    audit_add(&state.store, "infra", "system", "boot", pseudo_sudo ? "started with pseudo-sudo" : "started");

    install_stop_handler(SIGINT);
    install_stop_handler(SIGTERM);
    signal(SIGPIPE, SIG_IGN);

    int fd = listen_socket(host, port);
    if (fd < 0) {
        return 1;
    }
    fprintf(stderr, "citadel-iamd listening on %s:%d%s\n", host, port, pseudo_sudo ? " pseudo-sudo" : "");

    while (running) {
        struct sockaddr_in peer;
        socklen_t peer_len = sizeof(peer);
        int cfd = accept(fd, (struct sockaddr *)&peer, &peer_len);
        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("accept");
            break;
        }
        handle_client(&state, cfd);
    }
    close(fd);
    return 0;
}
