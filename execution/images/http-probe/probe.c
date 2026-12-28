/* cs-http-probe: one bounded HTTP GET against a plain-HTTP IP-literal origin, one JSON line out.
 *
 * Two modes. `cs-http-probe <url>` connects directly (host-free tests only: a real run has no
 * route). `cs-http-probe --egress <url>` is the real mode (ADR-020 7.3): it connects to the
 * backend's egress proxy through the unix socket /mnt/runtime/egress.sock (the runtime directory,
 * mounted read-only), authenticates with the credential in /mnt/runtime/egress.auth, and sends the
 * request in absolute form. The proxy, not this program, decides what may be reached and dials the
 * pinned address; this program never learns a route. No shell, no directory is made, no file other
 * than the result is created, and the credential is never written anywhere or printed.
 *
 * Flat-output contract (ADR-020 U-1): the only file written is /mnt/output/results.jsonl, created
 * exclusively (O_EXCL|O_NOFOLLOW), directly in the output mount. It makes no directory, resolves
 * no name (no DNS: the origin must be http://<IPv4 literal>:<port>), follows no redirect, and
 * reads at most 64 KiB of the response. It is a probe, not a scanner: it decides nothing about
 * scope. Every outcome is one line of the schema parsed strictly by the backend.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef OUT_PATH /* a host-free test overrides this; the shipped build never does */
#define OUT_PATH "/mnt/output/results.jsonl"
#endif
#ifndef EGRESS_SOCK_PATH /* a host-free test overrides these; the shipped build never does */
#define EGRESS_SOCK_PATH "/mnt/runtime/egress.sock"
#endif
#ifndef EGRESS_AUTH_PATH
#define EGRESS_AUTH_PATH "/mnt/runtime/egress.auth"
#endif
#define MAX_TOKEN 160
#define MAX_READ 65536
#define IO_TIMEOUT_S 10
#define TOTAL_TIMEOUT_S 30

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/* Append the printable-ASCII subset of s to dst as a JSON string body (quotes/backslash escaped). */
static void put_clean(char *dst, size_t cap, const char *s, size_t max) {
    size_t n = strlen(dst);
    for (size_t i = 0; s[i] != '\0' && i < max && n + 3 < cap; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7e) {
            continue;
        }
        if (c == '"' || c == '\\') {
            dst[n++] = '\\';
        }
        dst[n++] = (char)c;
    }
    dst[n] = '\0';
}

static int emit(const char *line) {
    int fd = open(OUT_PATH, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0666);
    if (fd < 0) {
        return 2;
    }
    size_t len = strlen(line), off = 0;
    while (off < len) {
        ssize_t w = write(fd, line + off, len - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return 2;
        }
        off += (size_t)w;
    }
    return close(fd) == 0 ? 0 : 2;
}

static int fail(const char *url, const char *code) {
    char line[1024] = "{\"schema\":\"cs-http-probe/1\",\"url\":\"";
    put_clean(line, sizeof line, url, 256);
    strncat(line, "\",\"error\":\"", sizeof line - strlen(line) - 1);
    strncat(line, code, sizeof line - strlen(line) - 1);
    strncat(line, "\"}\n", sizeof line - strlen(line) - 1);
    return emit(line);
}

/* http://A.B.C.D:PORT exactly; fills addr; returns 0 on success. */
static int parse_target(const char *url, struct sockaddr_in *addr) {
    static const char prefix[] = "http://";
    if (strlen(url) > 64 || strncmp(url, prefix, sizeof prefix - 1) != 0) {
        return -1;
    }
    const char *rest = url + sizeof prefix - 1;
    const char *colon = strchr(rest, ':');
    if (colon == NULL || colon - rest > 15 || colon == rest) {
        return -1;
    }
    char host[16];
    memcpy(host, rest, (size_t)(colon - rest));
    host[colon - rest] = '\0';
    const char *p = colon + 1;
    if (*p < '1' || *p > '9') {
        return -1;
    }
    long port = 0;
    for (; *p != '\0'; p++) {
        if (*p < '0' || *p > '9' || (port = port * 10 + (*p - '0')) > 65535) {
            return -1;
        }
    }
    if (port < 1) {
        return -1;
    }
    memset(addr, 0, sizeof *addr);
    addr->sin_family = AF_INET;
    addr->sin_port = htons((uint16_t)port);
    return inet_pton(AF_INET, host, &addr->sin_addr) == 1 ? 0 : -1;
}

/* The credential: base64 characters only, one line, read from the protected runtime entry. */
static int read_token(char *tok, size_t cap) {
    int fd = open(EGRESS_AUTH_PATH, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    char raw[MAX_TOKEN + 2];
    ssize_t n = read(fd, raw, sizeof raw);
    close(fd);
    if (n < 1 || (size_t)n > MAX_TOKEN + 1) {
        return -1;
    }
    size_t len = (size_t)n;
    if (raw[len - 1] == '\n') {
        len--;
    }
    if (len < 1 || len >= cap) {
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        char c = raw[i];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                 || c == '+' || c == '/' || c == '=';
        if (!ok) {
            return -1;
        }
        tok[i] = c;
    }
    tok[len] = '\0';
    return 0;
}

/* Send req, read the response, emit one line. `via_proxy`: a response the proxy itself generated
 * (it marks its refusals with X-CS-Egress-Error) is the proxy saying no, not the target answering. */
static int exchange(int s, const char *req, size_t rl, const char *url, long started,
                    int via_proxy) {
    if (write(s, req, rl) != (ssize_t)rl) {
        close(s);
        return fail(url, "io_error");
    }
    static char buf[MAX_READ + 1];
    size_t got = 0;
    for (;;) {
        ssize_t r = read(s, buf + got, MAX_READ - got);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(s);
            return fail(url, (errno == EAGAIN || errno == EWOULDBLOCK) ? "timeout" : "io_error");
        }
        if (r == 0) {
            break;
        }
        got += (size_t)r;
        if (got >= MAX_READ) {
            break;
        }
    }
    close(s);
    buf[got] = '\0';
    int status = 0;
    if (got < 12 || strncmp(buf, "HTTP/1.", 7) != 0 || (buf[7] != '0' && buf[7] != '1')
        || buf[8] != ' ' || sscanf(buf + 9, "%3d", &status) != 1 || status < 100 || status > 599) {
        return fail(url, "bad_response");
    }
    char server[160] = "";
    int proxy_refused = 0;
    char *hdr_end = strstr(buf, "\r\n\r\n");
    char *line = strstr(buf, "\r\n");
    while (line != NULL && (hdr_end == NULL || line < hdr_end)) {
        line += 2;
        if (via_proxy && strncasecmp(line, "x-cs-egress-error:", 18) == 0) {
            proxy_refused = 1;
        }
        if (server[0] == '\0' && strncasecmp(line, "server:", 7) == 0) {
            const char *v = line + 7;
            while (*v == ' ') {
                v++;
            }
            const char *eol = strstr(v, "\r\n");
            char tmp[128];
            size_t n = eol != NULL ? (size_t)(eol - v) : strlen(v);
            n = n < sizeof tmp - 1 ? n : sizeof tmp - 1;
            memcpy(tmp, v, n);
            tmp[n] = '\0';
            put_clean(server, sizeof server, tmp, 100);
        }
        line = strstr(line, "\r\n");
    }
    if (proxy_refused) {
        return fail(url, "connect_failed");
    }
    char out[1024] = "{\"schema\":\"cs-http-probe/1\",\"url\":\"";
    put_clean(out, sizeof out, url, 256);
    size_t n = strlen(out);
    snprintf(out + n, sizeof out - n,
             "\",\"status\":%d,\"bytes\":%zu,\"server\":\"%s\",\"elapsed_ms\":%ld}\n",
             status, got, server, now_ms() - started);
    return emit(out);
}

static void set_timeouts(int s) {
    struct timeval tv = {IO_TIMEOUT_S, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

static const char *connect_error(void) {
    return (errno == EINPROGRESS || errno == EAGAIN || errno == ETIMEDOUT) ? "timeout"
                                                                         : "connect_failed";
}

int main(int argc, char **argv) {
    int egress = argc == 3 && strcmp(argv[1], "--egress") == 0;
    if (argc != 2 && !egress) {
        return 64;
    }
    const char *url = argv[argc - 1];
    alarm(TOTAL_TIMEOUT_S); /* backstop only; the socket timeouts normally fire first */
    struct sockaddr_in addr;
    if (parse_target(url, &addr) != 0) {
        return fail(url, "invalid_target");
    }
    long started = now_ms();
    char host[16], req[512];
    inet_ntop(AF_INET, &addr.sin_addr, host, sizeof host);
    unsigned port = (unsigned)ntohs(addr.sin_port);
    int rl, s;
    if (egress) {
        char tok[MAX_TOKEN + 1];
        if (read_token(tok, sizeof tok) != 0) {
            return fail(url, "io_error");
        }
        struct sockaddr_un ua;
        memset(&ua, 0, sizeof ua);
        ua.sun_family = AF_UNIX;
        if (strlen(EGRESS_SOCK_PATH) >= sizeof ua.sun_path) {
            return fail(url, "io_error");
        }
        strcpy(ua.sun_path, EGRESS_SOCK_PATH);
        s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (s < 0) {
            return fail(url, "io_error");
        }
        set_timeouts(s);
        if (connect(s, (struct sockaddr *)&ua, sizeof ua) != 0) {
            close(s);
            return fail(url, connect_error());
        }
        rl = snprintf(req, sizeof req,
                      "GET http://%s:%u/ HTTP/1.0\r\nHost: %s:%u\r\n"
                      "Proxy-Authorization: Basic %s\r\nUser-Agent: cs-http-probe/1\r\n"
                      "Connection: close\r\n\r\n", host, port, host, port, tok);
    } else {
        s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (s < 0) {
            return fail(url, "io_error");
        }
        set_timeouts(s);
        if (connect(s, (struct sockaddr *)&addr, sizeof addr) != 0) {
            close(s);
            return fail(url, connect_error());
        }
        rl = snprintf(req, sizeof req,
                      "GET / HTTP/1.0\r\nHost: %s:%u\r\nUser-Agent: cs-http-probe/1\r\n"
                      "Connection: close\r\n\r\n", host, port);
    }
    if (rl <= 0 || (size_t)rl >= sizeof req) {
        close(s);
        return fail(url, "io_error");
    }
    return exchange(s, req, (size_t)rl, url, started, egress);
}
