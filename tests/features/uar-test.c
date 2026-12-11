/* Checks that the kernel has the fixes for CVE-2026-143204 and
 * CVE-2026-143466 (Linux 6.18.66 and 6.18.67): the socket transitions
 * they removed are refused. Runs every step, prints one line each, and
 * exits 0 only if all of them hold.
 *
 * 1. IPV6_ADDRFORM is gone ("ipv6: Remove IPV6_ADDRFORM"): on a connected
 *    IPv4-mapped TCP socket, where it used to succeed, setsockopt fails
 *    with ENOPROTOOPT (net/ipv6/ipv6_sockglue.c: do_ipv6_setsockopt's initial retv,
 *    then nf_setsockopt).
 * 2. connect() + connect(AF_UNSPEC) + listen(): listen() fails with
 *    EINVAL (net/ipv4/inet_hashtables.c, inet_hash()).
 * 3. listen() + shutdown() + connect(): connect() fails with EINVAL
 *    (net/ipv4/inet_hashtables.c, __inet_hash_connect()); both from "tcp:
 *    Do not allow buggy transitions between ehash and lhash2". */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef IPV6_ADDRFORM
#define IPV6_ADDRFORM 1
#endif

/* A TCP listener on 127.0.0.1 with a port of the kernel's choice, or -1. */
static int listener(struct sockaddr_in *addr) {
    socklen_t len = sizeof(*addr);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    memset(addr, 0, sizeof(*addr));
    addr->sin_family = AF_INET;
    addr->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)addr, sizeof(*addr)) < 0 || listen(fd, 8) < 0 ||
        getsockname(fd, (struct sockaddr *)addr, &len) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Prints the step's result; returns 0 if the call failed with want. */
static int expect_errno(const char *step, int ret, int err, int want) {
    if (ret == 0) {
        printf("%s: succeeded, expected %s\n", step, strerror(want));
        return 1;
    }
    printf("%s: %s\n", step, strerror(err));
    return err == want ? 0 : 1;
}

static int addrform(void) {
    struct sockaddr_in addr;
    struct sockaddr_in6 mapped;
    int value = AF_INET;
    int ret;
    int lfd = listener(&addr);
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (lfd < 0 || fd < 0) {
        printf("addrform: setup: %s\n", strerror(errno));
        if (lfd >= 0) {
            close(lfd);
        }
        if (fd >= 0) {
            close(fd);
        }
        return 1;
    }
    memset(&mapped, 0, sizeof(mapped));
    mapped.sin6_family = AF_INET6;
    mapped.sin6_port = addr.sin_port;
    inet_pton(AF_INET6, "::ffff:127.0.0.1", &mapped.sin6_addr);
    if (connect(fd, (struct sockaddr *)&mapped, sizeof(mapped)) < 0) {
        printf("addrform: connect: %s\n", strerror(errno));
        close(fd);
        close(lfd);
        return 1;
    }
    ret = setsockopt(fd, IPPROTO_IPV6, IPV6_ADDRFORM, &value, sizeof(value));
    ret = expect_errno("addrform", ret, errno, ENOPROTOOPT);
    close(fd);
    close(lfd);
    return ret;
}

static int disconnect_listen(void) {
    struct sockaddr_in addr;
    struct sockaddr unspec;
    int ret;
    int lfd = listener(&addr);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0 || fd < 0) {
        printf("disconnect_listen: setup: %s\n", strerror(errno));
        if (lfd >= 0) {
            close(lfd);
        }
        if (fd >= 0) {
            close(fd);
        }
        return 1;
    }
    memset(&unspec, 0, sizeof(unspec));
    unspec.sa_family = AF_UNSPEC;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        connect(fd, &unspec, sizeof(unspec)) < 0) {
        printf("disconnect_listen: connect: %s\n", strerror(errno));
        close(fd);
        close(lfd);
        return 1;
    }
    ret = listen(fd, 8);
    ret = expect_errno("disconnect_listen", ret, errno, EINVAL);
    close(fd);
    close(lfd);
    return ret;
}

static int shutdown_connect(void) {
    struct sockaddr_in addr;
    struct sockaddr_in own;
    int ret;
    int lfd = listener(&addr);
    int fd = listener(&own);
    if (lfd < 0 || fd < 0) {
        printf("shutdown_connect: setup: %s\n", strerror(errno));
        if (lfd >= 0) {
            close(lfd);
        }
        if (fd >= 0) {
            close(fd);
        }
        return 1;
    }
    if (shutdown(fd, SHUT_RDWR) < 0) {
        printf("shutdown_connect: shutdown: %s\n", strerror(errno));
        close(fd);
        close(lfd);
        return 1;
    }
    ret = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    ret = expect_errno("shutdown_connect", ret, errno, EINVAL);
    close(fd);
    close(lfd);
    return ret;
}

int main(void) {
    int failed = addrform();
    failed |= disconnect_listen();
    failed |= shutdown_connect();
    return failed;
}
