/* An SNTP responder for tests/boot.sh's NTP case: answers 48-byte client
 * requests (mode 3) on ADDRESS:123 as the next hop's responder does, then
 * exits after COUNT answers (or with 1 after 50 s without them). It prints
 * one line per answer.
 *
 * The reply's bytes are those of the monorepo's responder,
 * crates/protocol/src/guest_info/time.rs (item 464): leap 0, the request's
 * version, mode 4, stratum 3, the request's poll, precision -20, root
 * delay 0, the reference ID 127.127.1.0, the request's transmit timestamp
 * as the origin, and the receive and transmit times from CLOCK_REALTIME.
 * Keep the two in step. The root dispersion is a fixed 1 ms here, and it
 * always answers as synchronized: it runs in the machine whose clock the
 * init keeps, so it cannot wait for that clock. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define PACKET 48
#define NTP_UNIX_OFFSET 2208988800ULL

static void timestamp(unsigned char *out) {
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    uint64_t seconds = ((uint64_t)now.tv_sec + NTP_UNIX_OFFSET) & 0xffffffffULL;
    uint64_t fraction = ((uint64_t)now.tv_nsec << 32) / 1000000000ULL;
    uint64_t value = (seconds << 32) | fraction;
    for (int i = 7; i >= 0; i--) {
        out[i] = value & 0xff;
        value >>= 8;
    }
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: ntp-responder ADDRESS COUNT\n");
        return 2;
    }
    int count = atoi(argv[2]);
    alarm(50);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons(123)};
    if (fd < 0 || inet_pton(AF_INET, argv[1], &address.sin_addr) != 1 ||
        bind(fd, (struct sockaddr *)&address, sizeof address) != 0) {
        perror("ntp-responder");
        return 1;
    }
    while (count > 0) {
        unsigned char request[PACKET + 1], reply[PACKET];
        struct sockaddr_in peer;
        socklen_t peer_length = sizeof peer;
        ssize_t length = recvfrom(fd, request, sizeof request, 0, (struct sockaddr *)&peer, &peer_length);
        if (length != PACKET || (request[0] & 7) != 3)
            continue;
        memset(reply, 0, sizeof reply);
        reply[0] = (request[0] & 0x38) | 4;
        reply[1] = 3;
        reply[2] = request[2];
        reply[3] = (unsigned char)-20;
        /* Root dispersion: 1 ms in 16.16 seconds. */
        reply[10] = 0x00;
        reply[11] = 0x41;
        reply[12] = 127;
        reply[13] = 127;
        reply[14] = 1;
        reply[15] = 0;
        timestamp(reply + 32);
        memcpy(reply + 16, reply + 32, 8);
        memcpy(reply + 24, request + 40, 8);
        timestamp(reply + 40);
        if (sendto(fd, reply, sizeof reply, 0, (struct sockaddr *)&peer, peer_length) == PACKET) {
            printf("NTP answered\n");
            fflush(stdout);
            count--;
        }
    }
    return 0;
}
