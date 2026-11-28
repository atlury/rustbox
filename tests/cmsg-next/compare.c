/* SPDX-License-Identifier: LGPL-2.1-or-later */
#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct cmsghdr *rustbox_next(struct msghdr *, struct cmsghdr *);

static unsigned compare_lengths(void) {
    union { struct cmsghdr align; unsigned char bytes[128]; } buffer;
    struct msghdr msg = { .msg_control = buffer.bytes };
    unsigned checks = 0;
    for (size_t start = 0; start + sizeof(struct cmsghdr) <= sizeof(buffer.bytes); start += sizeof(size_t)) {
        struct cmsghdr *current = (void *)(buffer.bytes + start);
        for (size_t cap = start + sizeof(*current); cap <= sizeof(buffer.bytes); ++cap) {
            msg.msg_controllen = cap;
            for (size_t i = 0; i <= sizeof(buffer.bytes) + 16; ++i) {
                current->cmsg_len = i > sizeof(buffer.bytes) ? SIZE_MAX - (i - sizeof(buffer.bytes) - 1) : i;
                assert(rustbox_next(&msg, current) == CMSG_NXTHDR(&msg, current));
                ++checks;
            }
        }
    }
    return checks;
}

static unsigned compare_received(void) {
    int sockets[2], enabled = 1;
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sockets) == 0);
    assert(setsockopt(sockets[1], SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)) == 0);
    union { struct cmsghdr align; unsigned char bytes[CMSG_SPACE(sizeof(int)) + CMSG_SPACE(sizeof(struct ucred))]; } buffer = {0};
    char byte = 'x';
    struct iovec v = { .iov_base = &byte, .iov_len = 1 };
    struct msghdr msg = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = buffer.bytes,
                          .msg_controllen = CMSG_SPACE(sizeof(int)) };
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &sockets[0], sizeof(int));
    assert(sendmsg(sockets[0], &msg, 0) == 1);
    memset(&buffer, 0, sizeof(buffer));
    msg.msg_controllen = sizeof(buffer.bytes);
    assert(recvmsg(sockets[1], &msg, 0) == 1 && !(msg.msg_flags & MSG_CTRUNC));
    unsigned checks = 0, rights = 0, creds = 0;
    for (c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
        assert(rustbox_next(&msg, c) == CMSG_NXTHDR(&msg, c));
        ++checks;
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
            int fd;
            memcpy(&fd, CMSG_DATA(c), sizeof(fd));
            assert(close(fd) == 0);
            ++rights;
        }
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS) ++creds;
    }
    assert(rights == 1 && creds == 1);
    assert(close(sockets[0]) == 0 && close(sockets[1]) == 0);
    return checks;
}

int main(void) {
    printf("%u %u\n", compare_lengths(), compare_received());
    return 0;
}
