/* SPDX-License-Identifier: 0BSD */
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

void layout_values(size_t (*actual)[13]);
ssize_t send_from_b(int, const struct msghdr *);
ssize_t receive_from_c(int, struct msghdr *);

int main(void)
{
    const size_t expected[] = {
        sizeof(struct msghdr), _Alignof(struct msghdr),
        offsetof(struct msghdr, msg_name), offsetof(struct msghdr, msg_namelen),
        offsetof(struct msghdr, msg_iov), offsetof(struct msghdr, msg_iovlen),
        offsetof(struct msghdr, msg_control), offsetof(struct msghdr, msg_controllen),
        offsetof(struct msghdr, msg_flags), sizeof(struct iovec), _Alignof(struct iovec),
        offsetof(struct iovec, iov_base), offsetof(struct iovec, iov_len)
    };
    size_t actual[13];
    layout_values(&actual);
    assert(memcmp(actual, expected, sizeof(actual)) == 0);
    int fd[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, fd) == 0);
    unsigned char input[32], output[33];
    for (size_t i = 0; i < sizeof(input); ++i)
        input[i] = (unsigned char)(i * 53);
    unsigned cases = 0;
    for (size_t length = 0; length <= sizeof(input); ++length)
        for (size_t split = 0; split <= length; ++split) {
            struct iovec src[] = {{input, split}, {input + split, length - split}};
            struct msghdr send = {.msg_iov = src, .msg_iovlen = 2};
            assert(send_from_b(fd[0], &send) == (ssize_t)length);
            for (size_t i = 0; i < sizeof(output); ++i) output[i] = 0xd3;
            struct iovec dst[] = {{output, length - split}, {output + length - split, split}};
            struct msghdr recv = {.msg_iov = dst, .msg_iovlen = 2};
            assert(receive_from_c(fd[1], &recv) == (ssize_t)length);
            assert(!recv.msg_flags && !recv.msg_controllen && !recv.msg_namelen);
            assert(memcmp(input, output, length) == 0 && output[length] == 0xd3);
            ++cases;
        }
    assert(close(fd[0]) == 0 && close(fd[1]) == 0);
    printf("%u %zu\n", cases, sizeof(actual) / sizeof(actual[0]));
}
