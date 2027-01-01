#define _GNU_SOURCE
#include "vpn_socket_guard.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

extern ssize_t _write(int, const void *, size_t);
extern ssize_t _writev(int, const struct iovec *, int);

static char byte = 'x';
static const struct iovec chunk = {&byte, 1};

#define DENIED(expr) do { \
    errno = 0; \
    assert((expr) == -1 && errno == ECONNREFUSED); \
} while (0)

static int bound_socket(int type, struct sockaddr_in *address)
{
    const int fd = socket(AF_INET, type, 0);
    assert(fd >= 0);
    assert(bind(fd, (const struct sockaddr *)address, sizeof(*address)) == 0);
    socklen_t length = sizeof(*address);
    assert(getsockname(fd, (struct sockaddr *)address, &length) == 0);
    return fd;
}

static void check_empty(int fd)
{
    char value;
    assert(recv(fd, &value, 1, MSG_DONTWAIT) == -1);
    assert(errno == EAGAIN || errno == EWOULDBLOCK);
}

static void read_byte(int fd)
{
    char value = '\0';
    assert(read(fd, &value, 1) == 1 && value == byte);
}

int main(void)
{
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    const int listener = bound_socket(SOCK_STREAM, &address);
    assert(listen(listener, 1) == 0);
    assert(ntohs(address.sin_port) != VPN_GUARD_PORT_PAYLOAD_LOADER &&
           ntohs(address.sin_port) != VPN_GUARD_PORT_SIDECAR_SOCKS &&
           ntohs(address.sin_port) != VPN_GUARD_PORT_SIDECAR_API);
    const int stream = socket(AF_INET, SOCK_STREAM, 0);
    assert(stream >= 0 && connect(stream, (const struct sockaddr *)&address, sizeof(address)) == 0);
    const int peer = accept(listener, NULL, NULL);
    const int duplicate = dup(stream);
    assert(peer >= 0 && duplicate >= 0);
    assert(write(stream, &byte, 1) == 1 && writev(duplicate, &chunk, 1) == 1);
    read_byte(peer);
    read_byte(peer);

    address.sin_port = 0;
    const int receiver = bound_socket(SOCK_DGRAM, &address);
    const int relay = socket(AF_INET, SOCK_DGRAM, 0);
    assert(relay >= 0 && connect(relay, (const struct sockaddr *)&address, sizeof(address)) == 0);

    const pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        vpn_native_socket_guard_set_enabled(1);
        const uint64_t before = vpn_native_socket_guard_denials();
        DENIED(write(stream, &byte, 1));
        DENIED(_write(duplicate, &byte, 1));
        DENIED(writev(duplicate, &chunk, 1));
        DENIED(_writev(stream, &chunk, 1));
        DENIED(pwrite(duplicate, &byte, 1, 0));
        DENIED(pwritev(stream, &chunk, 1, 0));
        DENIED(write(relay, &byte, 1));
        struct sockaddr_in ipc = address;
        ipc.sin_port = htons(VPN_GUARD_PORT_SIDECAR_SOCKS);
        DENIED(sendto(stream, &byte, 1, 0, (const struct sockaddr *)&ipc, sizeof(ipc)));
        assert(vpn_native_socket_guard_denials() == before + 8);

        const int fresh = socket(AF_INET, SOCK_DGRAM, 0);
        assert(fresh >= 0);
        DENIED(write(fresh, &byte, 1));
        assert(vpn_native_socket_guard_allow_relay_port(ntohs(address.sin_port)) == 0);
        assert(sendto(fresh, &byte, 1, 0, (const struct sockaddr *)&address, sizeof(address)) == 1);
        read_byte(receiver);
        assert(writev(relay, &chunk, 1) == 1);
        read_byte(receiver);
        vpn_native_socket_guard_release_relay_port(ntohs(address.sin_port));
        DENIED(write(relay, &byte, 1));
        check_empty(receiver);

        int fds[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        assert(dup2(fds[0], duplicate) == duplicate);
        assert(_writev(duplicate, &chunk, 1) == 1);
        read_byte(fds[1]);
        assert(close(fds[0]) == 0 && close(fds[1]) == 0);
        assert(pipe(fds) == 0 && write(fds[1], &byte, 1) == 1);
        read_byte(fds[0]);

        FILE *file = tmpfile();
        assert(file != NULL && dup2(fileno(file), duplicate) == duplicate);
        errno = EINTR;
        assert(writev(duplicate, &chunk, 1) == 1 && errno == EINTR);
        assert(pwrite(duplicate, &byte, 1, 1) == 1 && pwritev(duplicate, &chunk, 1, 2) == 1);
        assert(lseek(duplicate, 0, SEEK_SET) == 0);
        for (int i = 0; i < 3; ++i)
            read_byte(duplicate);
        assert(close(duplicate) == 0);
        assert(write(duplicate, &byte, 1) == -1 && errno == EBADF);
        _exit(0);
    }

    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    check_empty(peer);
    check_empty(receiver);
    puts("VPN guard blocked writes on inherited/duplicated TCP and UDP sockets; IPC and files still work");
    return 0;
}
