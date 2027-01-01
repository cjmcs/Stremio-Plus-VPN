#include <stddef.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <unistd.h>

#if !defined(__FreeBSD__)
#error "The PS5 payload SDK must provide the FreeBSD socket ABI"
#endif

_Static_assert(offsetof(struct sockaddr, sa_len) == 0, "PS5 sockaddr length byte");
_Static_assert(offsetof(struct sockaddr, sa_family) == 1, "PS5 sockaddr family byte");
_Static_assert(offsetof(struct sockaddr_in, sin_len) == 0, "PS5 IPv4 length byte");
_Static_assert(offsetof(struct sockaddr_in, sin_family) == 1, "PS5 IPv4 family byte");
_Static_assert(sizeof(struct sockaddr_in) == 16, "PS5 IPv4 address size");

extern int sceNetBind(int socket, const struct sockaddr *address, uint32_t address_length);
extern int sceNetConnect(int socket, const struct sockaddr *address, uint32_t address_length);
extern int sceNetSendto(int socket, const void *data, size_t length, int flags,
                        const struct sockaddr *destination, uint32_t destination_length);
extern int sceNetResolverStartNtoa(int resolver, const char *hostname, struct in_addr *address,
                                   int timeout_us, int retries, int flags);
extern int sceNetSend(int socket, const void *data, size_t length, int flags);
extern int sceNetListen(int socket, int backlog);
extern int sceNetAccept(int socket, struct sockaddr *address, uint32_t *length);
extern int _connect(int, const struct sockaddr *, socklen_t);
extern int _bind(int, const struct sockaddr *, socklen_t);
extern ssize_t _sendto(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
extern ssize_t _sendmsg(int, const struct msghdr *, int);
extern int _listen(int, int);
extern int _accept(int, struct sockaddr *, socklen_t *);
extern ssize_t _write(int, const void *, size_t);
extern ssize_t _writev(int, const struct iovec *, int);
extern void vpn_native_socket_guard_set_enabled(int enabled);
extern int vpn_native_outbound_blocked(void);

static int (*const posix_connect_ref)(int, const struct sockaddr *, socklen_t) = connect;
static int (*const posix_bind_ref)(int, const struct sockaddr *, socklen_t) = bind;
static ssize_t (*const posix_sendto_ref)(int, const void *, size_t, int,
                                         const struct sockaddr *, socklen_t) = sendto;
static int (*const sce_connect_ref)(int, const struct sockaddr *, uint32_t) = sceNetConnect;
static int (*const sce_bind_ref)(int, const struct sockaddr *, uint32_t) = sceNetBind;
static int (*const sce_sendto_ref)(int, const void *, size_t, int, const struct sockaddr *,
                                    uint32_t) = sceNetSendto;
static int (*const resolver_ref)(int, const char *, struct in_addr *, int, int, int) =
    sceNetResolverStartNtoa;

static const void *const wrapped_refs[] = {
    (const void *)sendmsg, (const void *)send, (const void *)listen, (const void *)accept,
    (const void *)sceNetSend, (const void *)sceNetListen, (const void *)sceNetAccept,
    (const void *)_connect, (const void *)_bind, (const void *)_sendto, (const void *)_sendmsg,
    (const void *)_listen, (const void *)_accept,
    (const void *)write, (const void *)_write, (const void *)writev, (const void *)_writev,
    (const void *)pwrite, (const void *)pwritev,
};

int main(void)
{
    struct sockaddr_in loopback = {0};
    loopback.sin_len = sizeof(loopback);
    loopback.sin_family = AF_INET;
    loopback.sin_port = htons(9021);
    loopback.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return sizeof(loopback) != 16 || ((const unsigned char *)&loopback)[0] != 16 ||
           ((const unsigned char *)&loopback)[1] != AF_INET || ntohs(loopback.sin_port) != 9021 ||
           loopback.sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
           posix_connect_ref == NULL || posix_bind_ref == NULL || posix_sendto_ref == NULL ||
           sce_connect_ref == NULL || sce_bind_ref == NULL || sce_sendto_ref == NULL ||
           resolver_ref == NULL || wrapped_refs[sizeof(wrapped_refs) / sizeof(*wrapped_refs) - 1] == NULL ||
           vpn_native_outbound_blocked() != 0;
}
