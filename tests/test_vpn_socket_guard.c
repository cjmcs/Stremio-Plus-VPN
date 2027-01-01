#include "vpn_socket_guard.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/un.h>

extern int sceNetConnect(int socket, const struct sockaddr *address, uint32_t address_length);
extern int sceNetBind(int socket, const struct sockaddr *address, uint32_t address_length);
extern int sceNetSendto(int socket, const void *data, size_t length, int flags,
                        const struct sockaddr *destination, uint32_t destination_length);
extern int sceNetSend(int socket, const void *data, size_t length, int flags);
extern int sceNetListen(int socket, int backlog);
extern int sceNetAccept(int socket, struct sockaddr *address, uint32_t *length);
extern int sceNetResolverStartNtoa(int resolver, const char *hostname, struct in_addr *address,
                                   int timeout_us, int retries, int flags);
extern int _connect(int socket, const struct sockaddr *address, socklen_t length);
extern int _bind(int socket, const struct sockaddr *address, socklen_t length);
extern ssize_t _sendto(int socket, const void *data, size_t length, int flags,
                       const struct sockaddr *destination, socklen_t destination_length);
extern ssize_t _sendmsg(int socket, const struct msghdr *message, int flags);
extern int _listen(int socket, int backlog);
extern int _accept(int socket, struct sockaddr *address, socklen_t *length);

static int calls;
static struct sockaddr_storage fake_local, fake_peer;
static socklen_t fake_local_length, fake_peer_length;
static int peer_errno;

static int forward_connect(int s, const struct sockaddr *a, uint32_t l) { (void)s; (void)a; (void)l; ++calls; return 17; }
static int forward_bind(int s, const struct sockaddr *a, uint32_t l) { (void)s; (void)a; (void)l; ++calls; return 23; }
static ssize_t forward_sendto(int s, const void *d, size_t n, int f, const struct sockaddr *a, uint32_t l)
{ (void)s; (void)d; (void)n; (void)f; (void)a; (void)l; ++calls; return 31; }
static ssize_t forward_sendmsg(int s, const struct msghdr *m, int f) { (void)s; (void)m; (void)f; ++calls; return 37; }
static ssize_t forward_send(int s, const void *d, size_t n, int f) { (void)s; (void)d; (void)n; (void)f; ++calls; return 41; }
static int forward_listen(int s, int b) { (void)s; (void)b; ++calls; return 0; }
static int forward_accept(int s, struct sockaddr *a, socklen_t *l) { (void)s; (void)a; (void)l; ++calls; return 9; }
static int forward_resolver(int r, const char *h, struct in_addr *a, int t, int n, int f)
{ (void)r; (void)h; (void)a; (void)t; (void)n; (void)f; ++calls; return 0; }

static int fake_sockname(int s, struct sockaddr *a, socklen_t *l)
{
    (void)s;
    if (fake_local_length == 0) { errno = EBADF; return -1; }
    memcpy(a, &fake_local, fake_local_length);
    *l = fake_local_length;
    return 0;
}

static int fake_peername(int s, struct sockaddr *a, socklen_t *l)
{
    (void)s;
    if (peer_errno) { errno = peer_errno; return -1; }
    memcpy(a, &fake_peer, fake_peer_length);
    *l = fake_peer_length;
    return 0;
}

static struct sockaddr_in v4(const char *ip, uint16_t port)
{
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    assert(inet_pton(AF_INET, ip, &address.sin_addr) == 1);
    return address;
}

#define SA(x) ((const struct sockaddr *)&(x))
#define ALLOWED(expr, expected) do { int before = calls; errno = 0; \
    assert((expr) == (expected)); assert(calls == before + 1); } while (0)
#define DENIED(expr) do { int before = calls; uint64_t d = vpn_native_socket_guard_denials(); \
    errno = 0; assert((expr) == -1); assert(errno == ECONNREFUSED); assert(calls == before); \
    assert(vpn_native_socket_guard_denials() == d + 1); } while (0)

static void set_local(const struct sockaddr_in *address)
{
    memset(&fake_local, 0, sizeof(fake_local));
    memcpy(&fake_local, address, sizeof(*address));
    fake_local_length = sizeof(*address);
}

static void set_peer(const struct sockaddr_in *address)
{
    memset(&fake_peer, 0, sizeof(fake_peer));
    memcpy(&fake_peer, address, sizeof(*address));
    fake_peer_length = sizeof(*address);
    peer_errno = 0;
}

int main(void)
{
    const struct vpn_socket_guard_test_hooks hooks = {
        forward_connect, forward_bind, forward_sendto, forward_sendmsg, forward_send,
        forward_listen, forward_accept, fake_sockname, fake_peername, forward_resolver,
    };
    vpn_socket_guard_set_test_hooks(&hooks);
    const struct sockaddr_in loader = v4("127.0.0.1", VPN_GUARD_PORT_PAYLOAD_LOADER);
    const struct sockaddr_in socks = v4("127.0.0.1", VPN_GUARD_PORT_SIDECAR_SOCKS);
    const struct sockaddr_in api = v4("127.0.0.1", VPN_GUARD_PORT_SIDECAR_API);
    const struct sockaddr_in other_loopback_port = v4("127.0.0.1", 11470);
    const struct sockaddr_in other_loopback_host = v4("127.0.0.2", VPN_GUARD_PORT_SIDECAR_SOCKS);
    const struct sockaddr_in lan = v4("192.168.1.10", 80);
    const struct sockaddr_in remote = v4("203.0.113.8", 443);
    const struct sockaddr_in wildcard = v4("0.0.0.0", 0);
    const struct sockaddr_in relay = v4("127.0.0.1", 40001);
    char byte = 'x';
    struct iovec part = {&byte, 1};
    struct msghdr message;
    memset(&message, 0, sizeof(message));
    message.msg_iov = &part;
    message.msg_iovlen = 1;

    /* VPN off: everything is forwarded unchanged. */
    assert(vpn_native_outbound_blocked() == 0);
    ALLOWED(connect(4, SA(remote), sizeof(remote)), 17);
    ALLOWED(bind(4, SA(wildcard), sizeof(wildcard)), 23);
    ALLOWED(sceNetResolverStartNtoa(1, "example.test", NULL, 100, 1, 0), 0);
    set_local(&wildcard);
    ALLOWED(listen(4, 1), 0);

    vpn_native_socket_guard_set_enabled(1);
    assert(vpn_native_outbound_blocked() == 1);

    /* Fixed IPC endpoints through every connect entry point. */
    ALLOWED(connect(4, SA(socks), sizeof(socks)), 17);
    ALLOWED(_connect(4, SA(api), sizeof(api)), 17);
    ALLOWED(sceNetConnect(4, SA(loader), sizeof(loader)), 17);
    ALLOWED(vpn_native_socket_guard_sce_net_connect(4, SA(loader), sizeof(loader)), 17);

    /* Remote, LAN and arbitrary loopback destinations are refused. */
    DENIED(connect(4, SA(remote), sizeof(remote)));
    DENIED(_connect(4, SA(lan), sizeof(lan)));
    DENIED(sceNetConnect(4, SA(remote), sizeof(remote)));
    DENIED(connect(4, SA(other_loopback_port), sizeof(other_loopback_port)));
    DENIED(connect(4, SA(other_loopback_host), sizeof(other_loopback_host)));
    DENIED(connect(4, SA(socks), sizeof(struct sockaddr) - 1));
    DENIED(connect(4, NULL, sizeof(socks)));

    /* IPv6 (including loopback) is never used in VPN mode. */
    struct sockaddr_in6 v6;
    memset(&v6, 0, sizeof(v6));
    v6.sin6_family = AF_INET6;
    v6.sin6_port = htons(VPN_GUARD_PORT_SIDECAR_SOCKS);
    v6.sin6_addr = in6addr_loopback;
    DENIED(connect(4, SA(v6), sizeof(v6)));
    DENIED(bind(4, SA(v6), sizeof(v6)));
    DENIED(sendto(4, &byte, 1, 0, SA(v6), sizeof(v6)));

    /* AF_UNIX has no network reach. */
    struct sockaddr_un local_ipc;
    memset(&local_ipc, 0, sizeof(local_ipc));
    local_ipc.sun_family = AF_UNIX;
    ALLOWED(connect(4, SA(local_ipc), sizeof(local_ipc)), 17);

    /* UDP relay ports exist only while the sidecar has issued them. */
    peer_errno = ENOTCONN;
    DENIED(sendto(4, &byte, 1, 0, SA(relay), sizeof(relay)));
    assert(vpn_native_socket_guard_allow_relay_port(40001) == 0);
    assert(vpn_native_socket_guard_allow_relay_port(40001) == 0);
    ALLOWED(connect(4, SA(relay), sizeof(relay)), 17);
    ALLOWED(_sendto(4, &byte, 1, 0, SA(relay), sizeof(relay)), 31);
    vpn_native_socket_guard_release_relay_port(40001);
    ALLOWED(sceNetSendto(4, &byte, 1, 0, SA(relay), sizeof(relay)), 31);
    vpn_native_socket_guard_release_relay_port(40001);
    DENIED(sendto(4, &byte, 1, 0, SA(relay), sizeof(relay)));
    assert(vpn_native_socket_guard_allow_relay_port(0) == -1);
    for (uint16_t i = 0; i < VPN_GUARD_MAX_RELAY_PORTS; ++i)
        assert(vpn_native_socket_guard_allow_relay_port((uint16_t)(50000 + i)) == 0);
    assert(vpn_native_socket_guard_allow_relay_port(60000) == -1);
    for (uint16_t i = 0; i < VPN_GUARD_MAX_RELAY_PORTS; ++i)
        vpn_native_socket_guard_release_relay_port((uint16_t)(50000 + i));

    /* Explicit-destination sends. */
    DENIED(sendto(4, &byte, 1, 0, SA(remote), sizeof(remote)));
    DENIED(_sendto(4, &byte, 1, 0, SA(remote), sizeof(remote)));
    DENIED(sceNetSendto(4, &byte, 1, 0, SA(remote), sizeof(remote)));
    DENIED(vpn_native_socket_guard_sce_net_sendto(4, &byte, 1, 0, SA(remote), sizeof(remote)));
    message.msg_name = (void *)&remote;
    message.msg_namelen = sizeof(remote);
    DENIED(sendmsg(4, &message, 0));
    DENIED(_sendmsg(4, &message, 0));
    DENIED(sendmsg(4, NULL, 0));

    /* Sends on an already-connected descriptor check its peer, so a socket
     * connected before the guard or by another route cannot carry traffic. */
    message.msg_name = NULL;
    message.msg_namelen = 0;
    set_peer(&remote);
    DENIED(send(4, &byte, 1, 0));
    DENIED(sceNetSend(4, &byte, 1, 0));
    DENIED(sendto(4, &byte, 1, 0, NULL, 0));
    DENIED(sendmsg(4, &message, 0));
    DENIED(sendto(4, &byte, 1, 0, SA(socks), sizeof(socks)));
    message.msg_name = (void *)&socks;
    message.msg_namelen = sizeof(socks);
    DENIED(sendmsg(4, &message, 0));
    message.msg_name = NULL;
    set_peer(&socks);
    ALLOWED(send(4, &byte, 1, 0), 41);
    ALLOWED(sceNetSend(4, &byte, 1, 0), 41);
    ALLOWED(sendto(4, &byte, 1, 0, NULL, 0), 31);
    ALLOWED(sendmsg(4, &message, 0), 37);
    peer_errno = ENOTCONN;
    DENIED(send(4, &byte, 1, 0));
    ALLOWED(sendto(4, &byte, 1, 0, SA(socks), sizeof(socks)), 31);
    peer_errno = EBADF;
    DENIED(send(4, &byte, 1, 0));

    /* Binding and listening only on 127.0.0.1. */
    ALLOWED(bind(4, SA(socks), sizeof(socks)), 23);
    ALLOWED(_bind(4, SA(relay), sizeof(relay)), 23);
    ALLOWED(sceNetBind(4, SA(api), sizeof(api)), 23);
    DENIED(bind(4, SA(wildcard), sizeof(wildcard)));
    DENIED(_bind(4, SA(remote), sizeof(remote)));
    DENIED(sceNetBind(4, SA(lan), sizeof(lan)));
    DENIED(bind(4, SA(other_loopback_host), sizeof(other_loopback_host)));
    set_local(&wildcard);
    DENIED(listen(4, 1));
    DENIED(_listen(4, 1));
    DENIED(sceNetListen(4, 1));
    DENIED(accept(4, NULL, NULL));
    DENIED(_accept(4, NULL, NULL));
    DENIED(sceNetAccept(4, NULL, NULL));
    set_local(&api);
    ALLOWED(listen(4, 1), 0);
    ALLOWED(sceNetListen(4, 1), 0);
    ALLOWED(accept(4, NULL, NULL), 9);
    ALLOWED(sceNetAccept(4, NULL, NULL), 9);
    fake_local_length = 0;
    DENIED(listen(4, 1));

    /* Platform name resolution never runs in VPN mode. */
    DENIED(sceNetResolverStartNtoa(1, "outside.example", NULL, 100, 1, 0));
    DENIED(vpn_native_socket_guard_sce_net_resolver_start_ntoa(1, "outside.example", NULL, 100, 1, 0));

    vpn_native_socket_guard_set_enabled(0);
    ALLOWED(connect(4, SA(remote), sizeof(remote)), 17);
    ALLOWED(bind(4, SA(wildcard), sizeof(wildcard)), 23);
    set_peer(&remote);
    ALLOWED(send(4, &byte, 1, 0), 41);

    puts("VPN socket guard tests passed");
    return 0;
}
