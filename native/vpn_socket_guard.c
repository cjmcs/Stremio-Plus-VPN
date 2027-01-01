/* Application-level network guard for VPN mode (defense in depth).
 *
 * The linker redirects the application's socket entry points here
 * (--wrap, see tools/build-native-entry.sh). While enabled, the only
 * permitted destinations are the fixed loopback IPC endpoints of the local
 * payload loader and WireGuard sidecar, plus UDP relay ports the sidecar
 * issued over its authenticated control channel. Binding and listening are
 * limited to 127.0.0.1, and platform name resolution is refused.
 *
 * This does not constrain code in separately loaded system modules, which
 * is why tools/audit-network-imports.py also rejects any network-originating
 * import that is not routed through this file. */
#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "vpn_socket_guard.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

static atomic_int vpn_guard_enabled = ATOMIC_VAR_INIT(0);
static atomic_uint_fast64_t vpn_guard_denied = ATOMIC_VAR_INIT(0);

struct vpn_guard_relay {
    uint16_t port;
    uint32_t references;
};
static struct vpn_guard_relay vpn_guard_relays[VPN_GUARD_MAX_RELAY_PORTS];
static atomic_flag vpn_guard_relay_lock = ATOMIC_FLAG_INIT;

#ifdef VPN_SOCKET_GUARD_TEST
static struct vpn_socket_guard_test_hooks vpn_hooks;

void vpn_socket_guard_set_test_hooks(const struct vpn_socket_guard_test_hooks *hooks)
{
    static const struct vpn_socket_guard_test_hooks none;
    vpn_hooks = hooks != NULL ? *hooks : none;
}

#define VPN_HOOK(name, ...) \
    (vpn_hooks.name != NULL ? vpn_hooks.name(__VA_ARGS__) : (errno = ENOSYS, -1))
#define REAL_CONNECT(s, a, l) VPN_HOOK(connect, s, a, (uint32_t)(l))
#define REAL_BIND(s, a, l) VPN_HOOK(bind, s, a, (uint32_t)(l))
#define REAL_SENDTO(s, d, n, f, a, l) VPN_HOOK(sendto, s, d, n, f, a, (uint32_t)(l))
#define REAL_SENDMSG(s, m, f) VPN_HOOK(sendmsg, s, m, f)
#define REAL_LISTEN(s, b) VPN_HOOK(listen, s, b)
#define REAL_ACCEPT(s, a, l) VPN_HOOK(accept, s, a, l)
#define REAL_RESOLVE(r, h, a, t, n, f) VPN_HOOK(resolver, r, h, a, t, n, f)
#define GUARD_GETSOCKNAME(s, a, l) VPN_HOOK(getsockname, s, a, l)
#define GUARD_GETPEERNAME(s, a, l) VPN_HOOK(getpeername, s, a, l)
#define REAL_SEND(s, d, n, f) VPN_HOOK(send, s, d, n, f)
#else
extern int __real_connect(int, const struct sockaddr *, socklen_t);
extern int __real__connect(int, const struct sockaddr *, socklen_t);
extern int __real_bind(int, const struct sockaddr *, socklen_t);
extern int __real__bind(int, const struct sockaddr *, socklen_t);
extern ssize_t __real_sendto(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
extern ssize_t __real__sendto(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
extern ssize_t __real_sendmsg(int, const struct msghdr *, int);
extern ssize_t __real__sendmsg(int, const struct msghdr *, int);
extern ssize_t __real_send(int, const void *, size_t, int);
extern int __real_listen(int, int);
extern int __real__listen(int, int);
extern int __real_accept(int, struct sockaddr *, socklen_t *);
extern int __real__accept(int, struct sockaddr *, socklen_t *);
extern int __real_sceNetConnect(int, const struct sockaddr *, uint32_t);
extern int __real_sceNetBind(int, const struct sockaddr *, uint32_t);
extern int __real_sceNetSendto(int, const void *, size_t, int, const struct sockaddr *, uint32_t);
extern int __real_sceNetSend(int, const void *, size_t, int);
extern int __real_sceNetListen(int, int);
extern int __real_sceNetAccept(int, struct sockaddr *, uint32_t *);
extern int __real_sceNetResolverStartNtoa(int, const char *, struct in_addr *, int, int, int);
#define GUARD_GETSOCKNAME(s, a, l) getsockname(s, a, l)
#define GUARD_GETPEERNAME(s, a, l) getpeername(s, a, l)
#endif
extern ssize_t __real_write(int, const void *, size_t);
extern ssize_t __real__write(int, const void *, size_t);
extern ssize_t __real_writev(int, const struct iovec *, int);
extern ssize_t __real__writev(int, const struct iovec *, int);
extern ssize_t __real_pwrite(int, const void *, size_t, off_t);
extern ssize_t __real_pwritev(int, const struct iovec *, int, off_t);

void vpn_native_socket_guard_set_enabled(int enabled)
{
    atomic_store_explicit(&vpn_guard_enabled, enabled != 0, memory_order_release);
}

int vpn_native_outbound_blocked(void)
{
    return atomic_load_explicit(&vpn_guard_enabled, memory_order_acquire) ? 1 : 0;
}

uint64_t vpn_native_socket_guard_denials(void)
{
    return (uint64_t)atomic_load_explicit(&vpn_guard_denied, memory_order_relaxed);
}

static void relay_lock(void)
{
    while (atomic_flag_test_and_set_explicit(&vpn_guard_relay_lock, memory_order_acquire)) {
    }
}

static void relay_unlock(void)
{
    atomic_flag_clear_explicit(&vpn_guard_relay_lock, memory_order_release);
}

int vpn_native_socket_guard_allow_relay_port(uint16_t port)
{
    int result = -1;
    if (port == 0)
        return -1;
    relay_lock();
    for (size_t i = 0; i < VPN_GUARD_MAX_RELAY_PORTS; ++i) {
        if (vpn_guard_relays[i].references != 0 && vpn_guard_relays[i].port == port) {
            ++vpn_guard_relays[i].references;
            result = 0;
            break;
        }
    }
    for (size_t i = 0; result != 0 && i < VPN_GUARD_MAX_RELAY_PORTS; ++i) {
        if (vpn_guard_relays[i].references == 0) {
            vpn_guard_relays[i].port = port;
            vpn_guard_relays[i].references = 1;
            result = 0;
        }
    }
    relay_unlock();
    return result;
}

void vpn_native_socket_guard_release_relay_port(uint16_t port)
{
    relay_lock();
    for (size_t i = 0; i < VPN_GUARD_MAX_RELAY_PORTS; ++i) {
        if (vpn_guard_relays[i].references != 0 && vpn_guard_relays[i].port == port) {
            if (--vpn_guard_relays[i].references == 0)
                vpn_guard_relays[i].port = 0;
            break;
        }
    }
    relay_unlock();
}

static int relay_port_allowed(uint16_t port)
{
    int allowed = 0;
    relay_lock();
    for (size_t i = 0; i < VPN_GUARD_MAX_RELAY_PORTS && !allowed; ++i)
        allowed = vpn_guard_relays[i].references != 0 && vpn_guard_relays[i].port == port;
    relay_unlock();
    return allowed;
}

static int guard_active(void)
{
    return vpn_native_outbound_blocked();
}

static int deny(void)
{
    atomic_fetch_add_explicit(&vpn_guard_denied, 1, memory_order_relaxed);
    errno = ECONNREFUSED;
    return -1;
}

static int is_ipc_host(const struct sockaddr_in *address)
{
    return address->sin_addr.s_addr == htonl(INADDR_LOOPBACK);
}

/* A destination the application may send to while the guard is enabled. */
static int destination_allowed(const struct sockaddr *address, uint32_t length)
{
    if (address == NULL || length < offsetof(struct sockaddr, sa_family) + sizeof(address->sa_family))
        return 0;
    if (address->sa_family == AF_UNIX)
        return 1;
    if (address->sa_family == AF_INET && length >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *ipv4 = (const struct sockaddr_in *)address;
        const uint16_t port = ntohs(ipv4->sin_port);
        if (!is_ipc_host(ipv4))
            return 0;
        return port == VPN_GUARD_PORT_PAYLOAD_LOADER || port == VPN_GUARD_PORT_SIDECAR_SOCKS ||
               port == VPN_GUARD_PORT_SIDECAR_API || relay_port_allowed(port);
    }
    return 0;
}

/* A local address the application may bind or listen on. */
static int local_address_allowed(const struct sockaddr *address, uint32_t length)
{
    if (address == NULL || length < offsetof(struct sockaddr, sa_family) + sizeof(address->sa_family))
        return 0;
    if (address->sa_family == AF_UNIX)
        return 1;
    return address->sa_family == AF_INET && length >= sizeof(struct sockaddr_in) &&
           is_ipc_host((const struct sockaddr_in *)address);
}

static int socket_local_allowed(int socket)
{
    struct sockaddr_storage local;
    socklen_t length = sizeof(local);
    if (GUARD_GETSOCKNAME(socket, (struct sockaddr *)&local, &length) != 0)
        return 0;
    return local_address_allowed((const struct sockaddr *)&local, (uint32_t)length);
}

/* Destination-less writes use the peer, and streams may ignore an explicit
 * address. Unconnected sockets are allowed only for an addressed send. */
static int connected_peer_allowed(int socket, int allow_unconnected)
{
    struct sockaddr_storage peer;
    socklen_t length = sizeof(peer);
    if (GUARD_GETPEERNAME(socket, (struct sockaddr *)&peer, &length) != 0)
        return allow_unconnected && errno == ENOTCONN;
    return destination_allowed((const struct sockaddr *)&peer, (uint32_t)length);
}

static int check_descriptor_write(int descriptor)
{
    if (!guard_active())
        return 0;
    const int saved_errno = errno;
    struct stat status;
    /* Query the live descriptor rather than tracking fd numbers: a descriptor
     * may have been inherited, duplicated or reused for a different file. */
    if (fstat(descriptor, &status) != 0)
        return -1;
    if (S_ISSOCK(status.st_mode) && !connected_peer_allowed(descriptor, 0))
        return deny();
    errno = saved_errno;
    return 0;
}

static int guard_connect(int socket, const struct sockaddr *address, uint32_t length)
{
    (void)socket;
    return !guard_active() || destination_allowed(address, length);
}

static int guard_bind(int socket, const struct sockaddr *address, uint32_t length)
{
    (void)socket;
    return !guard_active() || local_address_allowed(address, length);
}

static int guard_sendto(int socket, const struct sockaddr *destination, uint32_t length)
{
    if (!guard_active())
        return 1;
    if (destination == NULL && length != 0)
        return 0;
    /* A connected stream can ignore the supplied address and use its peer. */
    return connected_peer_allowed(socket, destination != NULL) &&
           (destination == NULL || destination_allowed(destination, length));
}

static int guard_sendmsg(int socket, const struct msghdr *message)
{
    if (!guard_active())
        return 1;
    if (message == NULL)
        return 0;
    const uint32_t length = message->msg_name != NULL ? message->msg_namelen : 0;
    return guard_sendto(socket, (const struct sockaddr *)message->msg_name, length);
}

static int guard_local_socket(int socket)
{
    return !guard_active() || socket_local_allowed(socket);
}

/* ---- POSIX entry points ------------------------------------------------ */

int __wrap_connect(int socket, const struct sockaddr *address, socklen_t length)
{
    if (!guard_connect(socket, address, (uint32_t)length))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return REAL_CONNECT(socket, address, length);
#else
    return __real_connect(socket, address, length);
#endif
}

int __wrap__connect(int socket, const struct sockaddr *address, socklen_t length)
{
    if (!guard_connect(socket, address, (uint32_t)length))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return REAL_CONNECT(socket, address, length);
#else
    return __real__connect(socket, address, length);
#endif
}

int __wrap_bind(int socket, const struct sockaddr *address, socklen_t length)
{
    if (!guard_bind(socket, address, (uint32_t)length))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return REAL_BIND(socket, address, length);
#else
    return __real_bind(socket, address, length);
#endif
}

int __wrap__bind(int socket, const struct sockaddr *address, socklen_t length)
{
    if (!guard_bind(socket, address, (uint32_t)length))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return REAL_BIND(socket, address, length);
#else
    return __real__bind(socket, address, length);
#endif
}

ssize_t __wrap_sendto(int socket, const void *data, size_t size, int flags,
                      const struct sockaddr *destination, socklen_t length)
{
    if (!guard_sendto(socket, destination, (uint32_t)length))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return REAL_SENDTO(socket, data, size, flags, destination, length);
#else
    return __real_sendto(socket, data, size, flags, destination, length);
#endif
}

ssize_t __wrap__sendto(int socket, const void *data, size_t size, int flags,
                       const struct sockaddr *destination, socklen_t length)
{
    if (!guard_sendto(socket, destination, (uint32_t)length))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return REAL_SENDTO(socket, data, size, flags, destination, length);
#else
    return __real__sendto(socket, data, size, flags, destination, length);
#endif
}

ssize_t __wrap_sendmsg(int socket, const struct msghdr *message, int flags)
{
    if (!guard_sendmsg(socket, message))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return REAL_SENDMSG(socket, message, flags);
#else
    return __real_sendmsg(socket, message, flags);
#endif
}

ssize_t __wrap__sendmsg(int socket, const struct msghdr *message, int flags)
{
    if (!guard_sendmsg(socket, message))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return REAL_SENDMSG(socket, message, flags);
#else
    return __real__sendmsg(socket, message, flags);
#endif
}

ssize_t __wrap_send(int socket, const void *data, size_t size, int flags)
{
    if (guard_active() && !connected_peer_allowed(socket, 0))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return REAL_SEND(socket, data, size, flags);
#else
    return __real_send(socket, data, size, flags);
#endif
}

ssize_t __wrap_write(int descriptor, const void *data, size_t size)
{
    if (check_descriptor_write(descriptor) != 0)
        return -1;
    return __real_write(descriptor, data, size);
}

ssize_t __wrap__write(int descriptor, const void *data, size_t size)
{
    if (check_descriptor_write(descriptor) != 0)
        return -1;
    return __real__write(descriptor, data, size);
}

ssize_t __wrap_writev(int descriptor, const struct iovec *iov, int count)
{
    if (check_descriptor_write(descriptor) != 0)
        return -1;
    return __real_writev(descriptor, iov, count);
}

ssize_t __wrap__writev(int descriptor, const struct iovec *iov, int count)
{
    if (check_descriptor_write(descriptor) != 0)
        return -1;
    return __real__writev(descriptor, iov, count);
}

ssize_t __wrap_pwrite(int descriptor, const void *data, size_t size, off_t offset)
{
    if (check_descriptor_write(descriptor) != 0)
        return -1;
    return __real_pwrite(descriptor, data, size, offset);
}

ssize_t __wrap_pwritev(int descriptor, const struct iovec *iov, int count, off_t offset)
{
    if (check_descriptor_write(descriptor) != 0)
        return -1;
    return __real_pwritev(descriptor, iov, count, offset);
}

int __wrap_listen(int socket, int backlog)
{
    if (!guard_local_socket(socket))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return REAL_LISTEN(socket, backlog);
#else
    return __real_listen(socket, backlog);
#endif
}

int __wrap__listen(int socket, int backlog)
{
    if (!guard_local_socket(socket))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return REAL_LISTEN(socket, backlog);
#else
    return __real__listen(socket, backlog);
#endif
}

int __wrap_accept(int socket, struct sockaddr *address, socklen_t *length)
{
    if (!guard_local_socket(socket))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return REAL_ACCEPT(socket, address, length);
#else
    return __real_accept(socket, address, length);
#endif
}

int __wrap__accept(int socket, struct sockaddr *address, socklen_t *length)
{
    if (!guard_local_socket(socket))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return REAL_ACCEPT(socket, address, length);
#else
    return __real__accept(socket, address, length);
#endif
}

/* ---- Sony libSceNet entry points --------------------------------------- */

int __wrap_sceNetConnect(int socket, const struct sockaddr *address, uint32_t length)
{
    if (!guard_connect(socket, address, length))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return REAL_CONNECT(socket, address, length);
#else
    return __real_sceNetConnect(socket, address, length);
#endif
}

int __wrap_sceNetBind(int socket, const struct sockaddr *address, uint32_t length)
{
    if (!guard_bind(socket, address, length))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return REAL_BIND(socket, address, length);
#else
    return __real_sceNetBind(socket, address, length);
#endif
}

int __wrap_sceNetSendto(int socket, const void *data, size_t size, int flags,
                        const struct sockaddr *destination, uint32_t length)
{
    if (!guard_sendto(socket, destination, length))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return (int)REAL_SENDTO(socket, data, size, flags, destination, length);
#else
    return __real_sceNetSendto(socket, data, size, flags, destination, length);
#endif
}

int __wrap_sceNetSend(int socket, const void *data, size_t size, int flags)
{
    if (guard_active() && !connected_peer_allowed(socket, 0))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return (int)REAL_SEND(socket, data, size, flags);
#else
    return __real_sceNetSend(socket, data, size, flags);
#endif
}

int __wrap_sceNetListen(int socket, int backlog)
{
    if (!guard_local_socket(socket))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return REAL_LISTEN(socket, backlog);
#else
    return __real_sceNetListen(socket, backlog);
#endif
}

int __wrap_sceNetAccept(int socket, struct sockaddr *address, uint32_t *length)
{
    if (!guard_local_socket(socket))
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return REAL_ACCEPT(socket, address, (socklen_t *)length);
#else
    return __real_sceNetAccept(socket, address, length);
#endif
}

int __wrap_sceNetResolverStartNtoa(int resolver, const char *hostname, struct in_addr *address,
                                   int timeout_us, int retries, int flags)
{
    if (guard_active())
        return deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return REAL_RESOLVE(resolver, hostname, address, timeout_us, retries, flags);
#else
    return __real_sceNetResolverStartNtoa(resolver, hostname, address, timeout_us, retries,
                                          flags);
#endif
}

/* ---- Direct callers that must not depend on symbol wrapping ------------- */

int vpn_native_socket_guard_sce_net_connect(int socket, const struct sockaddr *address,
                                            uint32_t address_length)
{
    return __wrap_sceNetConnect(socket, address, address_length);
}

int vpn_native_socket_guard_sce_net_bind(int socket, const struct sockaddr *address,
                                         uint32_t address_length)
{
    return __wrap_sceNetBind(socket, address, address_length);
}

ssize_t vpn_native_socket_guard_sce_net_sendto(int socket, const void *data, size_t length,
                                               int flags, const struct sockaddr *destination,
                                               uint32_t destination_length)
{
    return __wrap_sceNetSendto(socket, data, length, flags, destination, destination_length);
}

int vpn_native_socket_guard_sce_net_resolver_start_ntoa(
    int resolver, const char *hostname, struct in_addr *address, int timeout_us, int retries,
    int flags)
{
    return __wrap_sceNetResolverStartNtoa(resolver, hostname, address, timeout_us, retries,
                                          flags);
}
