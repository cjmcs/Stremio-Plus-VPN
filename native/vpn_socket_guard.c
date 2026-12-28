#include "vpn_socket_guard.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdatomic.h>
#include <stdint.h>

static atomic_int vpn_guard_enabled = ATOMIC_VAR_INIT(0);

#ifdef VPN_SOCKET_GUARD_TEST
static vpn_socket_guard_forward_fn vpn_connect_forwarder;
static vpn_socket_guard_forward_fn vpn_bind_forwarder;
static vpn_socket_guard_sendto_fn vpn_sendto_forwarder;
static vpn_socket_guard_resolver_fn vpn_resolver_forwarder;
#endif

void vpn_native_socket_guard_set_enabled(int enabled)
{
    atomic_store_explicit(&vpn_guard_enabled, enabled != 0, memory_order_release);
}

int vpn_native_outbound_blocked(void)
{
    return atomic_load_explicit(&vpn_guard_enabled, memory_order_acquire) ? 1 : 0;
}

#ifdef VPN_SOCKET_GUARD_TEST
void vpn_socket_guard_set_forwarders(vpn_socket_guard_forward_fn connect_fn,
                                     vpn_socket_guard_forward_fn bind_fn,
                                     vpn_socket_guard_sendto_fn sendto_fn,
                                     vpn_socket_guard_resolver_fn resolver_fn)
{
    vpn_connect_forwarder = connect_fn;
    vpn_bind_forwarder = bind_fn;
    vpn_sendto_forwarder = sendto_fn;
    vpn_resolver_forwarder = resolver_fn;
}
#endif

static int vpn_guard_deny(void)
{
    errno = ECONNREFUSED;
    return -1;
}

static int vpn_guard_forward(int is_bind, int socket, const struct sockaddr *address,
                             uint32_t address_length)
{
#ifdef VPN_SOCKET_GUARD_TEST
    vpn_socket_guard_forward_fn forwarder = is_bind ? vpn_bind_forwarder : vpn_connect_forwarder;
    if (forwarder == NULL) {
        errno = ENOSYS;
        return -1;
    }
    return forwarder(socket, address, address_length);
#else
    extern int __real_bind(int socket, const struct sockaddr *address, socklen_t address_length);
    extern int __real_connect(int socket, const struct sockaddr *address,
                              socklen_t address_length);
    return is_bind ? __real_bind(socket, address, (socklen_t)address_length)
                   : __real_connect(socket, address, (socklen_t)address_length);
#endif
}

static ssize_t vpn_guard_forward_sendto(int socket, const void *data, size_t length, int flags,
                                        const struct sockaddr *destination,
                                        uint32_t destination_length)
{
#ifdef VPN_SOCKET_GUARD_TEST
    if (vpn_sendto_forwarder == NULL) {
        errno = ENOSYS;
        return -1;
    }
    return vpn_sendto_forwarder(socket, data, length, flags, destination, destination_length);
#else
    extern ssize_t __real_sendto(int socket, const void *data, size_t length, int flags,
                                 const struct sockaddr *destination, socklen_t destination_length);
    return __real_sendto(socket, data, length, flags, destination,
                         (socklen_t)destination_length);
#endif
}

static int vpn_guard_forward_resolver(int resolver, const char *hostname, struct in_addr *address,
                                      int timeout_us, int retries, int flags)
{
#ifdef VPN_SOCKET_GUARD_TEST
    if (vpn_resolver_forwarder == NULL) {
        errno = ENOSYS;
        return -1;
    }
    return vpn_resolver_forwarder(resolver, hostname, address, timeout_us, retries, flags);
#else
    extern int __real_sceNetResolverStartNtoa(int resolver, const char *hostname,
                                              struct in_addr *address, int timeout_us,
                                              int retries, int flags);
    return __real_sceNetResolverStartNtoa(resolver, hostname, address, timeout_us, retries, flags);
#endif
}

static int vpn_guard_ipv4_loopback(const struct sockaddr_in *address)
{
    return (ntohl(address->sin_addr.s_addr) >> 24) == 127;
}

static int vpn_guard_is_enabled(void)
{
    return vpn_native_outbound_blocked();
}

static int vpn_guard_address_is_loopback(const struct sockaddr *address, uint32_t length)
{
    if (address == NULL || length < sizeof(struct sockaddr))
        return 0;
    if (address->sa_family == AF_UNIX)
        return 1;
    if (address->sa_family == AF_INET) {
        const struct sockaddr_in *ipv4;
        if (length < sizeof(*ipv4))
            return 0;
        ipv4 = (const struct sockaddr_in *)address;
        return vpn_guard_ipv4_loopback(ipv4);
    }
#ifdef AF_INET6
    if (address->sa_family == AF_INET6) {
        const struct sockaddr_in6 *ipv6;
        if (length < sizeof(*ipv6))
            return 0;
        ipv6 = (const struct sockaddr_in6 *)address;
        return IN6_IS_ADDR_LOOPBACK(&ipv6->sin6_addr);
    }
#endif
    return 0;
}

static int vpn_guard_destination_allowed(const struct sockaddr *address, uint32_t length)
{
    if (address == NULL || length < sizeof(struct sockaddr))
        return 0;
    if (address->sa_family == AF_UNIX)
        return 1;
    if (address->sa_family == AF_INET) {
        if (length < sizeof(struct sockaddr_in))
            return 0;
        return vpn_guard_ipv4_loopback((const struct sockaddr_in *)address);
    }
#ifdef AF_INET6
    if (address->sa_family == AF_INET6) {
        if (length < sizeof(struct sockaddr_in6))
            return 0;
        return IN6_IS_ADDR_LOOPBACK(
            &((const struct sockaddr_in6 *)address)->sin6_addr);
    }
#endif
    return 0;
}

int vpn_native_socket_guard_sce_net_connect(int socket, const struct sockaddr *address,
                                            uint32_t address_length)
{
    extern int __wrap_sceNetConnect(int socket, const struct sockaddr *address,
                                    uint32_t address_length);
    return __wrap_sceNetConnect(socket, address, address_length);
}

int __wrap_connect(int socket, const struct sockaddr *address, socklen_t address_length)
{
    if (vpn_guard_is_enabled() &&
        !vpn_guard_destination_allowed(address, (uint32_t)address_length))
        return vpn_guard_deny();
    return vpn_guard_forward(0, socket, address, (uint32_t)address_length);
}

int __wrap_bind(int socket, const struct sockaddr *address, socklen_t address_length)
{
    if (vpn_guard_is_enabled() &&
        !vpn_guard_address_is_loopback(address, (uint32_t)address_length))
        return vpn_guard_deny();
    return vpn_guard_forward(1, socket, address, (uint32_t)address_length);
}

int vpn_native_socket_guard_sce_net_bind(int socket, const struct sockaddr *address,
                                         uint32_t address_length)
{
    extern int __wrap_sceNetBind(int socket, const struct sockaddr *address,
                                 uint32_t address_length);
    return __wrap_sceNetBind(socket, address, address_length);
}

int __wrap_sceNetBind(int socket, const struct sockaddr *address, uint32_t address_length)
{
    if (vpn_guard_is_enabled() &&
        !vpn_guard_address_is_loopback(address, address_length))
        return vpn_guard_deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return vpn_guard_forward(1, socket, address, address_length);
#else
    extern int __real_sceNetBind(int socket, const struct sockaddr *address,
                                 uint32_t address_length);
    return __real_sceNetBind(socket, address, address_length);
#endif
}

ssize_t vpn_native_socket_guard_sce_net_sendto(int socket, const void *data, size_t length,
                                               int flags, const struct sockaddr *destination,
                                               uint32_t destination_length)
{
    extern int __wrap_sceNetSendto(int socket, const void *data, size_t length, int flags,
                                   const struct sockaddr *destination,
                                   uint32_t destination_length);
    return __wrap_sceNetSendto(socket, data, length, flags, destination, destination_length);
}

ssize_t __wrap_sendto(int socket, const void *data, size_t length, int flags,
                      const struct sockaddr *destination, socklen_t destination_length)
{
    if (vpn_guard_is_enabled() &&
        !vpn_guard_destination_allowed(destination, destination_length))
        return vpn_guard_deny();
    return vpn_guard_forward_sendto(socket, data, length, flags, destination,
                                    (uint32_t)destination_length);
}

int __wrap_sceNetConnect(int socket, const struct sockaddr *address, uint32_t address_length)
{
    if (vpn_guard_is_enabled() &&
        !vpn_guard_destination_allowed(address, address_length))
        return vpn_guard_deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return vpn_guard_forward(0, socket, address, address_length);
#else
    extern int __real_sceNetConnect(int socket, const struct sockaddr *address,
                                    uint32_t address_length);
    return __real_sceNetConnect(socket, address, address_length);
#endif
}

int __wrap_sceNetSendto(int socket, const void *data, size_t length, int flags,
                        const struct sockaddr *destination, uint32_t destination_length)
{
    if (vpn_guard_is_enabled() &&
        !vpn_guard_destination_allowed(destination, destination_length))
        return vpn_guard_deny();
#ifdef VPN_SOCKET_GUARD_TEST
    if (vpn_sendto_forwarder == NULL) {
        errno = ENOSYS;
        return -1;
    }
    return (int)vpn_sendto_forwarder(socket, data, length, flags, destination,
                                     destination_length);
#else
    extern int __real_sceNetSendto(int socket, const void *data, size_t length, int flags,
                                   const struct sockaddr *destination,
                                   uint32_t destination_length);
    return __real_sceNetSendto(socket, data, length, flags, destination, destination_length);
#endif
}

int vpn_native_socket_guard_sce_net_resolver_start_ntoa(
    int resolver, const char *hostname, struct in_addr *address, int timeout_us, int retries,
    int flags)
{
    if (vpn_guard_is_enabled())
        return vpn_guard_deny();
#ifdef VPN_SOCKET_GUARD_TEST
    return vpn_guard_forward_resolver(resolver, hostname, address, timeout_us, retries, flags);
#else
    extern int __wrap_sceNetResolverStartNtoa(int resolver, const char *hostname,
                                              struct in_addr *address, int timeout_us,
                                              int retries, int flags);
    return __wrap_sceNetResolverStartNtoa(resolver, hostname, address, timeout_us, retries,
                                          flags);
#endif
}

int __wrap_sceNetResolverStartNtoa(int resolver, const char *hostname, struct in_addr *address,
                                   int timeout_us, int retries, int flags)
{
    if (vpn_guard_is_enabled())
        return vpn_guard_deny();
    return vpn_guard_forward_resolver(resolver, hostname, address, timeout_us, retries, flags);
}
