#ifndef VPN_SOCKET_GUARD_H
#define VPN_SOCKET_GUARD_H

#include <stdint.h>
#include <netinet/in.h>
#include <sys/socket.h>

#ifdef __cplusplus
extern "C" {
#endif

void vpn_native_socket_guard_set_enabled(int enabled);
int vpn_native_outbound_blocked(void);
int vpn_native_socket_guard_sce_net_connect(int socket, const struct sockaddr *address,
                                            uint32_t address_length);
int vpn_native_socket_guard_sce_net_bind(int socket, const struct sockaddr *address,
                                         uint32_t address_length);
ssize_t vpn_native_socket_guard_sce_net_sendto(int socket, const void *data, size_t length,
                                               int flags, const struct sockaddr *destination,
                                               uint32_t destination_length);
int vpn_native_socket_guard_sce_net_resolver_start_ntoa(
    int resolver, const char *hostname, struct in_addr *address, int timeout_us, int retries,
    int flags);

#ifdef VPN_SOCKET_GUARD_TEST
typedef int (*vpn_socket_guard_forward_fn)(int socket, const struct sockaddr *address,
                                           uint32_t address_length);
typedef ssize_t (*vpn_socket_guard_sendto_fn)(int socket, const void *data, size_t length,
                                             int flags, const struct sockaddr *destination,
                                             uint32_t destination_length);
typedef int (*vpn_socket_guard_resolver_fn)(int resolver, const char *hostname,
                                            struct in_addr *address, int timeout_us, int retries,
                                            int flags);
void vpn_socket_guard_set_forwarders(vpn_socket_guard_forward_fn connect_fn,
                                     vpn_socket_guard_forward_fn bind_fn,
                                     vpn_socket_guard_sendto_fn sendto_fn,
                                     vpn_socket_guard_resolver_fn resolver_fn);
#endif

#ifdef __cplusplus
}
#endif

#endif
