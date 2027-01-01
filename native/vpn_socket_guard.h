#ifndef VPN_SOCKET_GUARD_H
#define VPN_SOCKET_GUARD_H

#include <stdint.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Fixed loopback IPC endpoints. Nothing else on loopback is reachable while
 * the guard is enabled, except UDP relay ports issued by the sidecar. */
#define VPN_GUARD_PORT_PAYLOAD_LOADER 9021
#define VPN_GUARD_PORT_SIDECAR_SOCKS 9022
#define VPN_GUARD_PORT_SIDECAR_API 9023
#define VPN_GUARD_MAX_RELAY_PORTS 64

void vpn_native_socket_guard_set_enabled(int enabled);
int vpn_native_outbound_blocked(void);
/* Permits connect/sendto to 127.0.0.1:port; reference counted. Returns 0 on
 * success, -1 if the port is zero or the table is full. */
int vpn_native_socket_guard_allow_relay_port(uint16_t port);
void vpn_native_socket_guard_release_relay_port(uint16_t port);
/* Number of operations refused since start; never reset. */
uint64_t vpn_native_socket_guard_denials(void);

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
struct vpn_socket_guard_test_hooks {
    int (*connect)(int socket, const struct sockaddr *address, uint32_t address_length);
    int (*bind)(int socket, const struct sockaddr *address, uint32_t address_length);
    ssize_t (*sendto)(int socket, const void *data, size_t length, int flags,
                      const struct sockaddr *destination, uint32_t destination_length);
    ssize_t (*sendmsg)(int socket, const struct msghdr *message, int flags);
    ssize_t (*send)(int socket, const void *data, size_t length, int flags);
    int (*listen)(int socket, int backlog);
    int (*accept)(int socket, struct sockaddr *address, socklen_t *address_length);
    int (*getsockname)(int socket, struct sockaddr *address, socklen_t *address_length);
    int (*getpeername)(int socket, struct sockaddr *address, socklen_t *address_length);
    int (*resolver)(int resolver, const char *hostname, struct in_addr *address, int timeout_us,
                    int retries, int flags);
};
void vpn_socket_guard_set_test_hooks(const struct vpn_socket_guard_test_hooks *hooks);
#endif

#ifdef __cplusplus
}
#endif

#endif
