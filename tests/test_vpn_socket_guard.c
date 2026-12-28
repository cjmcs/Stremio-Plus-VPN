#include "vpn_socket_guard.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>

extern int sceNetConnect(int socket, const struct sockaddr *address, uint32_t address_length);
extern int sceNetBind(int socket, const struct sockaddr *address, uint32_t address_length);
extern int sceNetSendto(int socket, const void *data, size_t length, int flags,
                        const struct sockaddr *destination, uint32_t destination_length);
extern int sceNetResolverStartNtoa(int resolver, const char *hostname, struct in_addr *address,
                                   int timeout_us, int retries, int flags);

static int connect_calls;
static int bind_calls;
static int sendto_calls;
static int resolver_calls;
static int fail_forward;

static int forward_connect(int socket, const struct sockaddr *address, uint32_t length)
{
    (void)socket;
    (void)address;
    (void)length;
    ++connect_calls;
    if (fail_forward) {
        errno = EIO;
        return -1;
    }
    return 17;
}

static ssize_t forward_sendto(int socket, const void *data, size_t length, int flags,
                              const struct sockaddr *destination, uint32_t destination_length)
{
    (void)socket;
    (void)data;
    (void)length;
    (void)flags;
    (void)destination;
    (void)destination_length;
    ++sendto_calls;
    if (fail_forward) {
        errno = EIO;
        return -1;
    }
    return 31;
}

static int forward_resolver(int resolver, const char *hostname, struct in_addr *address,
                            int timeout_us, int retries, int flags)
{
    (void)resolver;
    (void)hostname;
    (void)address;
    (void)timeout_us;
    (void)retries;
    (void)flags;
    ++resolver_calls;
    return 0;
}

static int forward_bind(int socket, const struct sockaddr *address, uint32_t length)
{
    (void)socket;
    (void)address;
    (void)length;
    ++bind_calls;
    if (fail_forward) {
        errno = EIO;
        return -1;
    }
    return 23;
}

static struct sockaddr_in ipv4_address(const char *ip, uint16_t port)
{
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    assert(inet_pton(AF_INET, ip, &address.sin_addr) == 1);
    return address;
}

static int attempt_connect(const struct sockaddr *address, socklen_t length)
{
    errno = 0;
    return connect(4, address, length);
}

static int attempt_bind(const struct sockaddr *address, socklen_t length)
{
    errno = 0;
    return bind(4, address, length);
}

int main(void)
{
    vpn_socket_guard_set_forwarders(forward_connect, forward_bind, forward_sendto,
                                    forward_resolver);
    const struct sockaddr_in proxy = ipv4_address("127.0.0.1", 9022);
    const struct sockaddr_in control = ipv4_address("127.0.0.1", 9023);
    const struct sockaddr_in other_loopback = ipv4_address("127.0.0.1", 9024);
    const struct sockaddr_in loopback_edge = ipv4_address("127.255.255.254", 53);
    const struct sockaddr_in public_host = ipv4_address("203.0.113.8", 443);

    assert(attempt_connect((const struct sockaddr *)&public_host, sizeof(public_host)) == 17);
    assert(connect_calls == 1);
    assert(attempt_bind((const struct sockaddr *)&public_host, sizeof(public_host)) == 23);
    assert(bind_calls == 1);
    assert(sceNetResolverStartNtoa(1, "example.test", NULL, 100, 1, 0) == 0);
    assert(resolver_calls == 1);
    assert(vpn_native_outbound_blocked() == 0);

    vpn_native_socket_guard_set_enabled(1);
    assert(vpn_native_outbound_blocked() == 1);
    assert(attempt_connect((const struct sockaddr *)&proxy, sizeof(proxy)) == 17);
    assert(attempt_connect((const struct sockaddr *)&control, sizeof(control)) == 17);
    assert(connect_calls == 3);
    assert(attempt_connect((const struct sockaddr *)&loopback_edge, sizeof(loopback_edge)) == 17);
    assert(connect_calls == 4);
    assert(sceNetBind(4, (const struct sockaddr *)&public_host, sizeof(public_host)) == -1);
    assert(errno == ECONNREFUSED && bind_calls == 1);
    assert(sceNetBind(4, (const struct sockaddr *)&proxy, sizeof(proxy)) == 23);
    assert(bind_calls == 2);
    assert(sceNetConnect(4, (const struct sockaddr *)&public_host, sizeof(public_host)) == -1);
    assert(errno == ECONNREFUSED && connect_calls == 4);
    assert(sendto(4, "x", 1, 0, (const struct sockaddr *)&public_host,
                  sizeof(public_host)) == -1);
    assert(errno == ECONNREFUSED && sendto_calls == 0);
    assert(sendto(4, "x", 1, 0, (const struct sockaddr *)&proxy, sizeof(proxy)) == 31);
    assert(sendto_calls == 1);
    assert(sceNetSendto(4, "x", 1, 0, (const struct sockaddr *)&public_host,
                        sizeof(public_host)) == -1);
    assert(errno == ECONNREFUSED && sendto_calls == 1);
    assert(sceNetSendto(4, "x", 1, 0, (const struct sockaddr *)&proxy, sizeof(proxy)) == 31);
    assert(sendto_calls == 2);
    assert(sendto(4, "x", 1, 0, NULL, 0) == -1);
    assert(errno == ECONNREFUSED && sendto_calls == 2);
    assert(sceNetResolverStartNtoa(1, "outside.example", NULL, 100, 1, 0) == -1);
    assert(errno == ECONNREFUSED && resolver_calls == 1);
    assert(attempt_connect((const struct sockaddr *)&public_host, sizeof(public_host)) == -1);
    assert(errno == ECONNREFUSED && connect_calls == 4);
    assert(attempt_connect((const struct sockaddr *)&other_loopback, sizeof(other_loopback)) == 17);
    assert(connect_calls == 5);
    assert(attempt_connect((const struct sockaddr *)&proxy, sizeof(struct sockaddr) - 1) == -1);
    assert(errno == ECONNREFUSED && connect_calls == 5);
    assert(attempt_connect(NULL, sizeof(proxy)) == -1);
    assert(errno == ECONNREFUSED && connect_calls == 5);

#ifdef AF_INET6
    struct sockaddr_in6 ipv6_loopback;
    memset(&ipv6_loopback, 0, sizeof(ipv6_loopback));
    ipv6_loopback.sin6_family = AF_INET6;
    ipv6_loopback.sin6_port = htons(9022);
    ipv6_loopback.sin6_addr = in6addr_loopback;
    assert(attempt_connect((const struct sockaddr *)&ipv6_loopback, sizeof(ipv6_loopback)) == 17);
    assert(connect_calls == 6);
#endif

    assert(attempt_bind((const struct sockaddr *)&proxy, sizeof(proxy)) == 23);
    assert(bind_calls == 3);
    const struct sockaddr_in wildcard = ipv4_address("0.0.0.0", 0);
    assert(attempt_bind((const struct sockaddr *)&wildcard, sizeof(wildcard)) == -1);
    assert(errno == ECONNREFUSED && bind_calls == 3);
    assert(attempt_bind((const struct sockaddr *)&public_host, sizeof(public_host)) == -1);
    assert(errno == ECONNREFUSED && bind_calls == 3);
    assert(attempt_bind((const struct sockaddr *)&proxy, sizeof(struct sockaddr) - 1) == -1);
    assert(errno == ECONNREFUSED && bind_calls == 3);
#ifdef AF_INET6
    assert(attempt_bind((const struct sockaddr *)&ipv6_loopback, sizeof(ipv6_loopback)) == 23);
    assert(bind_calls == 4);
    struct sockaddr_in6 ipv6_wildcard;
    memset(&ipv6_wildcard, 0, sizeof(ipv6_wildcard));
    ipv6_wildcard.sin6_family = AF_INET6;
    assert(attempt_bind((const struct sockaddr *)&ipv6_wildcard, sizeof(ipv6_wildcard)) == -1);
    assert(errno == ECONNREFUSED && bind_calls == 4);
#endif

    fail_forward = 1;
    assert(attempt_connect((const struct sockaddr *)&proxy, sizeof(proxy)) == -1);
    assert(errno == EIO && connect_calls == 7);
    assert(attempt_bind((const struct sockaddr *)&proxy, sizeof(proxy)) == -1);
    assert(errno == EIO && bind_calls == 5);
    fail_forward = 0;

    vpn_native_socket_guard_set_enabled(0);
    assert(vpn_native_outbound_blocked() == 0);
    assert(attempt_connect((const struct sockaddr *)&public_host, sizeof(public_host)) == 17);
    assert(connect_calls == 8);
    assert(attempt_bind((const struct sockaddr *)&wildcard, sizeof(wildcard)) == 23);
    assert(bind_calls == 6);

    puts("VPN socket guard tests passed");
    return 0;
}
