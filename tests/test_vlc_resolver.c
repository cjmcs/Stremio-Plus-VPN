#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int vpn_blocked;
int vpn_native_dns_blocked(void) { return vpn_blocked; }

int vlcps5_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints,
                       struct addrinfo **res);
void vlcps5_freeaddrinfo(struct addrinfo *ai);

static unsigned checks;

static void check(int condition, const char *message)
{
    ++checks;
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", message);
        exit(1);
    }
}

static int resolve(const char *node, int family)
{
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = family;
    struct addrinfo *result = NULL;
    int status = vlcps5_getaddrinfo(node, "443", &hints, &result);
    if (result)
        vlcps5_freeaddrinfo(result);
    return status;
}

int main(void)
{
    check(resolve("198.51.100.7", AF_UNSPEC) == 0,
          "numeric IPv4 resolution remains available without VPN");

    vpn_blocked = 1;
    check(resolve("198.51.100.7", AF_UNSPEC) == EAI_NONAME,
          "VPN blocks non-loopback numeric IPv4 destinations");
    check(resolve("127.0.0.1", AF_UNSPEC) == 0,
          "VPN allows loopback IPv4 for its local proxy");
    check(resolve("::1", AF_UNSPEC) == 0,
          "VPN allows IPv6 loopback");
    check(resolve("2001:db8::1", AF_UNSPEC) == EAI_NONAME,
          "VPN blocks non-loopback numeric IPv6 destinations");
    check(resolve("localhost", AF_UNSPEC) == 0,
          "VPN allows the local hostname");
    check(resolve("example.invalid", AF_UNSPEC) == EAI_NONAME,
          "VPN does not issue direct DNS lookups");

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_flags = AI_NUMERICHOST;
    struct addrinfo *result = NULL;
    check(vlcps5_getaddrinfo("example.invalid", "443", &hints, &result) == EAI_NONAME &&
          result == NULL, "numeric-only lookups remain fail-closed in VPN mode");
    printf("{\"result\":\"PASS\",\"checks\":%u}\n", checks);
    return 0;
}
