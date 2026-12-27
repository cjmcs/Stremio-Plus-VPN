#include "../native/console_dns.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netdb.h>
#include <stdio.h>
#include <string.h>

static int blocked;
static int pool_calls;
static int resolver_calls;
static int pool_failure;
static int lookup_failure;
static int block_during_create;

extern int console_test_getaddrinfo(const char *, const char *, const struct addrinfo *,
                                    struct addrinfo **);
extern void console_test_freeaddrinfo(struct addrinfo *);

int vpn_native_dns_blocked(void) { return blocked; }
int sceNetPoolCreate(const char *name, int size, int flags)
{
    (void)name; (void)size; (void)flags;
    ++pool_calls;
    return pool_failure ? -1 : 7;
}
int sceNetPoolDestroy(int pool) { assert(pool == 7); return 0; }
int sceNetResolverCreate(const char *name, int pool, int flags)
{
    (void)name; (void)flags;
    assert(pool == 7);
    if (block_during_create) blocked = 1;
    return 8;
}
int sceNetResolverStartNtoa(int resolver, const char *name, struct in_addr *address,
                            int timeout, int retries, int flags)
{
    assert(resolver == 8 && strcmp(name, "example.test") == 0);
    (void)address; (void)timeout; (void)retries; (void)flags;
    ++resolver_calls;
    return lookup_failure ? -1 : 0;
}
int sceNetResolverDestroy(int resolver) { assert(resolver == 8); return 0; }

int main(void)
{
    struct in_addr address;
    blocked = 1;
    assert(console_curl_lookup("example.test", &address) == EAI_NONAME);
    assert(pool_calls == 0 && resolver_calls == 0);
    assert(console_curl_lookup("127.0.0.1", &address) == 0);
    assert(address.s_addr == htonl(INADDR_LOOPBACK));
    assert(pool_calls == 0 && resolver_calls == 0);
    assert(console_curl_lookup("::1", &address) == EAI_NONAME);
    assert(pool_calls == 0 && resolver_calls == 0);

    struct addrinfo *result = NULL;
    assert(console_test_getaddrinfo("example.test", "443", NULL, &result) == EAI_NONAME);
    assert(result == NULL && pool_calls == 0 && resolver_calls == 0);
    assert(console_test_getaddrinfo("127.0.0.1", "9023", NULL, &result) == 0);
    assert(result != NULL && result->ai_family == AF_INET);
    const struct sockaddr_in *in = (const struct sockaddr_in *)result->ai_addr;
    assert(in->sin_addr.s_addr == htonl(INADDR_LOOPBACK) && ntohs(in->sin_port) == 9023);
    console_test_freeaddrinfo(result);

    blocked = 0;
    assert(console_curl_lookup("example.test", &address) == 0);
    assert(pool_calls == 1 && resolver_calls == 1);
    lookup_failure = 1;
    assert(console_curl_lookup("example.test", &address) == EAI_NONAME);
    pool_failure = 1;
    assert(console_curl_lookup("example.test", &address) == EAI_MEMORY);
    pool_failure = 0;
    block_during_create = 1;
    const int previous_calls = resolver_calls;
    assert(console_curl_lookup("example.test", &address) == EAI_NONAME);
    assert(resolver_calls == previous_calls);
    puts("console DNS guard tests passed");
    return 0;
}
