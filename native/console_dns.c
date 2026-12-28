/* PS5 curl resolver. This guard is defense in depth, not a network boundary. */
#include "console_dns.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>

extern int vpn_native_dns_blocked(void);
extern int sceNetPoolCreate(const char *name, int size, int flags);
extern int sceNetPoolDestroy(int pool);
extern int sceNetResolverCreate(const char *name, int pool, int flags);
extern int sceNetResolverStartNtoa(int resolver, const char *hostname, struct in_addr *address,
                                   int timeout_us, int retries, int flags);
extern int sceNetResolverDestroy(int resolver);

int console_curl_lookup(const char *name, struct in_addr *address)
{
    if (inet_pton(AF_INET, name, address) == 1)
        return 0;
    if (vpn_native_dns_blocked())
        return EAI_NONAME;
    const int pool = sceNetPoolCreate("console_curl_dns", 16 * 1024, 0);
    if (pool < 0)
        return EAI_MEMORY;
    int result = EAI_FAIL;
    const int resolver = sceNetResolverCreate("console_curl_dns", pool, 0);
    if (resolver >= 0)
    {
        if (vpn_native_dns_blocked())
            result = EAI_NONAME;
        else
            result = sceNetResolverStartNtoa(resolver, name, address, 5000000, 2, 0) < 0
                         ? EAI_NONAME : 0;
        (void)sceNetResolverDestroy(resolver);
    }
    (void)sceNetPoolDestroy(pool);
    return result;
}
