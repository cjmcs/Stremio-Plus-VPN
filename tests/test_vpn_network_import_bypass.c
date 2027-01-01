/* Deliberate bypass: references network entry points that are not wrapped.
 * tools/audit-network-imports.py must reject the linked ELF. */
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/uio.h>

extern int sceNetSendmsg(int socket, const void *message, int flags);
extern int sceHttpInit(int memory, int ssl, size_t pool);
extern int sceNetResolverStartNtoa6(int resolver, const char *hostname, void *address,
                                    int timeout_us, int retries, int flags);

int main(void)
{
    return socket(AF_INET, SOCK_STREAM, 0) + (int)writev(-1, NULL, 0) +
           sceNetSendmsg(-1, NULL, 0) + sceHttpInit(0, 0, 0) +
           sceNetResolverStartNtoa6(0, "", NULL, 0, 0, 0);
}
