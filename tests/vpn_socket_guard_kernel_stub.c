/* Stand-ins for libkernel/libSceNet symbols that glibc lacks. They live in a
 * separate object so the linker's --wrap redirects the test's calls. */
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>
struct in_addr;

int _connect(int s, const struct sockaddr *a, socklen_t l) { (void)s; (void)a; (void)l; return -2; }
int _bind(int s, const struct sockaddr *a, socklen_t l) { (void)s; (void)a; (void)l; return -2; }
ssize_t _sendto(int s, const void *d, size_t n, int f, const struct sockaddr *a, socklen_t l)
{ (void)s; (void)d; (void)n; (void)f; (void)a; (void)l; return -2; }
ssize_t _sendmsg(int s, const struct msghdr *m, int f) { (void)s; (void)m; (void)f; return -2; }
int _listen(int s, int b) { (void)s; (void)b; return -2; }
int _accept(int s, struct sockaddr *a, socklen_t *l) { (void)s; (void)a; (void)l; return -2; }
int sceNetConnect(int s, const struct sockaddr *a, uint32_t l) { (void)s; (void)a; (void)l; return -2; }
int sceNetBind(int s, const struct sockaddr *a, uint32_t l) { (void)s; (void)a; (void)l; return -2; }
int sceNetSendto(int s, const void *d, size_t n, int f, const struct sockaddr *a, uint32_t l)
{ (void)s; (void)d; (void)n; (void)f; (void)a; (void)l; return -2; }
int sceNetSend(int s, const void *d, size_t n, int f) { (void)s; (void)d; (void)n; (void)f; return -2; }
int sceNetListen(int s, int b) { (void)s; (void)b; return -2; }
int sceNetAccept(int s, struct sockaddr *a, uint32_t *l) { (void)s; (void)a; (void)l; return -2; }
int sceNetResolverStartNtoa(int r, const char *h, struct in_addr *a, int t, int n, int f)
{ (void)r; (void)h; (void)a; (void)t; (void)n; (void)f; return -2; }
