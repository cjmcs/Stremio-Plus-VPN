// LD_PRELOAD egress audit for VPN-mode tests. Any IPv4/IPv6 connect or send to a
// non-loopback address, and any system name lookup, is recorded to
// $STREMIO_EGRESS_LOG and refused. In VPN mode the app may only reach the
// loopback sidecar; everything external must be inside the tunnel.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void record(const char* what, const char* detail) {
	const char* path = getenv("STREMIO_EGRESS_LOG");
	if (!path) return;
	char line[512];
	const int n = snprintf(line, sizeof(line), "%s %s\n", what, detail);
	const int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
	if (fd < 0) return;
	if (n > 0) (void)!write(fd, line, (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1);
	close(fd);
}

// Returns 1 when the destination leaves the host.
static int external(const struct sockaddr* address, socklen_t length, char* text, size_t size) {
	if (!address) return 0;
	if (address->sa_family == AF_INET && length >= (socklen_t)sizeof(struct sockaddr_in)) {
		const struct sockaddr_in* in = (const struct sockaddr_in*)address;
		inet_ntop(AF_INET, &in->sin_addr, text, (socklen_t)size);
		snprintf(text + strlen(text), size - strlen(text), ":%u", ntohs(in->sin_port));
		return (ntohl(in->sin_addr.s_addr) >> 24) != 127;
	}
	if (address->sa_family == AF_INET6 && length >= (socklen_t)sizeof(struct sockaddr_in6)) {
		const struct sockaddr_in6* in6 = (const struct sockaddr_in6*)address;
		inet_ntop(AF_INET6, &in6->sin6_addr, text, (socklen_t)size);
		if (IN6_IS_ADDR_LOOPBACK(&in6->sin6_addr)) return 0;
		if (IN6_IS_ADDR_V4MAPPED(&in6->sin6_addr)) return in6->sin6_addr.s6_addr[12] != 127;
		return 1;
	}
	return 0;
}

int connect(int fd, const struct sockaddr* address, socklen_t length) {
	static int (*real)(int, const struct sockaddr*, socklen_t);
	if (!real) real = (int (*)(int, const struct sockaddr*, socklen_t))dlsym(RTLD_NEXT, "connect");
	char text[128] = "";
	if (external(address, length, text, sizeof(text))) {
		record("connect", text);
		errno = EPERM;
		return -1;
	}
	return real(fd, address, length);
}

ssize_t sendto(int fd, const void* data, size_t size, int flags, const struct sockaddr* address, socklen_t length) {
	static ssize_t (*real)(int, const void*, size_t, int, const struct sockaddr*, socklen_t);
	if (!real) real = (ssize_t (*)(int, const void*, size_t, int, const struct sockaddr*, socklen_t))dlsym(RTLD_NEXT, "sendto");
	char text[128] = "";
	if (external(address, length, text, sizeof(text))) {
		record("sendto", text);
		errno = EPERM;
		return -1;
	}
	return real(fd, data, size, flags, address, length);
}

ssize_t sendmsg(int fd, const struct msghdr* message, int flags) {
	static ssize_t (*real)(int, const struct msghdr*, int);
	if (!real) real = (ssize_t (*)(int, const struct msghdr*, int))dlsym(RTLD_NEXT, "sendmsg");
	char text[128] = "";
	if (message && external((const struct sockaddr*)message->msg_name, message->msg_namelen, text, sizeof(text))) {
		record("sendmsg", text);
		errno = EPERM;
		return -1;
	}
	return real(fd, message, flags);
}

// Numeric and localhost lookups never touch DNS; anything else is a leak.
static int system_lookup(const char* node) {
	if (!node) return 0;
	struct in_addr v4;
	struct in6_addr v6;
	return strcmp(node, "localhost") != 0 && inet_pton(AF_INET, node, &v4) != 1 && inet_pton(AF_INET6, node, &v6) != 1;
}

// The host distribution's libcurl initialises OpenLDAP in curl_version(),
// which canonicalises this machine's own name. The PS5 libcurl has no LDAP.
// The lookup is still refused, so it sends nothing, but it is not external.
static int own_hostname(const char* node) {
	char name[256] = "";
	if (!node || gethostname(name, sizeof(name) - 1) != 0) return 0;
	return strcmp(node, name) == 0;
}

int getaddrinfo(const char* node, const char* service, const struct addrinfo* hints, struct addrinfo** result) {
	static int (*real)(const char*, const char*, const struct addrinfo*, struct addrinfo**);
	if (!real) real = (int (*)(const char*, const char*, const struct addrinfo*, struct addrinfo**))dlsym(RTLD_NEXT, "getaddrinfo");
	if (own_hostname(node)) return EAI_NONAME;
	if (system_lookup(node)) {
		record("getaddrinfo", node);
		return EAI_FAIL;
	}
	return real(node, service, hints, result);
}

struct hostent* gethostbyname(const char* name) {
	record("gethostbyname", name ? name : "");
	h_errno = NO_RECOVERY;
	return NULL;
}
