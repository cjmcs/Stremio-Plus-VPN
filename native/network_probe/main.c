#define _DEFAULT_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <net/route.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <unistd.h>

#define REPORT_CAPACITY (16 * 1024)
#define REPORT_PORT 8085

static char report[REPORT_CAPACITY];
static size_t report_size;

static void append(const char *format, ...)
{
	if (report_size >= sizeof(report))
		return;
	va_list args;
	va_start(args, format);
	int written = vsnprintf(report + report_size, sizeof(report) - report_size, format, args);
	va_end(args);
	if (written > 0) {
		size_t available = sizeof(report) - report_size;
		report_size += (size_t)written < available ? (size_t)written : available - 1;
	}
}

static void probe_socket(const char *name, int domain, int type, int protocol)
{
	errno = 0;
	int fd = socket(domain, type, protocol);
	int error = errno;
	append("%s: %s", name, fd >= 0 ? "available" : "unavailable");
	if (fd < 0)
		append(" (errno %d: %s)", error, strerror(error));
	append("\n");
	if (fd >= 0)
		close(fd);
}

static void probe_tunnel_paths(void)
{
	static const char *paths[] = {"/dev/tun", "/dev/tun0", "/dev/tun1", "/dev/net/tun"};
	append("\nTunnel device path checks (not opened):\n");
	for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
		struct stat info;
		if (stat(paths[i], &info) == 0) {
			errno = 0;
			int readable = access(paths[i], R_OK) == 0;
			int read_error = errno;
			errno = 0;
			int writable = access(paths[i], W_OK) == 0;
			int write_error = errno;
			append("  %s: exists mode=%o readable=%s writable=%s",
			       paths[i], (unsigned)(info.st_mode & 0777), readable ? "yes" : "no",
			       writable ? "yes" : "no");
			if (!readable)
				append(" read_errno=%d", read_error);
			if (!writable)
				append(" write_errno=%d", write_error);
			append("\n");
		} else {
			int error = errno;
			append("  %s: not present/access denied (errno %d: %s)\n",
			       paths[i], error, strerror(error));
		}
	}
}

static void probe_interfaces(void)
{
	append("\nNetwork interfaces and addresses:\n");
	struct ifaddrs *interfaces = NULL;
	if (getifaddrs(&interfaces) != 0) {
		append("  getifaddrs failed (errno %d: %s)\n", errno, strerror(errno));
		return;
	}

	unsigned count = 0;
	for (struct ifaddrs *item = interfaces; item; item = item->ifa_next) {
		if (!item->ifa_name || !item->ifa_addr || count >= 64)
			continue;
		int family = item->ifa_addr->sa_family;
		if (family != AF_INET && family != AF_INET6)
			continue;
		char address[NI_MAXHOST];
		int result = getnameinfo(item->ifa_addr,
		                         family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6),
		                         address, sizeof(address), NULL, 0, NI_NUMERICHOST);
		if (result == 0)
			append("  %s%s: %s\n", item->ifa_name,
			       (item->ifa_flags & IFF_UP) ? " (up)" : " (down)", address);
		else
			append("  %s: address formatting failed (%s)\n", item->ifa_name, gai_strerror(result));
		++count;
	}
	if (count == 0)
		append("  no IPv4/IPv6 interface addresses reported\n");
	freeifaddrs(interfaces);
}

static void probe_route_table(void)
{
	int mib[6] = {CTL_NET, PF_ROUTE, 0, AF_UNSPEC, NET_RT_DUMP, 0};
	size_t length = 0;
	append("\nRead-only route-table query:\n");
	if (sysctl(mib, 6, NULL, &length, NULL, 0) != 0) {
		append("  route dump size query failed (errno %d: %s)\n", errno, strerror(errno));
		return;
	}
	append("  route dump size: %zu bytes\n", length);
	if (length == 0)
		return;
	if (length > 4u * 1024u * 1024u) {
		append("  route dump exceeds the 4 MiB probe limit; read skipped\n");
		return;
	}

	void *buffer = malloc(length);
	if (!buffer) {
		append("  could not allocate %zu bytes for route dump\n", length);
		return;
	}
	if (sysctl(mib, 6, buffer, &length, NULL, 0) == 0)
		append("  route dump read: succeeded (%zu bytes)\n", length);
	else
		append("  route dump read failed (errno %d: %s)\n", errno, strerror(errno));
	free(buffer);
}

static void collect_report(void)
{
	struct utsname system;
	append("Stremio Plus PS5 network capability probe\n");
	append("Purpose: read-only platform/network observations; no routes or settings changed.\n");
	if (uname(&system) == 0) {
		append("System: %s %s (%s)\n", system.sysname, system.release, system.machine);
		append("System version: %s\n", system.version);
	} else {
		append("uname failed (errno %d: %s)\n", errno, strerror(errno));
	}

	int osreldate = 0;
	size_t osreldate_size = sizeof(osreldate);
	if (sysctlbyname("kern.osreldate", &osreldate, &osreldate_size, NULL, 0) == 0)
		append("kern.osreldate: %d\n", osreldate);
	else
		append("kern.osreldate: unavailable (errno %d: %s)\n", errno, strerror(errno));

	append("\nSocket capability checks:\n");
	probe_socket("IPv4 TCP", AF_INET, SOCK_STREAM, IPPROTO_TCP);
	probe_socket("IPv4 UDP", AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	probe_socket("IPv6 UDP", AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
	probe_socket("Routing socket", AF_ROUTE, SOCK_RAW, 0);
	probe_socket("Local Unix socket", AF_UNIX, SOCK_STREAM, 0);
	probe_tunnel_paths();
	probe_interfaces();
	probe_route_table();
	append("\nInterpretation: these checks do not prove a tunnel works. In particular,\n");
	append("an available socket or device path does not prove packet routing, and\n");
	append("this probe does not install a tunnel, alter routes, or test WireGuard.\n");
}

static int send_all(int fd, const char *data, size_t size)
{
	while (size > 0) {
		ssize_t sent = send(fd, data, size, 0);
		if (sent < 0 && errno == EINTR)
			continue;
		if (sent <= 0)
			return -1;
		data += sent;
		size -= (size_t)sent;
	}
	return 0;
}

static int serve_report(void)
{
	int listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	if (listener < 0) {
		fprintf(stderr, "Could not create report socket: %s\n", strerror(errno));
		return 1;
	}
	int enabled = 1;
	(void)setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &enabled, sizeof(enabled));
	struct sockaddr_in address;
	memset(&address, 0, sizeof(address));
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_ANY);
	address.sin_port = htons(REPORT_PORT);
	if (bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 ||
	    listen(listener, 1) != 0) {
		fprintf(stderr, "Could not listen on port %d: %s\n", REPORT_PORT, strerror(errno));
		close(listener);
		return 1;
	}

	printf("Probe complete. Open http://<PS5-IP>:%d from a device on the same LAN.\n", REPORT_PORT);
	fflush(stdout);
	int client = accept(listener, NULL, NULL);
	int accept_error = errno;
	close(listener);
	if (client < 0) {
		fprintf(stderr, "Could not accept report request: %s\n", strerror(accept_error));
		return 1;
	}

	char request[1024];
	(void)recv(client, request, sizeof(request), 0);
	char header[256];
	int header_size = snprintf(header, sizeof(header),
	                           "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n"
	                           "Content-Length: %zu\r\nCache-Control: no-store\r\n"
	                           "Connection: close\r\n\r\n", report_size);
	int result = header_size > 0 && (size_t)header_size < sizeof(header) &&
	             send_all(client, header, (size_t)header_size) == 0 &&
	             send_all(client, report, report_size) == 0 ? 0 : 1;
	shutdown(client, SHUT_RDWR);
	close(client);
	return result;
}

int main(void)
{
	collect_report();
	(void)fwrite(report, 1, report_size, stdout);
	fflush(stdout);
	return serve_report();
}
