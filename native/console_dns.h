#ifndef STREMIO_CONSOLE_DNS_H
#define STREMIO_CONSOLE_DNS_H

#include <netinet/in.h>

int console_curl_lookup(const char *name, struct in_addr *address);

#endif
