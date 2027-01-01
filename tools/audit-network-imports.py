#!/usr/bin/env python3
"""Fails the PS5 link if the native title can originate network traffic
without passing through native/vpn_socket_guard.c.

usage: audit-network-imports.py <linked pie.elf> <vpn_socket_guard.wraps>

After linking with --wrap, the application's calls reach the guard and only
the guard references the real symbol. This audit checks the dynamic imports
of the linked title:

* every import that can send, connect, bind, listen, accept or resolve must
  be in the wrap list (so every caller was redirected to the guard);
* no import from a platform module that opens its own connections (HTTP,
  HTTP/2, SSL sockets, PSN web APIs) may exist at all;
* every other libSceNet import must be a known lifecycle, option, status or
  receive function.

Writes a JSON report to stdout and exits 1 on any violation."""
import json
import subprocess
import sys

NM = "llvm-nm-18"

# POSIX entry points that originate or accept network traffic.
POSIX_NETWORK = {
    "connect", "_connect", "bind", "_bind", "sendto", "_sendto", "sendmsg", "_sendmsg",
    "send", "listen", "_listen", "accept", "_accept", "accept4", "_accept4", "sendfile",
    "connectat", "bindat", "sctp_sendmsg", "sctp_sendmsgx", "sctp_send", "sctp_sendx",
    "sctp_connectx", "sctp_bindx", "getaddrinfo_a", "res_query", "res_search", "res_send",
    "res_nquery", "res_nsearch", "res_nsend", "gethostbyname", "gethostbyname2",
    "gethostbyname_r", "gethostbyname2_r", "gethostbyaddr", "gethostbyaddr_r",
}

# libSceNet functions that cannot originate traffic by themselves: socket and
# pool lifecycle, options, local queries, receive paths and byte-order helpers.
SCE_NET_SAFE = {
    "sceNetInit", "sceNetTerm", "sceNetPoolCreate", "sceNetPoolDestroy", "sceNetSocket",
    "sceNetSocketClose", "sceNetSocketAbort", "sceNetShutdown", "sceNetSetsockopt",
    "sceNetGetsockopt", "sceNetGetsockname", "sceNetGetpeername", "sceNetRecv",
    "sceNetRecvfrom", "sceNetRecvmsg", "sceNetErrnoLoc", "sceNetHtonl", "sceNetHtons",
    "sceNetNtohl", "sceNetNtohs", "sceNetInetPton", "sceNetInetNtop", "sceNetInetNtopWithScopeId",
    "sceNetInetPtonWithScopeId", "sceNetEpollCreate", "sceNetEpollControl", "sceNetEpollWait",
    "sceNetEpollDestroy", "sceNetEpollAbort", "sceNetResolverCreate", "sceNetResolverDestroy",
    "sceNetResolverAbort", "sceNetResolverGetError", "sceNetGetMacAddress",
    "sceNetGetSockInfo", "sceNetGetStatisticsInfo",
}

# Platform modules with their own connection logic. Nothing may import them.
FORBIDDEN_PREFIXES = ("sceHttp", "sceHttp2", "sceHttpCache", "sceSsl", "sceNpWebApi",
                      "sceNpWebApi2", "sceNetResolverConnect")


def undefined_imports(path):
    out = subprocess.run([NM, "-D", "--undefined-only", path], capture_output=True, text=True,
                         check=True).stdout
    return sorted({line.split()[-1] for line in out.splitlines() if line.strip()})


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    imports = undefined_imports(sys.argv[1])
    with open(sys.argv[2], encoding="utf-8") as handle:
        wrapped = set(handle.read().split())
    violations = []
    network = []
    for name in imports:
        if name.startswith(FORBIDDEN_PREFIXES):
            violations.append({"symbol": name, "reason": "platform module with its own connections"})
        elif name in POSIX_NETWORK or (name.startswith("sceNet") and not name.startswith("sceNetCtl")):
            network.append(name)
            if name in wrapped:
                continue
            if name.startswith("sceNet") and name in SCE_NET_SAFE:
                continue
            violations.append({"symbol": name, "reason": "network entry point not routed through the VPN guard"})
    missing = sorted(w for w in wrapped if w not in imports)
    report = {
        "elf": sys.argv[1],
        "network_imports": network,
        "guarded": sorted(n for n in network if n in wrapped),
        "wrapped_but_unused": missing,
        "violations": violations,
        "result": "fail" if violations else "pass",
    }
    print(json.dumps(report, indent=2))
    if violations:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
