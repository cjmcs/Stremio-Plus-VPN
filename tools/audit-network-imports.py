#!/usr/bin/env python3
"""Audit PS5 dynamic imports in the title or a loader payload's C ELF.

The title's network entry points must be guarded by --wrap. Loader payloads
must not import socket creation or network I/O; their plain descriptor reads
and writes serve the loader channel or local files. This is not a check of
raw syscalls or of code inside shared modules or the embedded Go image.
"""
import argparse
import json
import re
import subprocess

NM = "llvm-nm-18"
READELF = "llvm-readelf-18"

# POSIX entry points that originate or accept network traffic, including
# descriptor writes which can be used with connected sockets.
POSIX_NETWORK = {
    "connect", "_connect", "bind", "_bind", "sendto", "_sendto", "sendmsg", "_sendmsg",
    "send", "_send", "sendmmsg", "listen", "_listen", "accept", "_accept", "accept4", "_accept4",
    "write", "_write", "writev", "_writev", "pwrite", "_pwrite", "pwritev", "_pwritev",
    "sendfile", "_sendfile", "aio_write", "aio_writev", "lio_listio",
    "connectat", "bindat", "sctp_sendmsg", "sctp_sendmsgx", "sctp_send", "sctp_sendx",
    "sctp_connectx", "sctp_bindx", "getaddrinfo", "getaddrinfo_a", "getnameinfo",
    "res_query", "res_search", "res_send",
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
INDIRECT_ENTRY_POINTS = {"dlopen", "dlsym", "dlvsym", "syscall", "__syscall"}
PAYLOAD_SOCKET_IMPORTS = {
    "socket", "_socket", "socketpair", "_socketpair",
    "recv", "_recv", "recvfrom", "_recvfrom", "recvmsg", "_recvmsg", "recvmmsg",
}
PAYLOAD_DESCRIPTOR_IO = {"write", "_write", "writev", "_writev", "pwrite", "pwritev"}
PAYLOAD_LIBRARIES = {"libkernel_web.sprx", "libSceLibcInternal.sprx", "libSceNet.sprx"}


def symbols(path, *flags):
    out = subprocess.run([NM, *flags, "--format=posix", path], capture_output=True,
                         text=True, check=True).stdout
    return {line.split()[0].split("@", 1)[0] for line in out.splitlines() if line.strip()}


def needed_libraries(path):
    out = subprocess.check_output([READELF, "--dynamic", path], text=True)
    return sorted(re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", out))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--wraps", help="title's linker wrap list")
    mode.add_argument("--loader-payload", action="store_true", help="helper or sidecar C launcher")
    args = parser.parse_args()
    imports = symbols(args.elf, "-D", "--undefined-only")
    libraries = needed_libraries(args.elf)
    wrapped = set()
    defined = set()
    if args.wraps:
        with open(args.wraps, encoding="utf-8") as handle:
            wrapped = set(handle.read().split())
        defined = symbols(args.elf, "--defined-only")
    violations = []
    if args.loader_payload:
        for library in sorted(set(libraries) - PAYLOAD_LIBRARIES):
            violations.append({"library": library, "reason": "unreviewed loader payload dependency"})
    network = []
    guarded = []
    for name in sorted(imports):
        if name.startswith(FORBIDDEN_PREFIXES):
            violations.append({"symbol": name, "reason": "platform module with its own connections"})
        elif name in INDIRECT_ENTRY_POINTS:
            violations.append({"symbol": name, "reason": "unreviewed indirect entry point"})
        elif args.loader_payload and (name in PAYLOAD_SOCKET_IMPORTS or name.startswith("sceNet") or
                                      name in POSIX_NETWORK - PAYLOAD_DESCRIPTOR_IO):
            network.append(name)
            violations.append({"symbol": name, "reason": "loader payload may not import this network API"})
        elif args.loader_payload:
            continue
        elif name in POSIX_NETWORK or (name.startswith("sceNet") and not name.startswith("sceNetCtl")):
            network.append(name)
            if name in wrapped and f"__wrap_{name}" in defined:
                guarded.append(name)
                continue
            if name.startswith("sceNet") and name in SCE_NET_SAFE:
                continue
            violations.append({"symbol": name, "reason": "network entry point not routed through the VPN guard"})
    report = {
        "elf": args.elf,
        "scope": "loader payload C ELF" if args.loader_payload else "native title ELF",
        "needed_libraries": libraries,
        "network_imports": network,
        "guarded": guarded,
        "wrapped_but_unused": sorted(wrapped - imports),
        "violations": violations,
        "result": "fail" if violations else "pass",
    }
    print(json.dumps(report, indent=2))
    if violations:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
