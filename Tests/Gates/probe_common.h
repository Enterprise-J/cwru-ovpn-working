#ifndef PROBE_COMMON_H
#define PROBE_COMMON_H

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stopped;

static bool failed(const char *operation, int error) {
    fprintf(stderr, "%s: %s (errno=%d)\n", operation, strerror(error), error);
    return false;
}

static bool parse_port(const char *text, uint16_t *port) {
    unsigned value = 0;
    for (const char *p = text; *p; ++p) {
        if (*p < '0' || *p > '9') {
            return failed("invalid port", EINVAL);
        }
        value = value * 10 + (*p - '0');
        if (value > 65535) {
            return failed("invalid port", EINVAL);
        }
    }
    if (value == 0) {
        return failed("invalid port", EINVAL);
    }
    *port = (uint16_t)value;
    return true;
}

struct endpoint {
    const char *iface;
    unsigned index;
    struct sockaddr_in remote;
    const char *address;
};

static bool interface_ipv4(const char *iface, const struct in_addr *address) {
    struct ifaddrs *list;
    if (getifaddrs(&list) < 0) {
        return failed("getifaddrs", errno);
    }
    bool found = false;
    for (const struct ifaddrs *it = list; it; it = it->ifa_next) {
        if (it->ifa_addr && it->ifa_addr->sa_family == AF_INET && strcmp(it->ifa_name, iface) == 0) {
            const struct sockaddr_in *sa = (const struct sockaddr_in *)it->ifa_addr;
            if (!address || address->s_addr == sa->sin_addr.s_addr) {
                found = true;
                break;
            }
        }
    }
    freeifaddrs(list);
    if (!found) {
        fprintf(stderr, "%s: %s\n", iface, address ? "local address is not on interface" : "no IPv4 address");
    }
    return found;
}

static bool parse_ipv4(const char *text, struct in_addr *address, const char *field) {
    if (inet_pton(AF_INET, text, address) == 1) {
        return true;
    }
    fprintf(stderr, "%s must be an IPv4 literal: %s\n", field, text);
    return false;
}

static bool endpoint_init(struct endpoint *ep, const char *iface, const char *address, uint16_t port) {
    *ep = (struct endpoint){ .iface = iface, .address = address,
        .remote = { .sin_len = sizeof(ep->remote), .sin_family = AF_INET, .sin_port = htons(port) } };
    if (!parse_ipv4(address, &ep->remote.sin_addr, "ADDRESS")) {
        return false;
    }
    ep->index = if_nametoindex(iface);
    if (!ep->index) {
        return failed("if_nametoindex", errno);
    }
    return interface_ipv4(iface, NULL);
}

static bool monotonic_ns(int64_t *now) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0) {
        return failed("clock_gettime", errno);
    }
    *now = ts.tv_sec * INT64_C(1000000000) + ts.tv_nsec;
    return true;
}

static bool wait_until(struct pollfd *pfd, int64_t deadline) {
    while (!stopped) {
        int64_t now;
        if (!monotonic_ns(&now)) {
            return false;
        }
        int64_t remaining = deadline - now;
        if (remaining <= 0) {
            return !pfd || failed("poll deadline", ETIMEDOUT);
        }
        int ms = (int)((remaining + 999999) / 1000000);
        int ready = poll(pfd, pfd ? 1 : 0, ms);
        if (ready > 0) {
            return !stopped && monotonic_ns(&now) && (now < deadline || failed("poll deadline", ETIMEDOUT));
        }
        if (ready < 0 && errno != EINTR) {
            return failed("poll", errno);
        }
    }
    return false;
}

static bool socket_error(int fd) {
    int error;
    socklen_t size = sizeof(error);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) < 0) {
        return failed("getsockopt(SO_ERROR)", errno);
    }
    return error == 0 || failed("SO_ERROR", error);
}

static bool nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return failed("fcntl(O_NONBLOCK)", errno);
    }
    return true;
}

static bool connect_tcp(int fd, const struct sockaddr_in *remote) {
    int64_t start;
    if (!nonblocking(fd) || !monotonic_ns(&start)) {
        return false;
    }
    if (connect(fd, (const struct sockaddr *)remote, sizeof(*remote)) == 0) {
        return true;
    }
    if (errno != EINPROGRESS && errno != EINTR) {
        return failed("TCP connect", errno);
    }
    struct pollfd pfd = { .fd = fd, .events = POLLOUT };
    return wait_until(&pfd, start + INT64_C(10000000000)) && socket_error(fd);
}

static int bound_connect(const struct endpoint *ep, int type) {
    int fd = socket(AF_INET, type, 0);
    if (fd < 0) {
        failed(type == SOCK_STREAM ? "TCP socket" : "UDP socket", errno);
        return -1;
    }
    if (setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &ep->index, sizeof(ep->index)) < 0) {
        failed("setsockopt(IP_BOUND_IF)", errno);
        goto fail;
    }
    if (type == SOCK_STREAM) {
        if (!connect_tcp(fd, &ep->remote)) {
            goto fail;
        }
    } else if (connect(fd, (const struct sockaddr *)&ep->remote, sizeof(ep->remote)) < 0) {
        failed("UDP connect", errno);
        goto fail;
    }
    struct sockaddr_in local;
    socklen_t len = sizeof(local);
    if (getsockname(fd, (struct sockaddr *)&local, &len) < 0) {
        failed("getsockname", errno);
        goto fail;
    }
    char address[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &local.sin_addr, address, sizeof(address))) {
        failed("inet_ntop", errno);
        goto fail;
    }
    printf("%s bound=%s(%u) local=%s remote=%s:%u\n", type == SOCK_STREAM ? "tcp" : "udp",
           ep->iface, ep->index, address, ep->address, ntohs(ep->remote.sin_port));
    if (interface_ipv4(ep->iface, &local.sin_addr)) {
        return fd;
    }
fail:
    close(fd);
    return -1;
}

union ip {
    struct in_addr v4;
    struct in6_addr v6;
};

struct route_entry {
    int family, prefix, flags, parentflags, gw_family;
    unsigned index, link_index;
    bool lladdr;
    union ip dst, gw;
};

static size_t sa_advance(uint8_t len) {
    return len == 0 ? 4 : ((size_t)len + 3) & ~(size_t)3;
}

static size_t ip_size(int family) {
    return family == AF_INET ? sizeof(struct in_addr) : sizeof(struct in6_addr);
}

static int mask_prefix(const uint8_t *sa, size_t len, int family) {
    size_t offset = family == AF_INET ? offsetof(struct sockaddr_in, sin_addr)
                                      : offsetof(struct sockaddr_in6, sin6_addr);
    int prefix = 0;
    bool ended = false;
    for (size_t i = offset; i < offset + ip_size(family) && i < len; ++i) {
        for (unsigned bit = 128; bit; bit >>= 1) {
            if (!(sa[i] & bit)) {
                ended = true;
            } else if (ended) {
                return -1;
            } else {
                ++prefix;
            }
        }
    }
    return prefix;
}

static bool decode_ip(const uint8_t *sa, size_t len, int family, union ip *out) {
    if (family == AF_INET && len >= sizeof(struct sockaddr_in)) {
        memcpy(&out->v4, sa + offsetof(struct sockaddr_in, sin_addr), sizeof(out->v4));
        return true;
    }
    if (family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
        memcpy(&out->v6, sa + offsetof(struct sockaddr_in6, sin6_addr), sizeof(out->v6));
        return true;
    }
    return false;
}

static bool decode_addresses(struct route_entry *entry, const uint8_t *data, size_t size,
                             int addrs, int family) {
    if (!(addrs & RTA_DST)) {
        return false;
    }
    entry->family = family;
    entry->prefix = entry->flags & RTF_HOST ? (int)ip_size(family) * 8 : 0;
    for (int slot = 0; slot < RTAX_MAX; ++slot) {
        if (!(addrs & (1 << slot))) {
            continue;
        }
        if (!size || sa_advance(data[0]) > size) {
            return false;
        }
        uint8_t len = data[0];
        int af = len >= 2 ? data[1] : AF_UNSPEC;
        if (slot == RTAX_DST) {
            if (af != family || !decode_ip(data, len, af, &entry->dst)) {
                return false;
            }
            if (af == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&entry->dst.v6)) {
                entry->dst.v6.s6_addr[2] = entry->dst.v6.s6_addr[3] = 0;
            }
        } else if (slot == RTAX_GATEWAY) {
            entry->gw_family = af;
            if (af == AF_LINK) {
                struct sockaddr_dl link = {0};
                if (len < offsetof(struct sockaddr_dl, sdl_data)) {
                    return false;
                }
                memcpy(&link, data, offsetof(struct sockaddr_dl, sdl_data));
                if (offsetof(struct sockaddr_dl, sdl_data) + link.sdl_nlen + link.sdl_alen + link.sdl_slen > len) {
                    return false;
                }
                entry->link_index = link.sdl_index;
                entry->lladdr = link.sdl_alen != 0;
            } else if ((af == AF_INET || af == AF_INET6) && !decode_ip(data, len, af, &entry->gw)) {
                return false;
            }
        } else if (slot == RTAX_NETMASK) {
            entry->prefix = mask_prefix(data, len, family);
        }
        size -= sa_advance(len);
        data += sa_advance(len);
    }
    return true;
}

struct route_dump {
    struct route_entry *entries;
    size_t count;
};

static bool decode_dump(struct route_dump *out, const uint8_t *data, size_t size, int family) {
    struct rt_msghdr2 header;
    struct route_entry *entries = calloc(size / sizeof(header) + 1, sizeof(*entries));
    if (!entries) {
        return failed("calloc(route entries)", errno);
    }
    size_t count = 0;
    while (size >= sizeof(header)) {
        memcpy(&header, data, sizeof(header));
        if (header.rtm_version != RTM_VERSION || header.rtm_msglen < sizeof(header) || header.rtm_msglen > size) {
            break;
        }
        struct route_entry *entry = &entries[count];
        entry->index = header.rtm_index;
        entry->flags = header.rtm_flags;
        entry->parentflags = header.rtm_parentflags;
        if (!decode_addresses(entry, data + sizeof(header), header.rtm_msglen - sizeof(header),
                              header.rtm_addrs, family)) {
            break;
        }
        ++count;
        data += header.rtm_msglen;
        size -= header.rtm_msglen;
    }
    if (size) {
        free(entries);
        return failed("decode NET_RT_DUMP2", EBADMSG);
    }
    *out = (struct route_dump){ entries, count };
    return true;
}

static bool dump_routes(int family, struct route_dump *out) {
    *out = (struct route_dump){0};
    int mib[] = { CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP2, 0 };
    for (int attempt = 1; ; ++attempt) {
        size_t size;
        if (sysctl(mib, 6, NULL, &size, NULL, 0) < 0) {
            return failed("sysctl(NET_RT_DUMP2 size)", errno);
        }
        uint8_t *data = malloc(size ? size : 1);
        if (!data) {
            return failed("malloc(NET_RT_DUMP2)", errno);
        }
        if (sysctl(mib, 6, data, &size, NULL, 0) == 0) {
            bool ok = decode_dump(out, data, size, family);
            free(data);
            return ok;
        }
        int error = errno;
        free(data);
        if (error != ENOMEM || attempt == 5) {
            return failed("sysctl(NET_RT_DUMP2 data)", error);
        }
    }
}

static bool am4_dropped(const struct route_entry *r) {
    return (r->flags & RTF_WASCLONED) && (r->parentflags & RTF_PRCLONING);
}

static void format_flags(int flags, char *buf) {
    static const struct { int bit; char ch; } map[] = {
        {RTF_UP,'U'}, {RTF_GATEWAY,'G'}, {RTF_HOST,'H'}, {RTF_REJECT,'R'}, {RTF_STATIC,'S'},
        {RTF_BLACKHOLE,'B'}, {RTF_CLONING,'C'}, {RTF_PRCLONING,'c'}, {RTF_WASCLONED,'W'},
        {RTF_LLINFO,'L'}, {RTF_IFSCOPE,'I'}
    };
    char *p = buf;
    for (size_t i = 0; i < sizeof(map) / sizeof(*map); ++i) {
        if (flags & map[i].bit) {
            *p++ = map[i].ch;
        }
    }
    if (p == buf) {
        *p++ = '-';
    }
    *p = '\0';
}

static bool print_entry(const struct route_entry *r) {
    char dest[INET6_ADDRSTRLEN], gw[INET_ADDRSTRLEN] = "-", iface[IFNAMSIZ], flags[16], parents[16];
    if (!inet_ntop(r->family, &r->dst, dest, sizeof(dest))) {
        return failed("inet_ntop(destination)", errno);
    }
    if (!if_indextoname(r->index, iface)) {
        return failed("if_indextoname", errno);
    }
    if (r->gw_family == AF_INET) {
        if (!inet_ntop(AF_INET, &r->gw.v4, gw, sizeof(gw))) {
            return failed("inet_ntop(gateway)", errno);
        }
    } else if (r->gw_family == AF_LINK) {
        if (r->lladdr) {
            strlcpy(gw, "lladdr", sizeof(gw));
        } else {
            snprintf(gw, sizeof(gw), "link#%u", r->link_index);
        }
    }
    format_flags(r->flags, flags);
    format_flags(r->parentflags, parents);
    printf("dump dst=%s/%d if=%s gw=%s flags=0x%x(%s) parentflags=0x%x(%s) am4_dropped=%s\n",
           dest, r->prefix, iface, gw, r->flags, flags, r->parentflags, parents, am4_dropped(r) ? "yes" : "no");
    return true;
}

static struct route_entry transport_tuple(struct in_addr address, struct in_addr gw, unsigned index) {
    return (struct route_entry){ .family = AF_INET, .prefix = 32, .dst.v4 = address,
        .gw_family = AF_INET, .gw.v4 = gw, .index = index,
        .flags = RTF_UP | RTF_STATIC | RTF_GATEWAY | RTF_HOST | RTF_IFSCOPE };
}

static bool tuple_matches(const struct route_entry *r, const struct route_entry *expected) {
    int mask = RTF_UP | RTF_STATIC | RTF_GATEWAY | RTF_HOST | RTF_REJECT | RTF_BLACKHOLE | RTF_WASCLONED | RTF_IFSCOPE;
    if ((r->flags & mask) != expected->flags || r->index != expected->index || r->gw_family != expected->gw_family) {
        return false;
    }
    if (r->gw_family == AF_LINK) {
        return !r->lladdr && r->link_index == expected->index;
    }
    return memcmp(&r->gw, &expected->gw, ip_size(r->gw_family)) == 0;
}

struct route_counts {
    size_t entries, surviving, keys, exact, statics, clones;
};

enum dump_display { ALL_ENTRIES, REPLACEMENTS };

static bool inspect_routes(const struct route_entry *expected, enum dump_display display, struct route_counts *counts) {
    struct route_dump dump;
    if (!dump_routes(expected->family, &dump)) {
        return false;
    }
    struct route_counts found = {0};
    for (size_t i = 0; i < dump.count; ++i) {
        const struct route_entry *r = &dump.entries[i];
        if (r->prefix != expected->prefix || memcmp(&r->dst, &expected->dst, ip_size(r->family)) != 0) {
            continue;
        }
        ++found.entries;
        found.surviving += !am4_dropped(r);
        bool key = !((r->flags ^ expected->flags) & RTF_IFSCOPE) &&
                   (!(r->flags & RTF_IFSCOPE) || r->index == expected->index);
        bool exact = key && tuple_matches(r, expected);
        if (key) {
            ++found.keys;
            found.exact += exact;
            found.statics += (r->flags & RTF_STATIC) != 0;
            found.clones += (r->flags & RTF_WASCLONED) != 0;
        }
        if ((display == ALL_ENTRIES || (display == REPLACEMENTS && key && !exact)) && !print_entry(r)) {
            free(dump.entries);
            return false;
        }
    }
    free(dump.entries);
    *counts = found;
    return true;
}

#endif
