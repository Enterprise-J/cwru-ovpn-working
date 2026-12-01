#include "probe_common.h"
#include <net/if_utun.h>
#include <net/if_var.h>
#include <netinet6/in6_var.h>
#include <netinet6/nd6.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/sockio.h>
#include <sys/sys_domain.h>

static void request_stop(int signo) {
    stopped = signo;
}

static bool install_handlers(void) {
    struct sigaction action = { .sa_handler = request_stop };
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) || sigaction(SIGTERM, &action, NULL) || sigaction(SIGHUP, &action, NULL)) {
        return failed("sigaction(stop)", errno);
    }
    action.sa_handler = SIG_IGN;
    return sigaction(SIGPIPE, &action, NULL) == 0 || failed("sigaction(SIGPIPE)", errno);
}

static int control_socket(int domain, int protocol) {
    int fd = socket(domain, SOCK_DGRAM, protocol);
    if (fd < 0) {
        failed("socket(utun control)", errno);
    } else {
        int flags = fcntl(fd, F_GETFD);
        if (flags < 0 || fcntl(fd, F_SETFD, flags | FD_CLOEXEC) < 0) {
            failed("fcntl(FD_CLOEXEC)", errno);
            close(fd);
            return -1;
        }
    }
    return fd;
}

static int open_utun_fd(char *name, size_t name_size) {
    for (unsigned unit = 1; unit <= 256 && !stopped; ++unit) {
        int fd = control_socket(PF_SYSTEM, SYSPROTO_CONTROL);
        if (fd < 0) {
            return -1;
        }
        struct ctl_info info = { .ctl_name = UTUN_CONTROL_NAME };
        if (ioctl(fd, CTLIOCGINFO, &info) < 0) {
            failed("ioctl(CTLIOCGINFO)", errno);
            close(fd);
            return -1;
        }
        struct sockaddr_ctl addr = { .sc_len = sizeof(addr), .sc_family = AF_SYSTEM,
            .ss_sysaddr = AF_SYS_CONTROL, .sc_id = info.ctl_id, .sc_unit = unit };
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
            int error = errno;
            close(fd);
            if (error == EBUSY) {
                continue;
            }
            failed("connect(utun)", error);
            return -1;
        }
        socklen_t size = (socklen_t)name_size;
        if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &size) < 0) {
            failed("getsockopt(UTUN_OPT_IFNAME)", errno);
            close(fd);
            return -1;
        }
        return fd;
    }
    failed("open utun", stopped ? EINTR : EBUSY);
    return -1;
}

static int open_configured_utun(char *name, size_t name_size, unsigned int *out_index) {
    int utun_fd = open_utun_fd(name, name_size);
    if (utun_fd < 0) {
        return -1;
    }
    int fd4 = control_socket(AF_INET, 0);
    int fd6 = -1;
    if (fd4 < 0) {
        goto fail;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
    ifr.ifr_mtu = 1420;
    if (ioctl(fd4, SIOCSIFMTU, &ifr) != 0) {
        fprintf(stderr, "SIOCSIFMTU failed: %s\n", strerror(errno));
        goto fail;
    }

    struct sockaddr_in v4_local;
    struct sockaddr_in v4_peer;
    struct sockaddr_in v4_mask;
    memset(&v4_local, 0, sizeof(v4_local));
    memset(&v4_peer, 0, sizeof(v4_peer));
    memset(&v4_mask, 0, sizeof(v4_mask));
    v4_local.sin_len = sizeof(v4_local);
    v4_local.sin_family = AF_INET;
    inet_pton(AF_INET, "198.51.100.2", &v4_local.sin_addr);
    v4_peer.sin_len = sizeof(v4_peer);
    v4_peer.sin_family = AF_INET;
    inet_pton(AF_INET, "198.51.100.1", &v4_peer.sin_addr);
    v4_mask.sin_len = sizeof(v4_mask);
    v4_mask.sin_family = AF_INET;
    v4_mask.sin_addr.s_addr = htonl(0xfffffffcu);

    struct ifaliasreq ifra;
    memset(&ifra, 0, sizeof(ifra));
    strlcpy(ifra.ifra_name, name, sizeof(ifra.ifra_name));
    memcpy(&ifra.ifra_addr, &v4_local, sizeof(v4_local));
    memcpy(&ifra.ifra_broadaddr, &v4_peer, sizeof(v4_peer));
    memcpy(&ifra.ifra_mask, &v4_mask, sizeof(v4_mask));
    if (ioctl(fd4, SIOCAIFADDR, &ifra) != 0) {
        fprintf(stderr, "SIOCAIFADDR failed: %s\n", strerror(errno));
        goto fail;
    }

    fd6 = control_socket(AF_INET6, 0);
    if (fd6 < 0) {
        goto fail;
    }
    struct in6_aliasreq in6ra;
    memset(&in6ra, 0, sizeof(in6ra));
    strlcpy(in6ra.ifra_name, name, sizeof(in6ra.ifra_name));
    in6ra.ifra_addr.sin6_len = sizeof(in6ra.ifra_addr);
    in6ra.ifra_addr.sin6_family = AF_INET6;
    inet_pton(AF_INET6, "2001:db8:0:ffff::2", &in6ra.ifra_addr.sin6_addr);
    in6ra.ifra_prefixmask.sin6_len = sizeof(in6ra.ifra_prefixmask);
    in6ra.ifra_prefixmask.sin6_family = AF_INET6;
    memset(&in6ra.ifra_prefixmask.sin6_addr, 0xff, 8);
    in6ra.ifra_lifetime.ia6t_vltime = ND6_INFINITE_LIFETIME;
    in6ra.ifra_lifetime.ia6t_pltime = ND6_INFINITE_LIFETIME;
    if (ioctl(fd6, SIOCAIFADDR_IN6, &in6ra) != 0) {
        fprintf(stderr, "SIOCAIFADDR_IN6 failed: %s\n", strerror(errno));
        goto fail;
    }

    memset(&ifr, 0, sizeof(ifr));
    strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
    if (ioctl(fd4, SIOCGIFFLAGS, &ifr) != 0) {
        fprintf(stderr, "SIOCGIFFLAGS failed: %s\n", strerror(errno));
        goto fail;
    }
    ifr.ifr_flags |= IFF_UP;
    if (ioctl(fd4, SIOCSIFFLAGS, &ifr) != 0) {
        fprintf(stderr, "SIOCSIFFLAGS failed: %s\n", strerror(errno));
        goto fail;
    }

    unsigned int idx = if_nametoindex(name);
    if (idx == 0) {
        failed("if_nametoindex(utun)", errno);
        goto fail;
    }
    if (out_index) {
        *out_index = idx;
    }
    close(fd6);
    close(fd4);
    return utun_fd;

fail:
    if (fd6 >= 0) {
        close(fd6);
    }
    if (fd4 >= 0) {
        close(fd4);
    }
    close(utun_fd);
    return -1;
}

static bool verify_v2(const char *name, unsigned expected_idx) {
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) != 0) {
        fprintf(stderr, "V2: getifaddrs failed: %s\n", strerror(errno));
        return false;
    }
    struct in_addr exp_v4;
    struct in_addr exp_peer;
    struct in6_addr exp_v6;
    struct in6_addr exp_v6_mask;
    inet_pton(AF_INET, "198.51.100.2", &exp_v4);
    inet_pton(AF_INET, "198.51.100.1", &exp_peer);
    uint32_t exp_mask = htonl(0xfffffffcu);
    inet_pton(AF_INET6, "2001:db8:0:ffff::2", &exp_v6);
    memset(&exp_v6_mask, 0, sizeof(exp_v6_mask));
    memset(&exp_v6_mask, 0xff, 8);

    bool seen_link = false;
    bool seen_v4 = false;
    bool seen_v6 = false;
    for (struct ifaddrs *ifa = ifas; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_name == NULL || strcmp(ifa->ifa_name, name) != 0 || ifa->ifa_addr == NULL) {
            continue;
        }
        if (ifa->ifa_addr->sa_family == AF_LINK) {
            const struct sockaddr_dl *sdl = (const struct sockaddr_dl *)ifa->ifa_addr;
            const struct if_data *data = (const struct if_data *)ifa->ifa_data;
            if ((ifa->ifa_flags & IFF_UP) != 0 &&
                sdl->sdl_index == expected_idx &&
                data != NULL &&
                data->ifi_mtu == 1420) {
                seen_link = true;
            }
        } else if (ifa->ifa_addr->sa_family == AF_INET) {
            const struct sockaddr_in *addr = (const struct sockaddr_in *)ifa->ifa_addr;
            const struct sockaddr_in *dst = (const struct sockaddr_in *)ifa->ifa_dstaddr;
            const struct sockaddr_in *mask = (const struct sockaddr_in *)ifa->ifa_netmask;
            if (dst != NULL && mask != NULL &&
                addr->sin_addr.s_addr == exp_v4.s_addr &&
                dst->sin_addr.s_addr == exp_peer.s_addr &&
                mask->sin_addr.s_addr == exp_mask) {
                seen_v4 = true;
            }
        } else if (ifa->ifa_addr->sa_family == AF_INET6) {
            const struct sockaddr_in6 *addr = (const struct sockaddr_in6 *)ifa->ifa_addr;
            const struct sockaddr_in6 *mask = (const struct sockaddr_in6 *)ifa->ifa_netmask;
            if (mask != NULL &&
                memcmp(&addr->sin6_addr, &exp_v6, sizeof(exp_v6)) == 0 &&
                memcmp(&mask->sin6_addr, &exp_v6_mask, sizeof(exp_v6_mask)) == 0) {
                seen_v6 = true;
            }
        }
    }
    freeifaddrs(ifas);
    if (!seen_link || !seen_v4 || !seen_v6) {
        fprintf(stderr, "V2: verification failed link=%d v4=%d v6=%d\n",
                seen_link ? 1 : 0, seen_v4 ? 1 : 0, seen_v6 ? 1 : 0);
        return false;
    }
    return true;
}

static bool copy_interface_sdl(const char *ifname, struct sockaddr_storage *out) {
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) != 0) {
        return failed("getifaddrs", errno);
    }
    bool found = false;
    for (struct ifaddrs *ifa = ifas; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_name != NULL &&
            strcmp(ifa->ifa_name, ifname) == 0 &&
            ifa->ifa_addr != NULL &&
            ifa->ifa_addr->sa_family == AF_LINK &&
            ifa->ifa_addr->sa_len >= offsetof(struct sockaddr_dl, sdl_data) &&
            ifa->ifa_addr->sa_len <= sizeof(*out)) {
            memset(out, 0, sizeof(*out));
            memcpy(out, ifa->ifa_addr, ifa->ifa_addr->sa_len);
            found = true;
            break;
        }
    }
    freeifaddrs(ifas);
    return found || failed("utun sockaddr_dl", ENXIO);
}

union socket_address {
    struct sockaddr sa;
    struct sockaddr_in v4;
    struct sockaddr_in6 v6;
};

static union socket_address ip_sockaddr(int family, union ip ip) {
    union socket_address addr = {0};
    if (family == AF_INET) {
        addr.v4 = (struct sockaddr_in){ .sin_len = sizeof(addr.v4), .sin_family = AF_INET, .sin_addr = ip.v4 };
    } else {
        addr.v6 = (struct sockaddr_in6){ .sin6_len = sizeof(addr.v6), .sin6_family = AF_INET6, .sin6_addr = ip.v6 };
    }
    return addr;
}

struct probe_route {
    struct route_entry tuple;
    const struct sockaddr *link;
    const char *iface;
    bool added;
};

static struct probe_route interface_route(const char *iface, unsigned index, const struct sockaddr_storage *link,
                                          int family, const char *dst, int prefix, int extra_flags) {
    struct probe_route route = { .iface = iface, .link = (const struct sockaddr *)link,
        .tuple = { .family = family, .prefix = prefix, .index = index,
                   .gw_family = AF_LINK, .flags = RTF_UP | RTF_STATIC | extra_flags } };
    inet_pton(family, dst, &route.tuple.dst);
    return route;
}

static struct probe_route host_route(const char *iface, struct in_addr dst, struct in_addr gw, unsigned index) {
    return (struct probe_route){ .tuple = transport_tuple(dst, gw, index), .iface = iface };
}

static int write_message(int fd, struct rt_msghdr *header, const struct sockaddr *dst,
                         const struct sockaddr *gw, const struct sockaddr *mask) {
    uint8_t bytes[sizeof(*header) + 3 * sizeof(struct sockaddr_storage)] = {0};
    const struct sockaddr *addresses[] = { dst, gw, mask };
    size_t size = sizeof(*header);
    for (size_t i = 0; i < 3; ++i) {
        const struct sockaddr *sa = addresses[i];
        if (sa) {
            memcpy(bytes + size, sa, sa->sa_len);
            size += sa_advance(sa->sa_len);
        }
    }
    static int sequence;
    header->rtm_version = RTM_VERSION;
    header->rtm_pid = getpid();
    header->rtm_seq = ++sequence;
    header->rtm_msglen = (unsigned short)size;
    header->rtm_addrs = RTA_DST | (gw ? RTA_GATEWAY : 0) | (mask ? RTA_NETMASK : 0);
    memcpy(bytes, header, sizeof(*header));
    ssize_t n = write(fd, bytes, size);
    if (n < 0) {
        return errno;
    }
    return (size_t)n == size ? 0 : EIO;
}

static int mutate(int fd, int type, const struct probe_route *route) {
    const struct route_entry *t = &route->tuple;
    struct rt_msghdr header = { .rtm_type = type, .rtm_flags = t->flags,
                                .rtm_index = (t->flags & RTF_IFSCOPE) ? t->index : 0 };
    union socket_address dst = ip_sockaddr(t->family, t->dst);
    union socket_address gateway;
    const struct sockaddr *gw = route->link;
    if (!gw) {
        gateway = ip_sockaddr(t->gw_family, t->gw);
        if (t->gw_family == AF_INET6) {
            gateway.v6.sin6_scope_id = t->index;
        }
        gw = &gateway.sa;
    }
    if (t->flags & RTF_HOST) {
        return write_message(fd, &header, &dst.sa, gw, NULL);
    }
    union ip bits = {0};
    for (int i = 0; i < t->prefix; ++i) {
        ((uint8_t *)&bits)[i / 8] |= (uint8_t)(0x80 >> (i % 8));
    }
    union socket_address mask = ip_sockaddr(t->family, bits);
    return write_message(fd, &header, &dst.sa, gw, &mask.sa);
}

static bool add_route(int fd, struct probe_route *route) {
    if (stopped) {
        return false;
    }
    int error = mutate(fd, RTM_ADD, route);
    route->added = error == 0;
    return !error || failed("write(RTM_ADD)", error);
}

static bool read_reply(int fd, const struct rt_msghdr *request, int64_t deadline, int family,
                       struct route_entry *reply) {
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    while (wait_until(&pfd, deadline)) {
        uint8_t bytes[2048];
        ssize_t n = read(fd, bytes, sizeof(bytes));
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) {
                continue;
            }
            return failed("read(RTM_GET)", errno);
        }
        struct rt_msghdr header;
        if ((size_t)n < sizeof(header)) {
            continue;
        }
        memcpy(&header, bytes, sizeof(header));
        if (header.rtm_type != RTM_GET || header.rtm_seq != request->rtm_seq || header.rtm_pid != request->rtm_pid) {
            continue;
        }
        if (header.rtm_version != RTM_VERSION || header.rtm_msglen < sizeof(header) || header.rtm_msglen > n) {
            return failed("RTM_GET reply header", EBADMSG);
        }
        if (header.rtm_errno) {
            return failed("RTM_GET reply", header.rtm_errno);
        }
        struct route_entry entry = { .flags = header.rtm_flags, .index = header.rtm_index };
        if (!decode_addresses(&entry, bytes + sizeof(header), header.rtm_msglen - sizeof(header), header.rtm_addrs, family)) {
            return failed("RTM_GET reply addresses", EBADMSG);
        }
        *reply = entry;
        return true;
    }
    return false;
}

static int route_socket(void) {
    int fd = socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC);
    if (fd < 0) {
        failed("socket(PF_ROUTE)", errno);
    }
    return fd;
}

static bool lookup(int family, const char *address, struct route_entry *reply) {
    if (stopped) {
        return false;
    }
    union ip ip;
    inet_pton(family, address, &ip);
    union socket_address dst = ip_sockaddr(family, ip);
    int fd = route_socket();
    if (fd < 0) {
        return false;
    }
    bool ok = false;
    int64_t start;
    if (nonblocking(fd) && monotonic_ns(&start)) {
        struct rt_msghdr header = { .rtm_type = RTM_GET };
        int error = write_message(fd, &header, &dst.sa, NULL, NULL);
        ok = error ? failed("write(RTM_GET)", error)
                   : read_reply(fd, &header, start + INT64_C(2000000000), family, reply);
    }
    close(fd);
    return ok;
}

static bool lookup_matches(int family, const char *address, unsigned index, int reject_flags) {
    struct route_entry reply;
    if (!lookup(family, address, &reply)) {
        return false;
    }
    if (reply.index != index || (reply.flags & (RTF_REJECT | RTF_BLACKHOLE)) != reject_flags) {
        fprintf(stderr, "RTM_GET %s: index=%u flags=0x%x expected index=%u reject=0x%x\n",
                address, reply.index, reply.flags, index, reject_flags);
        return false;
    }
    return true;
}

static void recovery_command(const struct probe_route *route) {
    const struct route_entry *t = &route->tuple;
    char dest[INET6_ADDRSTRLEN], gw[INET_ADDRSTRLEN];
    if (!inet_ntop(t->family, &t->dst, dest, sizeof(dest))) {
        failed("inet_ntop(recovery destination)", errno);
    } else if (t->gw_family == AF_INET) {
        if (inet_ntop(AF_INET, &t->gw.v4, gw, sizeof(gw))) {
            fprintf(stderr, "sudo route -n delete -ifscope %s -host %s %s\n", route->iface, dest, gw);
        } else {
            failed("inet_ntop(recovery gateway)", errno);
        }
    } else if (t->gw_family == AF_INET6) {
        fprintf(stderr, "sudo route -n delete -inet6 %s/%d ::1\n", dest, t->prefix);
    } else {
        fprintf(stderr, "sudo route -n delete -net %s/%d -interface %s\n", dest, t->prefix, route->iface);
    }
}

static bool verify_absent(const struct probe_route *route) {
    struct route_counts counts;
    if (inspect_routes(&route->tuple, REPLACEMENTS, &counts) && counts.exact == 0) {
        return true;
    }
    recovery_command(route);
    return false;
}

static bool cleanup_route(int fd, struct probe_route *route) {
    if (!route->added) {
        return true;
    }
    struct route_counts counts;
    if (inspect_routes(&route->tuple, REPLACEMENTS, &counts)) {
        if (!counts.exact) {
            route->added = false;
            return true;
        }
        if (counts.keys == 1) {
            int error = mutate(fd, RTM_DELETE, route);
            if (error && error != ESRCH) {
                failed("write(cleanup RTM_DELETE)", error);
            }
            bool absent = verify_absent(route);
            route->added = !absent;
            return absent && (!error || error == ESRCH);
        }
    }
    recovery_command(route);
    return false;
}

static bool expect_tuple(const struct probe_route *route, size_t exact) {
    struct route_counts counts;
    if (stopped || !inspect_routes(&route->tuple, REPLACEMENTS, &counts)) {
        return false;
    }
    if (counts.exact != exact || (exact && counts.keys != 1)) {
        fprintf(stderr, "route dump: key=%zu exact=%zu expected=%zu\n", counts.keys, counts.exact, exact);
        return false;
    }
    return true;
}

static bool read_family(int family, const char *loopback, unsigned index, size_t *count) {
    struct route_dump dump;
    if (!dump_routes(family, &dump)) {
        return false;
    }
    *count = 0;
    for (size_t i = 0; i < dump.count; ++i) {
        *count += !am4_dropped(&dump.entries[i]);
    }
    free(dump.entries);
    if (!*count) {
        fprintf(stderr, "no routes for family %d\n", family);
        return false;
    }
    return lookup_matches(family, loopback, index, 0);
}

static int gate_unprivileged(void) {
    if (geteuid() == 0) {
        puts("V4 READ NOT TESTED");
        return 1;
    }
    unsigned lo = if_nametoindex("lo0");
    size_t v4, v6;
    if (!lo) {
        failed("if_nametoindex(lo0)", errno);
        return 1;
    }
    if (!read_family(AF_INET, "127.0.0.1", lo, &v4) || !read_family(AF_INET6, "::1", lo, &v6)) {
        return 1;
    }
    printf("V4 READ PASS (v4_entries=%zu v6_entries=%zu)\n", v4, v6);
    return 0;
}

static bool measure_write(int fd, int type, struct probe_route *route, int expected) {
    if (stopped) {
        return false;
    }
    int result = mutate(fd, type, route);
    if (result != expected) {
        fprintf(stderr, "write(%s): errno=%d (%s), expected %d\n",
                type == RTM_ADD ? "RTM_ADD" : "RTM_DELETE", result, strerror(result), expected);
        return false;
    }
    return true;
}

static bool interface_cases(int fd, const char *iface, unsigned index, const struct sockaddr_storage *link) {
    struct probe_route net = interface_route(iface, index, link, AF_INET, "198.51.100.0", 24, 0);
    struct probe_route host = interface_route(iface, index, link, AF_INET, "198.51.100.99", 32, RTF_HOST);
    struct probe_route scoped = interface_route(iface, index, link, AF_INET, "198.51.100.128", 25, RTF_IFSCOPE);
    struct probe_route v6 = interface_route(iface, index, link, AF_INET6, "2001:db8:1::", 48, 0);
    if (!add_route(fd, &net) || !measure_write(fd, RTM_ADD, &net, EEXIST) || !expect_tuple(&net, 1) ||
        !lookup_matches(AF_INET, "198.51.100.42", index, 0) || !measure_write(fd, RTM_DELETE, &net, 0) ||
        !measure_write(fd, RTM_DELETE, &net, ESRCH) || !expect_tuple(&net, 0)) {
        return false;
    }
    if (!add_route(fd, &host) || !expect_tuple(&host, 1) || !measure_write(fd, RTM_DELETE, &host, 0)) {
        return false;
    }
    if (!add_route(fd, &scoped) || !expect_tuple(&scoped, 1) || !measure_write(fd, RTM_DELETE, &scoped, 0) ||
        !expect_tuple(&scoped, 0)) {
        return false;
    }
    return add_route(fd, &v6) && expect_tuple(&v6, 1) && lookup_matches(AF_INET6, "2001:db8:1::42", index, 0) &&
           measure_write(fd, RTM_DELETE, &v6, 0);
}

static bool gateway_case(int fd) {
    const char *address = "203.0.113.10";
    struct route_entry reply;
    if (!lookup(AF_INET, address, &reply) || !reply.index || reply.gw_family != AF_INET ||
        (reply.flags & (RTF_GATEWAY | RTF_REJECT | RTF_BLACKHOLE)) != RTF_GATEWAY) {
        fprintf(stderr, "no IPv4 route with a gateway for 203.0.113.10\n");
        return false;
    }
    char iface[IFNAMSIZ];
    if (!if_indextoname(reply.index, iface)) {
        return failed("if_indextoname", errno);
    }
    struct in_addr dst;
    inet_pton(AF_INET, address, &dst);
    struct probe_route route = host_route(iface, dst, reply.gw.v4, reply.index);
    if (!add_route(fd, &route)) {
        return false;
    }
    if (!expect_tuple(&route, 1) || !measure_write(fd, RTM_DELETE, &route, 0)) {
        cleanup_route(fd, &route);
        return false;
    }
    route.added = false;
    return verify_absent(&route);
}

static bool run_v4(int fd, const char *iface, unsigned index) {
    struct sockaddr_storage link;
    if (!copy_interface_sdl(iface, &link) || !interface_cases(fd, iface, index, &link) || stopped) {
        return false;
    }
    unsigned lo = if_nametoindex("lo0");
    if (!lo) {
        return failed("if_nametoindex(lo0)", errno);
    }
    struct probe_route reject = { .iface = "lo0",
        .tuple = { .family = AF_INET6, .prefix = 48, .index = lo, .gw_family = AF_INET6,
                   .gw.v6 = in6addr_loopback, .flags = RTF_UP | RTF_STATIC | RTF_GATEWAY | RTF_REJECT } };
    inet_pton(AF_INET6, "2001:db8:ffff::", &reject.tuple.dst.v6);
    bool measured = add_route(fd, &reject) && expect_tuple(&reject, 1) &&
                    lookup_matches(AF_INET6, "2001:db8:ffff::1", lo, RTF_REJECT);
    return cleanup_route(fd, &reject) && measured && !stopped && gateway_case(fd);
}

static int gate(void) {
    char iface[IFNAMSIZ];
    unsigned index;
    int utun = open_configured_utun(iface, sizeof(iface), &index);
    if (utun < 0) {
        return 1;
    }
    bool ok = false;
    if (!stopped && verify_v2(iface, index) && !stopped) {
        printf("V2 PASS (%s index=%u)\n", iface, index);
        int fd = route_socket();
        if (fd >= 0) {
            ok = run_v4(fd, iface, index);
            close(fd);
        }
    }
    close(utun);
    if (ok && !stopped) {
        puts("V4 PASS");
    }
    return ok && !stopped ? 0 : 1;
}

static bool send_byte(int fd, const char *operation) {
    ssize_t n = send(fd, "", 1, 0);
    return n == 1 || failed(operation, n < 0 ? errno : EIO);
}

static bool across_halves(const struct endpoint *ep, int fd, struct probe_route halves[2]) {
    int udp = bound_connect(ep, SOCK_DGRAM);
    if (udp < 0) {
        return false;
    }
    int tcp = stopped ? -1 : bound_connect(ep, SOCK_STREAM);
    int64_t start;
    bool ok = tcp >= 0 && add_route(fd, &halves[0]) && add_route(fd, &halves[1]) &&
              !stopped && send_byte(udp, "UDP send") && send_byte(tcp, "TCP send") &&
              monotonic_ns(&start) && wait_until(NULL, start + INT64_C(1000000000)) && socket_error(tcp);
    if (ok) {
        puts("udp_send=1 tcp_send=1 tcp_so_error=0");
    }
    if (tcp >= 0) {
        close(tcp);
    }
    close(udp);
    return ok;
}

static bool unbound_connect(const struct endpoint *ep) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return failed("unbound UDP socket", errno);
    }
    bool ok = false;
    struct sockaddr_in local;
    socklen_t size = sizeof(local);
    char address[INET_ADDRSTRLEN];
    if (connect(fd, (const struct sockaddr *)&ep->remote, sizeof(ep->remote)) < 0) {
        failed("unbound UDP connect", errno);
    } else if (getsockname(fd, (struct sockaddr *)&local, &size) < 0) {
        failed("unbound getsockname", errno);
    } else if (!inet_ntop(AF_INET, &local.sin_addr, address, sizeof(address))) {
        failed("inet_ntop(unbound local)", errno);
    } else {
        printf("unbound udp local=%s\n", address);
        ok = strcmp(address, "198.51.100.2") == 0;
    }
    close(fd);
    return ok;
}

static bool verdict(char part, bool passed) {
    bool ok = passed && !stopped;
    printf("V11 %c %s\n", part, ok ? "PASS" : "FAIL");
    return ok;
}

static int transport(const struct endpoint *ep, struct in_addr gateway) {
    struct probe_route route = host_route(ep->iface, ep->remote.sin_addr, gateway, ep->index);
    struct probe_route halves[2] = {0};
    int utun = -1, fd = -1, clone_socket = -1;
    bool passed = false;
    struct route_counts counts;
    puts("step 1 (preflight):");
    if (stopped || !inspect_routes(&route.tuple, ALL_ENTRIES, &counts)) {
        goto cleanup;
    }
    if (counts.statics) {
        fprintf(stderr, "refusing to start: static scoped route for %s/32 on %s\n", ep->address, ep->iface);
        if (counts.exact) {
            recovery_command(&route);
        }
        goto cleanup;
    }
    char iface[IFNAMSIZ];
    unsigned index;
    struct sockaddr_storage link;
    if (stopped || (utun = open_configured_utun(iface, sizeof(iface), &index)) < 0 ||
        !copy_interface_sdl(iface, &link) || (fd = route_socket()) < 0 || stopped) {
        goto cleanup;
    }
    halves[0] = interface_route(iface, index, &link, AF_INET, "0.0.0.0", 1, 0);
    halves[1] = interface_route(iface, index, &link, AF_INET, "128.0.0.0", 1, 0);

    puts("step 2 (bound UDP before add):");
    clone_socket = bound_connect(ep, SOCK_DGRAM);
    if (stopped || !inspect_routes(&route.tuple, ALL_ENTRIES, &counts) || clone_socket < 0) {
        goto cleanup;
    }
    bool had_clone = counts.clones > 0;
    bool added = add_route(fd, &route);
    if (stopped) {
        goto cleanup;
    }
    puts("step 3 (after add):");
    if (!verdict('A', inspect_routes(&route.tuple, ALL_ENTRIES, &counts) && added && counts.exact > 0) || stopped) {
        goto cleanup;
    }

    puts("step 4 (clone replacement):");
    bool observed = inspect_routes(&route.tuple, ALL_ENTRIES, &counts);
    close(clone_socket);
    clone_socket = -1;
    if (!observed || had_clone) {
        if (!verdict('E', observed && counts.keys == 1 && counts.exact == 1)) {
            goto cleanup;
        }
    } else {
        puts("V11 E NOT TESTED");
    }
    if (stopped) {
        goto cleanup;
    }

    puts("step 5 (existing bound sockets across halves):");
    bool across = across_halves(ep, fd, halves);
    if (stopped || !verdict('D', inspect_routes(&route.tuple, ALL_ENTRIES, &counts) && across) || stopped) {
        goto cleanup;
    }

    puts("step 6 (new bound sockets with halves):");
    int udp = bound_connect(ep, SOCK_DGRAM);
    int tcp = stopped ? -1 : bound_connect(ep, SOCK_STREAM);
    observed = !stopped && inspect_routes(&route.tuple, ALL_ENTRIES, &counts);
    if (udp >= 0) {
        close(udp);
    }
    if (tcp >= 0) {
        close(tcp);
    }
    if (!verdict('B', observed && udp >= 0 && tcp >= 0 && counts.surviving == 1 && counts.exact == 1) || stopped) {
        goto cleanup;
    }

    puts("step 7 (unbound UDP and lookup):");
    bool unbound = unbound_connect(ep);
    struct route_entry reply;
    bool looked_up = lookup(AF_INET, ep->address, &reply);
    if (looked_up) {
        printf("rtm_get ifindex=%u expected=%u\n", reply.index, index);
        looked_up = reply.index == index;
    }
    passed = !stopped && verdict('C', inspect_routes(&route.tuple, ALL_ENTRIES, &counts) && unbound && looked_up) && had_clone;

cleanup:
    puts("step 8 (cleanup):");
    if (clone_socket >= 0) {
        close(clone_socket);
    }
    bool clean = cleanup_route(fd, &halves[0]);
    clean = cleanup_route(fd, &halves[1]) && clean;
    clean = cleanup_route(fd, &route) && clean;
    clean = inspect_routes(&route.tuple, ALL_ENTRIES, &counts) && clean;
    if (fd >= 0) {
        close(fd);
    }
    if (utun >= 0) {
        close(utun);
    }
    bool ok = passed && clean && !stopped;
    puts(ok ? "V11 PASS" : "V11 FAIL");
    return ok && !stopped ? 0 : 1;
}

static int hold(void) {
    char name[IFNAMSIZ];
    int utun = open_configured_utun(name, sizeof(name), NULL);
    if (utun < 0) {
        return 1;
    }
    puts(name);
    fflush(stdout);
    char discard[64];
    ssize_t n;
    do {
        n = read(STDIN_FILENO, discard, sizeof(discard));
    } while (n > 0);
    if (n < 0) {
        failed("read(stdin)", errno);
    }
    close(utun);
    return n == 0 ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "gate") == 0) {
        return install_handlers() ? gate() : 1;
    }
    if (argc == 3 && strcmp(argv[1], "gate") == 0 && strcmp(argv[2], "--unprivileged") == 0) {
        return gate_unprivileged();
    }
    if (argc == 2 && strcmp(argv[1], "hold") == 0) {
        return hold();
    }
    if ((argc == 5 || argc == 6) && strcmp(argv[1], "transport") == 0) {
        if (!install_handlers()) {
            return 1;
        }
        uint16_t port = 443;
        struct in_addr gateway;
        if (argc == 6 && !parse_port(argv[5], &port)) {
            return 2;
        }
        if (!parse_ipv4(argv[3], &gateway, "GATEWAY")) {
            return 2;
        }
        struct endpoint ep;
        if (!endpoint_init(&ep, argv[2], argv[4], port)) {
            return 1;
        }
        unsigned first = ntohl(ep.remote.sin_addr.s_addr) >> 24;
        if (!first || first == 127 || first >= 224) {
            failed("invalid transport ADDRESS", EINVAL);
            return 2;
        }
        return stopped ? 1 : transport(&ep, gateway);
    }
    fprintf(stderr, "usage: route_probe gate [--unprivileged] | hold | transport IFACE GATEWAY ADDRESS [PORT]\n");
    return 2;
}
