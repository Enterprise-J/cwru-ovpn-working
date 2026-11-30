#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_utun.h>
#include <net/if_var.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet6/in6_var.h>
#include <netinet6/nd6.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/sys_domain.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void handle_stop_signal(int signo) {
    (void)signo;
    g_stop = 1;
}

static size_t sa_advance(uint8_t sa_len) {
    return sa_len == 0 ? 4u : ((size_t)sa_len + 3u) & ~(size_t)3u;
}

static int set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
}

static uint32_t ipv4_mask_from_prefix(unsigned int prefix) {
    if (prefix == 0) {
        return 0;
    }
    if (prefix >= 32) {
        return htonl(0xffffffffu);
    }
    return htonl(0xffffffffu << (32u - prefix));
}

static void ipv6_mask_from_prefix(unsigned int prefix, struct in6_addr *mask) {
    memset(mask, 0, sizeof(*mask));
    unsigned int full_bytes = prefix / 8u;
    unsigned int rem_bits = prefix % 8u;
    if (full_bytes > 16u) {
        full_bytes = 16u;
        rem_bits = 0;
    }
    if (full_bytes > 0) {
        memset(mask->s6_addr, 0xff, full_bytes);
    }
    if (rem_bits > 0 && full_bytes < 16u) {
        mask->s6_addr[full_bytes] = (uint8_t)(0xffu << (8u - rem_bits));
    }
}

static int prefix_from_ipv4_mask(uint32_t mask_net) {
    uint32_t mask = ntohl(mask_net);
    int prefix = 0;
    bool seen_zero = false;
    for (int bit = 31; bit >= 0; --bit) {
        if ((mask & (1u << bit)) != 0) {
            if (seen_zero) {
                return -1;
            }
            ++prefix;
        } else {
            seen_zero = true;
        }
    }
    return prefix;
}

static int prefix_from_ipv6_mask(const struct in6_addr *mask) {
    int prefix = 0;
    bool seen_zero = false;
    for (int i = 0; i < 16; ++i) {
        for (int bit = 7; bit >= 0; --bit) {
            if ((mask->s6_addr[i] & (1u << bit)) != 0) {
                if (seen_zero) {
                    return -1;
                }
                ++prefix;
            } else {
                seen_zero = true;
            }
        }
    }
    return prefix;
}

static void clear_ipv6_embedded_scope(struct in6_addr *addr) {
    if (IN6_IS_ADDR_LINKLOCAL(addr)) {
        addr->s6_addr[2] = 0;
        addr->s6_addr[3] = 0;
    }
}

static void format_flags(int flags, char *buf, size_t buf_size) {
    size_t pos = 0;
    const struct { int bit; char ch; } map[] = {
        { RTF_UP, 'U' },
        { RTF_GATEWAY, 'G' },
        { RTF_HOST, 'H' },
        { RTF_REJECT, 'R' },
        { RTF_STATIC, 'S' },
        { RTF_BLACKHOLE, 'B' },
        { RTF_CLONING, 'C' },
        { RTF_PRCLONING, 'c' },
        { RTF_WASCLONED, 'W' },
        { RTF_LLINFO, 'L' },
        { RTF_IFSCOPE, 'I' }
    };
    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); ++i) {
        if ((flags & map[i].bit) != 0 && pos + 1 < buf_size) {
            buf[pos++] = map[i].ch;
        }
    }
    if (pos == 0 && buf_size > 1) {
        buf[pos++] = '-';
    }
    buf[pos] = '\0';
}

static bool collect_iface_ipv4(const char *iface, struct in_addr *out, size_t cap, size_t *out_count) {
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) != 0) {
        return false;
    }
    size_t count = 0;
    for (struct ifaddrs *ifa = ifas; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_name != NULL &&
            strcmp(ifa->ifa_name, iface) == 0 &&
            ifa->ifa_addr != NULL &&
            ifa->ifa_addr->sa_family == AF_INET &&
            count < cap) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
            out[count++] = sin->sin_addr;
        }
    }
    freeifaddrs(ifas);
    *out_count = count;
    return count > 0;
}

static bool contains_ipv4(const struct in_addr *addrs, size_t count, struct in_addr target) {
    for (size_t i = 0; i < count; ++i) {
        if (addrs[i].s_addr == target.s_addr) {
            return true;
        }
    }
    return false;
}

static int connect_tcp_with_timeout(int fd, const struct sockaddr_in *dst, int timeout_ms) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) {
        return errno;
    }
    int rc = connect(fd, (const struct sockaddr *)dst, sizeof(*dst));
    if (rc == 0) {
        return 0;
    }
    if (errno != EINPROGRESS) {
        return errno;
    }
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLOUT;
    pfd.revents = 0;
    int prc;
    do {
        prc = poll(&pfd, 1, timeout_ms);
    } while (prc < 0 && errno == EINTR);
    if (prc == 0) {
        return ETIMEDOUT;
    }
    if (prc < 0) {
        return errno;
    }
    int so_err = 0;
    socklen_t so_len = sizeof(so_err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0) {
        return errno;
    }
    return so_err;
}

static int open_utun_fd(char *name, size_t name_size) {
    for (int unit = 0; unit < 256; ++unit) {
        int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
        if (fd < 0) {
            return -1;
        }
        if (set_cloexec(fd) != 0) {
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        struct ctl_info ci;
        memset(&ci, 0, sizeof(ci));
        strlcpy(ci.ctl_name, UTUN_CONTROL_NAME, sizeof(ci.ctl_name));
        if (ioctl(fd, CTLIOCGINFO, &ci) != 0) {
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        struct sockaddr_ctl sc;
        memset(&sc, 0, sizeof(sc));
        sc.sc_len = sizeof(sc);
        sc.sc_family = AF_SYSTEM;
        sc.ss_sysaddr = AF_SYS_CONTROL;
        sc.sc_id = ci.ctl_id;
        sc.sc_unit = (u_int32_t)(unit + 1);
        if (connect(fd, (struct sockaddr *)&sc, sizeof(sc)) != 0) {
            int saved = errno;
            close(fd);
            if (saved == EBUSY) {
                continue;
            }
            errno = saved;
            return -1;
        }
        socklen_t optlen = (socklen_t)name_size;
        if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &optlen) != 0) {
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        return fd;
    }
    errno = EBUSY;
    return -1;
}

static int open_configured_utun(char *name, size_t name_size, unsigned int *out_index) {
    int utun_fd = open_utun_fd(name, name_size);
    if (utun_fd < 0) {
        fprintf(stderr, "utun_open failed: %s\n", strerror(errno));
        return -1;
    }
    int fd4 = socket(AF_INET, SOCK_DGRAM, 0);
    int fd6 = -1;
    if (fd4 < 0 || set_cloexec(fd4) != 0) {
        fprintf(stderr, "AF_INET control socket failed: %s\n", strerror(errno));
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
    v4_mask.sin_addr.s_addr = ipv4_mask_from_prefix(30);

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

    fd6 = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd6 < 0 || set_cloexec(fd6) != 0) {
        fprintf(stderr, "AF_INET6 control socket failed: %s\n", strerror(errno));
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
    ipv6_mask_from_prefix(64, &in6ra.ifra_prefixmask.sin6_addr);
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
        fprintf(stderr, "if_nametoindex(%s) returned 0\n", name);
        goto fail;
    }
    *out_index = idx;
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

static bool verify_v2(const char *name, unsigned int expected_idx) {
    int fd4 = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd4 < 0) {
        fprintf(stderr, "V2: socket failed: %s\n", strerror(errno));
        return false;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
    if (ioctl(fd4, SIOCGIFFLAGS, &ifr) != 0 || (ifr.ifr_flags & IFF_UP) == 0) {
        fprintf(stderr, "V2: SIOCGIFFLAGS missing IFF_UP\n");
        close(fd4);
        return false;
    }
    memset(&ifr, 0, sizeof(ifr));
    strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
    if (ioctl(fd4, SIOCGIFMTU, &ifr) != 0 || ifr.ifr_mtu != 1420) {
        fprintf(stderr, "V2: SIOCGIFMTU got %d expected 1420\n", ifr.ifr_mtu);
        close(fd4);
        return false;
    }
    close(fd4);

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
    uint32_t exp_mask = ipv4_mask_from_prefix(30);
    inet_pton(AF_INET6, "2001:db8:0:ffff::2", &exp_v6);
    ipv6_mask_from_prefix(64, &exp_v6_mask);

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
            if (addr != NULL && dst != NULL && mask != NULL &&
                addr->sin_addr.s_addr == exp_v4.s_addr &&
                dst->sin_addr.s_addr == exp_peer.s_addr &&
                mask->sin_addr.s_addr == exp_mask) {
                seen_v4 = true;
            }
        } else if (ifa->ifa_addr->sa_family == AF_INET6) {
            const struct sockaddr_in6 *addr = (const struct sockaddr_in6 *)ifa->ifa_addr;
            const struct sockaddr_in6 *mask = (const struct sockaddr_in6 *)ifa->ifa_netmask;
            if (addr != NULL && mask != NULL &&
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

static bool copy_interface_sdl(const char *ifname, struct sockaddr_storage *out, uint8_t *out_len) {
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) != 0) {
        return false;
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
            *out_len = ifa->ifa_addr->sa_len;
            found = true;
            break;
        }
    }
    freeifaddrs(ifas);
    return found;
}

static int open_route_socket(void) {
    int fd = socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC);
    if (fd < 0) {
        return -1;
    }
    if (set_cloexec(fd) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

struct parsed_route {
    int family;
    bool has_dst;
    bool has_gw;
    bool has_mask;
    bool am4_dropped;
    struct in_addr dst4;
    struct in_addr mask4;
    struct in6_addr dst6;
    struct in6_addr mask6;
    int prefix;
    int gw_family;
    struct in_addr gw4;
    struct in6_addr gw6;
    uint16_t gw_sdl_index;
    uint16_t ifindex;
    int flags;
    int parentflags;
};

static bool parse_rtm_addrs(const uint8_t *base, size_t payload_len, int addrs_mask, int rtm_flags,
                            uint16_t ifindex, int parentflags, struct parsed_route *out) {
    memset(out, 0, sizeof(*out));
    out->ifindex = ifindex;
    out->flags = rtm_flags;
    out->parentflags = parentflags;
    out->am4_dropped = ((rtm_flags & RTF_WASCLONED) != 0) &&
                       ((parentflags & RTF_PRCLONING) != 0);
    out->prefix = -1;

    size_t offset = 0;
    for (int i = 0; i < RTAX_MAX; ++i) {
        if ((addrs_mask & (1 << i)) == 0) {
            continue;
        }
        if (offset >= payload_len) {
            return false;
        }
        uint8_t sa_len = base[offset];
        size_t step = sa_advance(sa_len);
        if (offset + step > payload_len) {
            return false;
        }
        const uint8_t *sa_ptr = base + offset;
        uint8_t sa_family = sa_len >= 2 ? sa_ptr[1] : 0;

        if (i == RTAX_DST) {
            if (sa_family == AF_INET && sa_len >= sizeof(struct sockaddr_in)) {
                struct sockaddr_in sin;
                memcpy(&sin, sa_ptr, sizeof(sin));
                out->family = AF_INET;
                out->dst4 = sin.sin_addr;
                out->has_dst = true;
            } else if (sa_family == AF_INET6 && sa_len >= sizeof(struct sockaddr_in6)) {
                struct sockaddr_in6 sin6;
                memcpy(&sin6, sa_ptr, sizeof(sin6));
                clear_ipv6_embedded_scope(&sin6.sin6_addr);
                out->family = AF_INET6;
                out->dst6 = sin6.sin6_addr;
                out->has_dst = true;
            }
        } else if (i == RTAX_GATEWAY) {
            out->gw_family = sa_family;
            if (sa_family == AF_INET && sa_len >= sizeof(struct sockaddr_in)) {
                struct sockaddr_in sin;
                memcpy(&sin, sa_ptr, sizeof(sin));
                out->gw4 = sin.sin_addr;
                out->has_gw = true;
            } else if (sa_family == AF_INET6 && sa_len >= sizeof(struct sockaddr_in6)) {
                struct sockaddr_in6 sin6;
                memcpy(&sin6, sa_ptr, sizeof(sin6));
                clear_ipv6_embedded_scope(&sin6.sin6_addr);
                out->gw6 = sin6.sin6_addr;
                out->has_gw = true;
            } else if (sa_family == AF_LINK && sa_len >= offsetof(struct sockaddr_dl, sdl_data)) {
                struct sockaddr_dl sdl;
                memset(&sdl, 0, sizeof(sdl));
                size_t copy_len = sa_len < sizeof(sdl) ? sa_len : sizeof(sdl);
                memcpy(&sdl, sa_ptr, copy_len);
                out->gw_sdl_index = sdl.sdl_index;
                out->has_gw = true;
            }
        } else if (i == RTAX_NETMASK) {
            if (out->family == AF_INET) {
                struct sockaddr_in mask;
                memset(&mask, 0, sizeof(mask));
                size_t copy_len = sa_len < sizeof(mask) ? sa_len : sizeof(mask);
                if (copy_len > 0) {
                    memcpy(&mask, sa_ptr, copy_len);
                }
                out->mask4 = mask.sin_addr;
                out->prefix = prefix_from_ipv4_mask(mask.sin_addr.s_addr);
                out->has_mask = true;
            } else if (out->family == AF_INET6) {
                struct sockaddr_in6 mask6;
                memset(&mask6, 0, sizeof(mask6));
                size_t copy_len = sa_len < sizeof(mask6) ? sa_len : sizeof(mask6);
                if (copy_len > 0) {
                    memcpy(&mask6, sa_ptr, copy_len);
                }
                out->mask6 = mask6.sin6_addr;
                out->prefix = prefix_from_ipv6_mask(&mask6.sin6_addr);
                out->has_mask = true;
            }
        }
        offset += step;
    }

    if (out->has_dst && !out->has_mask) {
        if ((rtm_flags & RTF_HOST) != 0) {
            out->prefix = out->family == AF_INET ? 32 : 128;
        }
    }
    return true;
}

static bool is_v4_host_entry(const struct parsed_route *r, struct in_addr target) {
    return r->family == AF_INET &&
           r->has_dst &&
           r->dst4.s_addr == target.s_addr &&
           ((r->flags & RTF_HOST) != 0 || r->prefix == 32);
}

static bool is_exact_transport_route(const struct parsed_route *r, struct in_addr target,
                                     struct in_addr gw, uint16_t ifindex) {
    int required = RTF_UP | RTF_STATIC | RTF_GATEWAY | RTF_HOST | RTF_IFSCOPE;
    return is_v4_host_entry(r, target) &&
           (r->flags & required) == required &&
           (r->flags & (RTF_WASCLONED | RTF_REJECT | RTF_BLACKHOLE)) == 0 &&
           r->ifindex == ifindex &&
           r->has_gw && r->gw_family == AF_INET && r->gw4.s_addr == gw.s_addr;
}

static void print_dump_entries_v4(const struct parsed_route *routes, size_t count,
                                  struct in_addr target) {
    for (size_t i = 0; i < count; ++i) {
        const struct parsed_route *r = &routes[i];
        if (!is_v4_host_entry(r, target)) {
            continue;
        }
        char dst_str[INET_ADDRSTRLEN];
        char ifname[IFNAMSIZ];
        char gw_str[INET6_ADDRSTRLEN + 16];
        char flags_str[32];
        char pflags_str[32];
        inet_ntop(AF_INET, &r->dst4, dst_str, sizeof(dst_str));
        if (if_indextoname(r->ifindex, ifname) == NULL) {
            snprintf(ifname, sizeof(ifname), "if#%u", r->ifindex);
        }
        if (r->has_gw && r->gw_family == AF_INET) {
            inet_ntop(AF_INET, &r->gw4, gw_str, sizeof(gw_str));
        } else if (r->has_gw && r->gw_family == AF_LINK) {
            snprintf(gw_str, sizeof(gw_str), "link#%u", r->gw_sdl_index);
        } else {
            strlcpy(gw_str, "-", sizeof(gw_str));
        }
        format_flags(r->flags, flags_str, sizeof(flags_str));
        format_flags(r->parentflags, pflags_str, sizeof(pflags_str));
        printf("dump dst=%s/32 if=%s gw=%s flags=0x%x(%s) parentflags=0x%x(%s) am4_dropped=%s\n",
               dst_str, ifname, gw_str,
               (unsigned int)r->flags, flags_str,
               (unsigned int)r->parentflags, pflags_str,
               r->am4_dropped ? "yes" : "no");
    }
}

static int route_send_and_recv(int rtsock, uint8_t type, int flags, int addrs, uint16_t ifindex,
                               const void *dst, uint8_t dst_len,
                               const void *gw, uint8_t gw_len,
                               const void *mask, uint8_t mask_len,
                               int *seq_counter, struct parsed_route *reply_out) {
    uint8_t buf[512];
    memset(buf, 0, sizeof(buf));
    pid_t pid = getpid();
    int seq = ++(*seq_counter);

    struct rt_msghdr *rtm = (struct rt_msghdr *)buf;
    rtm->rtm_version = RTM_VERSION;
    rtm->rtm_type = type;
    rtm->rtm_index = ifindex;
    rtm->rtm_flags = flags;
    rtm->rtm_addrs = addrs;
    rtm->rtm_pid = pid;
    rtm->rtm_seq = seq;

    size_t offset = sizeof(struct rt_msghdr);
    if ((addrs & RTA_DST) != 0) {
        size_t step = sa_advance(dst_len);
        if (offset + step > sizeof(buf)) {
            return EINVAL;
        }
        memcpy(buf + offset, dst, dst_len);
        offset += step;
    }
    if ((addrs & RTA_GATEWAY) != 0) {
        size_t step = sa_advance(gw_len);
        if (offset + step > sizeof(buf)) {
            return EINVAL;
        }
        memcpy(buf + offset, gw, gw_len);
        offset += step;
    }
    if ((addrs & RTA_NETMASK) != 0) {
        size_t step = sa_advance(mask_len);
        if (offset + step > sizeof(buf)) {
            return EINVAL;
        }
        memcpy(buf + offset, mask, mask_len);
        offset += step;
    }
    rtm->rtm_msglen = (u_short)offset;

    ssize_t written = write(rtsock, buf, offset);
    if (written < 0) {
        return errno;
    }
    if ((size_t)written != offset) {
        return EIO;
    }

    uint8_t rbuf[2048];
    for (int tries = 0; tries < 64; ++tries) {
        ssize_t n = read(rtsock, rbuf, sizeof(rbuf));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return errno;
        }
        if ((size_t)n < sizeof(struct rt_msghdr)) {
            continue;
        }
        const struct rt_msghdr *rep = (const struct rt_msghdr *)rbuf;
        if (rep->rtm_version != RTM_VERSION ||
            rep->rtm_pid != pid ||
            rep->rtm_seq != seq ||
            rep->rtm_type != type) {
            continue;
        }
        if (rep->rtm_errno != 0) {
            return rep->rtm_errno;
        }
        if (reply_out != NULL) {
            if (rep->rtm_msglen < sizeof(struct rt_msghdr) || (size_t)rep->rtm_msglen > (size_t)n) {
                return EMSGSIZE;
            }
            if (!parse_rtm_addrs(rbuf + sizeof(struct rt_msghdr),
                                 rep->rtm_msglen - sizeof(struct rt_msghdr),
                                 rep->rtm_addrs, rep->rtm_flags, rep->rtm_index, 0, reply_out)) {
                return EBADMSG;
            }
        }
        return 0;
    }
    return ETIMEDOUT;
}

static int route_mutate_v4(int rtsock, uint8_t type, struct in_addr dst_addr, unsigned int prefix,
                           const struct sockaddr_storage *sdl, uint8_t sdl_len,
                           bool scoped, uint16_t scope_ifindex, int *seq) {
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_len = sizeof(dst);
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = dst_addr.s_addr & ipv4_mask_from_prefix(prefix);

    int flags = RTF_UP | RTF_STATIC;
    int addrs = RTA_DST | RTA_GATEWAY;
    uint16_t rtm_index = 0;
    if (scoped) {
        flags |= RTF_IFSCOPE;
        rtm_index = scope_ifindex;
    }

    if (prefix == 32) {
        flags |= RTF_HOST;
        return route_send_and_recv(rtsock, type, flags, addrs, rtm_index,
                                   &dst, sizeof(dst), sdl, sdl_len, NULL, 0, seq, NULL);
    }

    struct sockaddr_in mask;
    memset(&mask, 0, sizeof(mask));
    mask.sin_len = sizeof(mask);
    mask.sin_family = AF_INET;
    mask.sin_addr.s_addr = ipv4_mask_from_prefix(prefix);
    addrs |= RTA_NETMASK;
    return route_send_and_recv(rtsock, type, flags, addrs, rtm_index,
                               &dst, sizeof(dst), sdl, sdl_len, &mask, sizeof(mask), seq, NULL);
}

static int route_mutate_v4_scoped_host(int rtsock, uint8_t type, struct in_addr dst_addr,
                                       struct in_addr gw_addr, uint16_t ifindex, int *seq) {
    struct sockaddr_in dst;
    struct sockaddr_in gw;
    memset(&dst, 0, sizeof(dst));
    memset(&gw, 0, sizeof(gw));
    dst.sin_len = sizeof(dst);
    dst.sin_family = AF_INET;
    dst.sin_addr = dst_addr;
    gw.sin_len = sizeof(gw);
    gw.sin_family = AF_INET;
    gw.sin_addr = gw_addr;

    int flags = RTF_UP | RTF_STATIC | RTF_GATEWAY | RTF_HOST | RTF_IFSCOPE;
    int addrs = RTA_DST | RTA_GATEWAY;
    return route_send_and_recv(rtsock, type, flags, addrs, ifindex,
                               &dst, sizeof(dst), &gw, sizeof(gw), NULL, 0, seq, NULL);
}

static int route_mutate_v6_iface(int rtsock, uint8_t type, const struct in6_addr *dst_addr,
                                 unsigned int prefix,
                                 const struct sockaddr_storage *sdl, uint8_t sdl_len, int *seq) {
    struct sockaddr_in6 dst;
    struct in6_addr mask_addr;
    memset(&dst, 0, sizeof(dst));
    ipv6_mask_from_prefix(prefix, &mask_addr);
    dst.sin6_len = sizeof(dst);
    dst.sin6_family = AF_INET6;
    for (int i = 0; i < 16; ++i) {
        dst.sin6_addr.s6_addr[i] = dst_addr->s6_addr[i] & mask_addr.s6_addr[i];
    }

    int flags = RTF_UP | RTF_STATIC;
    int addrs = RTA_DST | RTA_GATEWAY;
    if (prefix == 128) {
        flags |= RTF_HOST;
        return route_send_and_recv(rtsock, type, flags, addrs, 0,
                                   &dst, sizeof(dst), sdl, sdl_len, NULL, 0, seq, NULL);
    }

    struct sockaddr_in6 mask;
    memset(&mask, 0, sizeof(mask));
    mask.sin6_len = sizeof(mask);
    mask.sin6_family = AF_INET6;
    mask.sin6_addr = mask_addr;
    addrs |= RTA_NETMASK;
    return route_send_and_recv(rtsock, type, flags, addrs, 0,
                               &dst, sizeof(dst), sdl, sdl_len, &mask, sizeof(mask), seq, NULL);
}

static int route_mutate_v6_reject(int rtsock, uint8_t type, const struct in6_addr *dst_addr,
                                  unsigned int prefix, unsigned int lo0_index, int *seq) {
    struct sockaddr_in6 dst;
    struct sockaddr_in6 gw;
    struct sockaddr_in6 mask;
    struct in6_addr mask_addr;
    memset(&dst, 0, sizeof(dst));
    memset(&gw, 0, sizeof(gw));
    memset(&mask, 0, sizeof(mask));

    ipv6_mask_from_prefix(prefix, &mask_addr);
    dst.sin6_len = sizeof(dst);
    dst.sin6_family = AF_INET6;
    for (int i = 0; i < 16; ++i) {
        dst.sin6_addr.s6_addr[i] = dst_addr->s6_addr[i] & mask_addr.s6_addr[i];
    }

    gw.sin6_len = sizeof(gw);
    gw.sin6_family = AF_INET6;
    gw.sin6_addr = in6addr_loopback;
    gw.sin6_scope_id = lo0_index;

    int flags = RTF_UP | RTF_STATIC | RTF_GATEWAY | RTF_REJECT;
    int addrs = RTA_DST | RTA_GATEWAY;
    if (prefix == 128) {
        flags |= RTF_HOST;
        return route_send_and_recv(rtsock, type, flags, addrs, 0,
                                   &dst, sizeof(dst), &gw, sizeof(gw), NULL, 0, seq, NULL);
    }

    mask.sin6_len = sizeof(mask);
    mask.sin6_family = AF_INET6;
    mask.sin6_addr = mask_addr;
    addrs |= RTA_NETMASK;
    return route_send_and_recv(rtsock, type, flags, addrs, 0,
                               &dst, sizeof(dst), &gw, sizeof(gw), &mask, sizeof(mask), seq, NULL);
}

static int route_lookup_v4(int rtsock, const char *ip_str, int *seq, struct parsed_route *out) {
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_len = sizeof(dst);
    dst.sin_family = AF_INET;
    if (inet_pton(AF_INET, ip_str, &dst.sin_addr) != 1) {
        return EINVAL;
    }
    return route_send_and_recv(rtsock, RTM_GET, 0, RTA_DST, 0,
                               &dst, sizeof(dst), NULL, 0, NULL, 0, seq, out);
}

static int route_lookup_v6(int rtsock, const char *ip_str, int *seq, struct parsed_route *out) {
    struct sockaddr_in6 dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin6_len = sizeof(dst);
    dst.sin6_family = AF_INET6;
    if (inet_pton(AF_INET6, ip_str, &dst.sin6_addr) != 1) {
        return EINVAL;
    }
    return route_send_and_recv(rtsock, RTM_GET, 0, RTA_DST, 0,
                               &dst, sizeof(dst), NULL, 0, NULL, 0, seq, out);
}

static bool dump_routes(int family, bool drop_am4, struct parsed_route **out_routes, size_t *out_count) {
    int mib[6] = { CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP2, 0 };
    uint8_t *buf = NULL;
    size_t len = 0;

    for (int attempt = 0; attempt < 5; ++attempt) {
        if (sysctl(mib, 6, NULL, &len, NULL, 0) != 0) {
            return false;
        }
        size_t alloc_len = len + 4096u;
        uint8_t *tmp = realloc(buf, alloc_len);
        if (tmp == NULL) {
            free(buf);
            return false;
        }
        buf = tmp;
        len = alloc_len;
        if (sysctl(mib, 6, buf, &len, NULL, 0) == 0) {
            break;
        }
        if (errno != ENOMEM || attempt == 4) {
            free(buf);
            return false;
        }
    }

    size_t cap = 64;
    size_t count = 0;
    struct parsed_route *routes = malloc(cap * sizeof(*routes));
    if (routes == NULL) {
        free(buf);
        return false;
    }

    size_t pos = 0;
    while (pos < len) {
        if (len - pos < sizeof(struct rt_msghdr2)) {
            free(routes);
            free(buf);
            return false;
        }
        const struct rt_msghdr2 *rtm = (const struct rt_msghdr2 *)(buf + pos);
        if (rtm->rtm_msglen < sizeof(struct rt_msghdr2) || pos + rtm->rtm_msglen > len) {
            free(routes);
            free(buf);
            return false;
        }
        if (rtm->rtm_version == RTM_VERSION) {
            struct parsed_route entry;
            if (!parse_rtm_addrs(buf + pos + sizeof(struct rt_msghdr2),
                                 rtm->rtm_msglen - sizeof(struct rt_msghdr2),
                                 rtm->rtm_addrs, rtm->rtm_flags, rtm->rtm_index,
                                 rtm->rtm_parentflags, &entry)) {
                free(routes);
                free(buf);
                return false;
            }
            if (!drop_am4 || !entry.am4_dropped) {
                if (count == cap) {
                    cap *= 2u;
                    struct parsed_route *next = realloc(routes, cap * sizeof(*routes));
                    if (next == NULL) {
                        free(routes);
                        free(buf);
                        return false;
                    }
                    routes = next;
                }
                routes[count++] = entry;
            }
        }
        pos += rtm->rtm_msglen;
    }

    free(buf);
    *out_routes = routes;
    *out_count = count;
    return true;
}

static bool dump_has_v4(const struct parsed_route *routes, size_t count,
                        struct in_addr dst, int prefix, uint16_t ifindex, bool scoped,
                        struct parsed_route *matched) {
    for (size_t i = 0; i < count; ++i) {
        const struct parsed_route *r = &routes[i];
        bool r_scoped = (r->flags & RTF_IFSCOPE) != 0;
        if (r->family == AF_INET &&
            r->has_dst &&
            r->dst4.s_addr == dst.s_addr &&
            r->prefix == prefix &&
            r->ifindex == ifindex &&
            r_scoped == scoped) {
            if (matched != NULL) {
                *matched = *r;
            }
            return true;
        }
    }
    return false;
}

static bool dump_has_v6(const struct parsed_route *routes, size_t count,
                        const struct in6_addr *dst, int prefix, uint16_t ifindex, bool scoped,
                        struct parsed_route *matched) {
    for (size_t i = 0; i < count; ++i) {
        const struct parsed_route *r = &routes[i];
        bool r_scoped = (r->flags & RTF_IFSCOPE) != 0;
        if (r->family == AF_INET6 &&
            r->has_dst &&
            memcmp(&r->dst6, dst, sizeof(*dst)) == 0 &&
            r->prefix == prefix &&
            r->ifindex == ifindex &&
            r_scoped == scoped) {
            if (matched != NULL) {
                *matched = *r;
            }
            return true;
        }
    }
    return false;
}

static int run_gate_unprivileged(void) {
    struct parsed_route *v4 = NULL;
    struct parsed_route *v6 = NULL;
    size_t n4 = 0;
    size_t n6 = 0;
    if (!dump_routes(AF_INET, true, &v4, &n4) || n4 == 0) {
        fprintf(stderr, "V4 READ: AF_INET NET_RT_DUMP2 failed\n");
        free(v4);
        return 1;
    }
    if (!dump_routes(AF_INET6, true, &v6, &n6) || n6 == 0) {
        fprintf(stderr, "V4 READ: AF_INET6 NET_RT_DUMP2 failed\n");
        free(v4);
        free(v6);
        return 1;
    }
    free(v4);
    free(v6);

    int rtsock = open_route_socket();
    if (rtsock < 0) {
        fprintf(stderr, "V4 READ: PF_ROUTE socket failed: %s\n", strerror(errno));
        return 1;
    }
    unsigned int lo0_idx = if_nametoindex("lo0");
    if (lo0_idx == 0) {
        fprintf(stderr, "V4 READ: lo0 not found\n");
        close(rtsock);
        return 1;
    }
    int seq = 0;
    struct parsed_route rep4;
    struct parsed_route rep6;
    int err4 = route_lookup_v4(rtsock, "127.0.0.1", &seq, &rep4);
    if (err4 != 0 || rep4.ifindex != lo0_idx) {
        fprintf(stderr, "V4 READ: RTM_GET 127.0.0.1 err=%d ifindex=%u expected=%u\n",
                err4, rep4.ifindex, lo0_idx);
        close(rtsock);
        return 1;
    }
    int err6 = route_lookup_v6(rtsock, "::1", &seq, &rep6);
    if (err6 != 0 || rep6.ifindex != lo0_idx) {
        fprintf(stderr, "V4 READ: RTM_GET ::1 err=%d ifindex=%u expected=%u\n",
                err6, rep6.ifindex, lo0_idx);
        close(rtsock);
        return 1;
    }
    close(rtsock);
    printf("V4 READ PASS (v4_entries=%zu v6_entries=%zu)\n", n4, n6);
    return 0;
}

static int run_gate_privileged(void) {
    char utun_name[IFNAMSIZ];
    memset(utun_name, 0, sizeof(utun_name));
    unsigned int utun_idx = 0;
    int utun_fd = open_configured_utun(utun_name, sizeof(utun_name), &utun_idx);
    if (utun_fd < 0) {
        return 1;
    }

    int rc = 1;
    int rtsock = -1;
    int seq = 0;
    bool reject_added = false;
    bool scoped_host_added = false;
    unsigned int lo0_idx = if_nametoindex("lo0");
    struct in6_addr rej_dst;
    inet_pton(AF_INET6, "2001:db8:ffff::", &rej_dst);
    struct in_addr doc_host;
    inet_pton(AF_INET, "203.0.113.10", &doc_host);
    struct in_addr doc_gw;
    memset(&doc_gw, 0, sizeof(doc_gw));
    uint16_t doc_ifindex = 0;

    if (!verify_v2(utun_name, utun_idx)) {
        goto cleanup;
    }
    printf("V2 PASS (%s index=%u)\n", utun_name, utun_idx);

    if (lo0_idx == 0) {
        fprintf(stderr, "V4: lo0 index missing\n");
        goto cleanup;
    }
    struct sockaddr_storage utun_sdl;
    uint8_t utun_sdl_len = 0;
    if (!copy_interface_sdl(utun_name, &utun_sdl, &utun_sdl_len)) {
        fprintf(stderr, "V4: could not get sockaddr_dl for %s\n", utun_name);
        goto cleanup;
    }
    rtsock = open_route_socket();
    if (rtsock < 0) {
        fprintf(stderr, "V4: open_route_socket failed: %s\n", strerror(errno));
        goto cleanup;
    }

    struct in_addr v4_net;
    inet_pton(AF_INET, "198.51.100.0", &v4_net);
    int err = route_mutate_v4(rtsock, RTM_ADD, v4_net, 24, &utun_sdl, utun_sdl_len, false, 0, &seq);
    if (err != 0) {
        fprintf(stderr, "V4: RTM_ADD 198.51.100.0/24 failed: %s\n", strerror(err));
        goto cleanup;
    }
    int dup_err = route_mutate_v4(rtsock, RTM_ADD, v4_net, 24, &utun_sdl, utun_sdl_len, false, 0, &seq);
    if (dup_err != EEXIST) {
        fprintf(stderr, "V4: duplicate RTM_ADD expected EEXIST got %d\n", dup_err);
        goto cleanup;
    }

    struct parsed_route *dump = NULL;
    size_t n = 0;
    struct parsed_route found;
    if (!dump_routes(AF_INET, true, &dump, &n) ||
        !dump_has_v4(dump, n, v4_net, 24, (uint16_t)utun_idx, false, &found)) {
        fprintf(stderr, "V4: 198.51.100.0/24 missing from dump\n");
        free(dump);
        goto cleanup;
    }
    free(dump);
    if ((found.flags & (RTF_UP | RTF_STATIC)) != (RTF_UP | RTF_STATIC) ||
        (found.flags & (RTF_GATEWAY | RTF_REJECT | RTF_BLACKHOLE | RTF_IFSCOPE)) != 0 ||
        found.gw_family != AF_LINK || found.gw_sdl_index != utun_idx) {
        fprintf(stderr, "V4: 198.51.100.0/24 unexpected flags=0x%x gw_family=%d sdl=%u\n",
                found.flags, found.gw_family, found.gw_sdl_index);
        goto cleanup;
    }

    struct parsed_route lookup;
    err = route_lookup_v4(rtsock, "198.51.100.42", &seq, &lookup);
    if (err != 0 || lookup.ifindex != utun_idx || (lookup.flags & (RTF_REJECT | RTF_BLACKHOLE)) != 0) {
        fprintf(stderr, "V4: RTM_GET 198.51.100.42 failed err=%d if=%u flags=0x%x\n",
                err, lookup.ifindex, lookup.flags);
        goto cleanup;
    }

    err = route_mutate_v4(rtsock, RTM_DELETE, v4_net, 24, &utun_sdl, utun_sdl_len, false, 0, &seq);
    if (err != 0) {
        fprintf(stderr, "V4: RTM_DELETE 198.51.100.0/24 failed: %s\n", strerror(err));
        goto cleanup;
    }
    int del2_err = route_mutate_v4(rtsock, RTM_DELETE, v4_net, 24, &utun_sdl, utun_sdl_len, false, 0, &seq);
    if (del2_err != ESRCH) {
        fprintf(stderr, "V4: second RTM_DELETE expected ESRCH got %d\n", del2_err);
        goto cleanup;
    }
    if (!dump_routes(AF_INET, true, &dump, &n) ||
        dump_has_v4(dump, n, v4_net, 24, (uint16_t)utun_idx, false, NULL)) {
        fprintf(stderr, "V4: 198.51.100.0/24 still present after delete\n");
        free(dump);
        goto cleanup;
    }
    free(dump);

    struct in_addr v4_host;
    inet_pton(AF_INET, "198.51.100.99", &v4_host);
    err = route_mutate_v4(rtsock, RTM_ADD, v4_host, 32, &utun_sdl, utun_sdl_len, false, 0, &seq);
    if (err != 0) {
        fprintf(stderr, "V4: RTM_ADD 198.51.100.99/32 failed: %s\n", strerror(err));
        goto cleanup;
    }
    if (!dump_routes(AF_INET, true, &dump, &n) ||
        !dump_has_v4(dump, n, v4_host, 32, (uint16_t)utun_idx, false, &found) ||
        (found.flags & RTF_HOST) == 0) {
        fprintf(stderr, "V4: 198.51.100.99/32 missing or not RTF_HOST\n");
        free(dump);
        goto cleanup;
    }
    free(dump);
    err = route_mutate_v4(rtsock, RTM_DELETE, v4_host, 32, &utun_sdl, utun_sdl_len, false, 0, &seq);
    if (err != 0) {
        fprintf(stderr, "V4: RTM_DELETE 198.51.100.99/32 failed: %s\n", strerror(err));
        goto cleanup;
    }

    struct in_addr v4_scoped;
    inet_pton(AF_INET, "198.51.100.128", &v4_scoped);
    err = route_mutate_v4(rtsock, RTM_ADD, v4_scoped, 25, &utun_sdl, utun_sdl_len,
                          true, (uint16_t)utun_idx, &seq);
    if (err != 0) {
        fprintf(stderr, "V4: scoped RTM_ADD failed: %s\n", strerror(err));
        goto cleanup;
    }
    if (!dump_routes(AF_INET, true, &dump, &n) ||
        !dump_has_v4(dump, n, v4_scoped, 25, (uint16_t)utun_idx, true, NULL)) {
        fprintf(stderr, "V4: scoped 198.51.100.128/25 missing from dump\n");
        free(dump);
        goto cleanup;
    }
    free(dump);
    err = route_mutate_v4(rtsock, RTM_DELETE, v4_scoped, 25, &utun_sdl, utun_sdl_len,
                          true, (uint16_t)utun_idx, &seq);
    if (err != 0) {
        fprintf(stderr, "V4: scoped RTM_DELETE failed: %s\n", strerror(err));
        goto cleanup;
    }
    if (!dump_routes(AF_INET, true, &dump, &n) ||
        dump_has_v4(dump, n, v4_scoped, 25, (uint16_t)utun_idx, true, NULL)) {
        fprintf(stderr, "V4: scoped route still present after delete\n");
        free(dump);
        goto cleanup;
    }
    free(dump);

    struct in6_addr v6_net;
    inet_pton(AF_INET6, "2001:db8:1::", &v6_net);
    err = route_mutate_v6_iface(rtsock, RTM_ADD, &v6_net, 48, &utun_sdl, utun_sdl_len, &seq);
    if (err != 0) {
        fprintf(stderr, "V4: RTM_ADD 2001:db8:1::/48 failed: %s\n", strerror(err));
        goto cleanup;
    }
    if (!dump_routes(AF_INET6, true, &dump, &n) ||
        !dump_has_v6(dump, n, &v6_net, 48, (uint16_t)utun_idx, false, &found) ||
        found.gw_family != AF_LINK || found.gw_sdl_index != utun_idx) {
        fprintf(stderr, "V4: 2001:db8:1::/48 missing or bad gateway in dump\n");
        free(dump);
        goto cleanup;
    }
    free(dump);
    err = route_lookup_v6(rtsock, "2001:db8:1::42", &seq, &lookup);
    if (err != 0 || lookup.ifindex != utun_idx || (lookup.flags & (RTF_REJECT | RTF_BLACKHOLE)) != 0) {
        fprintf(stderr, "V4: RTM_GET 2001:db8:1::42 failed err=%d if=%u\n", err, lookup.ifindex);
        goto cleanup;
    }
    err = route_mutate_v6_iface(rtsock, RTM_DELETE, &v6_net, 48, &utun_sdl, utun_sdl_len, &seq);
    if (err != 0) {
        fprintf(stderr, "V4: RTM_DELETE 2001:db8:1::/48 failed: %s\n", strerror(err));
        goto cleanup;
    }

    err = route_mutate_v6_reject(rtsock, RTM_ADD, &rej_dst, 48, lo0_idx, &seq);
    if (err != 0) {
        fprintf(stderr, "V4: RTM_ADD lo0 reject 2001:db8:ffff::/48 failed: %s\n", strerror(err));
        goto cleanup;
    }
    reject_added = true;
    if (!dump_routes(AF_INET6, true, &dump, &n) ||
        !dump_has_v6(dump, n, &rej_dst, 48, (uint16_t)lo0_idx, false, &found)) {
        fprintf(stderr, "V4: lo0 reject 2001:db8:ffff::/48 missing from dump\n");
        free(dump);
        goto cleanup;
    }
    free(dump);
    if ((found.flags & (RTF_UP | RTF_STATIC | RTF_GATEWAY | RTF_REJECT)) !=
            (RTF_UP | RTF_STATIC | RTF_GATEWAY | RTF_REJECT) ||
        (found.flags & (RTF_BLACKHOLE | RTF_IFSCOPE)) != 0 ||
        found.gw_family != AF_INET6 ||
        memcmp(&found.gw6, &in6addr_loopback, sizeof(in6addr_loopback)) != 0) {
        fprintf(stderr, "V4: lo0 reject flags/gateway mismatch flags=0x%x gw_family=%d\n",
                found.flags, found.gw_family);
        goto cleanup;
    }
    err = route_lookup_v6(rtsock, "2001:db8:ffff::1", &seq, &lookup);
    if (err != 0 || lookup.ifindex != lo0_idx || (lookup.flags & RTF_REJECT) == 0) {
        fprintf(stderr, "V4: RTM_GET 2001:db8:ffff::1 failed err=%d if=%u flags=0x%x\n",
                err, lookup.ifindex, lookup.flags);
        goto cleanup;
    }
    err = route_mutate_v6_reject(rtsock, RTM_DELETE, &rej_dst, 48, lo0_idx, &seq);
    if (err != 0) {
        fprintf(stderr, "V4: RTM_DELETE lo0 reject failed: %s\n", strerror(err));
        goto cleanup;
    }
    reject_added = false;
    if (!dump_routes(AF_INET6, true, &dump, &n) ||
        dump_has_v6(dump, n, &rej_dst, 48, (uint16_t)lo0_idx, false, NULL)) {
        fprintf(stderr, "V4: lo0 reject still present after delete\n");
        free(dump);
        goto cleanup;
    }
    free(dump);

    err = route_lookup_v4(rtsock, "203.0.113.10", &seq, &lookup);
    if (err != 0 || (lookup.flags & RTF_GATEWAY) == 0 ||
        !lookup.has_gw || lookup.gw_family != AF_INET || lookup.ifindex == 0) {
        fprintf(stderr, "V4: no IPv4 default route with a gateway\n");
        goto cleanup;
    }
    doc_gw = lookup.gw4;
    doc_ifindex = lookup.ifindex;

    err = route_mutate_v4_scoped_host(rtsock, RTM_ADD, doc_host, doc_gw, doc_ifindex, &seq);
    if (err != 0) {
        fprintf(stderr, "V4: RTM_ADD scoped host 203.0.113.10/32 failed: %s\n", strerror(err));
        goto cleanup;
    }
    scoped_host_added = true;

    if (!dump_routes(AF_INET, false, &dump, &n)) {
        fprintf(stderr, "V4: dump failed after scoped host add\n");
        goto cleanup;
    }
    size_t scoped_key_count = 0;
    size_t scoped_exact_count = 0;
    for (size_t i = 0; i < n; ++i) {
        const struct parsed_route *r = &dump[i];
        if (is_v4_host_entry(r, doc_host) && r->ifindex == doc_ifindex &&
            (r->flags & RTF_IFSCOPE) != 0) {
            ++scoped_key_count;
            if (is_exact_transport_route(r, doc_host, doc_gw, doc_ifindex)) {
                ++scoped_exact_count;
            }
        }
    }
    free(dump);
    if (scoped_key_count != 1 || scoped_exact_count != 1) {
        fprintf(stderr, "V4: scoped host dump mismatch key=%zu exact=%zu\n",
                scoped_key_count, scoped_exact_count);
        goto cleanup;
    }

    err = route_mutate_v4_scoped_host(rtsock, RTM_DELETE, doc_host, doc_gw, doc_ifindex, &seq);
    if (err != 0) {
        fprintf(stderr, "V4: RTM_DELETE scoped host 203.0.113.10/32 failed: %s\n", strerror(err));
        goto cleanup;
    }
    scoped_host_added = false;

    if (!dump_routes(AF_INET, false, &dump, &n)) {
        fprintf(stderr, "V4: dump failed after scoped host delete\n");
        goto cleanup;
    }
    bool still_present = false;
    for (size_t i = 0; i < n; ++i) {
        const struct parsed_route *r = &dump[i];
        if (is_v4_host_entry(r, doc_host) && r->ifindex == doc_ifindex &&
            (r->flags & RTF_IFSCOPE) != 0) {
            still_present = true;
            break;
        }
    }
    free(dump);
    if (still_present) {
        fprintf(stderr, "V4: scoped host 203.0.113.10/32 still present after delete\n");
        goto cleanup;
    }

    printf("V4 PASS\n");
    rc = 0;

cleanup:
    if (scoped_host_added && rtsock >= 0) {
        (void)route_mutate_v4_scoped_host(rtsock, RTM_DELETE, doc_host, doc_gw, doc_ifindex, &seq);
    }
    if (reject_added && rtsock >= 0) {
        (void)route_mutate_v6_reject(rtsock, RTM_DELETE, &rej_dst, 48, lo0_idx, &seq);
    }
    if (rtsock >= 0) {
        close(rtsock);
    }
    close(utun_fd);
    return rc;
}

static bool bound_udp_connect(unsigned int ifindex, const struct sockaddr_in *dst,
                              const struct in_addr *iface_addrs, size_t iface_addr_count,
                              int *out_fd, struct in_addr *out_local) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return false;
    }
    if (setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &ifindex, sizeof(ifindex)) != 0 ||
        connect(fd, (const struct sockaddr *)dst, sizeof(*dst)) != 0) {
        close(fd);
        return false;
    }
    struct sockaddr_in local;
    socklen_t len = sizeof(local);
    if (getsockname(fd, (struct sockaddr *)&local, &len) != 0 ||
        !contains_ipv4(iface_addrs, iface_addr_count, local.sin_addr)) {
        close(fd);
        return false;
    }
    *out_fd = fd;
    if (out_local != NULL) {
        *out_local = local.sin_addr;
    }
    return true;
}

static bool bound_tcp_connect(unsigned int ifindex, const struct sockaddr_in *dst,
                              const struct in_addr *iface_addrs, size_t iface_addr_count,
                              int *out_fd, struct in_addr *out_local) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return false;
    }
    if (setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &ifindex, sizeof(ifindex)) != 0 ||
        connect_tcp_with_timeout(fd, dst, 10000) != 0) {
        close(fd);
        return false;
    }
    struct sockaddr_in local;
    socklen_t len = sizeof(local);
    if (getsockname(fd, (struct sockaddr *)&local, &len) != 0 ||
        !contains_ipv4(iface_addrs, iface_addr_count, local.sin_addr)) {
        close(fd);
        return false;
    }
    *out_fd = fd;
    if (out_local != NULL) {
        *out_local = local.sin_addr;
    }
    return true;
}

static int run_transport(const char *iface, const char *gw_str, const char *addr_str, uint16_t port) {
    signal(SIGPIPE, SIG_IGN);

    unsigned int ifindex = if_nametoindex(iface);
    if (ifindex == 0) {
        fprintf(stderr, "interface not found: %s\n", iface);
        return 1;
    }
    struct in_addr iface_addrs[64];
    size_t iface_addr_count = 0;
    if (!collect_iface_ipv4(iface, iface_addrs, 64, &iface_addr_count)) {
        fprintf(stderr, "interface %s has no IPv4 address\n", iface);
        return 1;
    }
    struct in_addr gw_addr;
    struct in_addr dst_addr;
    if (inet_pton(AF_INET, gw_str, &gw_addr) != 1) {
        fprintf(stderr, "GATEWAY must be an IPv4 literal: %s\n", gw_str);
        return 2;
    }
    if (inet_pton(AF_INET, addr_str, &dst_addr) != 1) {
        fprintf(stderr, "ADDRESS must be an IPv4 literal: %s\n", addr_str);
        return 2;
    }

    struct parsed_route *dump = NULL;
    size_t n = 0;
    if (!dump_routes(AF_INET, false, &dump, &n)) {
        fprintf(stderr, "step 1: dump failed\n");
        return 1;
    }
    printf("step 1 (preflight):\n");
    print_dump_entries_v4(dump, n, dst_addr);
    for (size_t i = 0; i < n; ++i) {
        const struct parsed_route *r = &dump[i];
        if (is_v4_host_entry(r, dst_addr) &&
            (r->flags & (RTF_STATIC | RTF_IFSCOPE)) == (RTF_STATIC | RTF_IFSCOPE) &&
            r->ifindex == ifindex) {
            fprintf(stderr, "refusing to start: static scoped route for %s/32 on %s already exists\n",
                    addr_str, iface);
            fprintf(stderr, "sudo route -n delete -ifscope %s -host %s %s\n",
                    iface, addr_str, gw_str);
            free(dump);
            return 1;
        }
    }
    free(dump);
    dump = NULL;

    char utun_name[IFNAMSIZ];
    memset(utun_name, 0, sizeof(utun_name));
    unsigned int utun_idx = 0;
    int utun_fd = open_configured_utun(utun_name, sizeof(utun_name), &utun_idx);
    if (utun_fd < 0) {
        return 1;
    }

    int rtsock = -1;
    int seq = 0;
    bool route_added = false;
    bool half1_added = false;
    bool half2_added = false;
    bool v11_a = false;
    bool v11_e = false;
    bool v11_d = false;
    bool v11_b = false;
    bool v11_c = false;
    struct in_addr h1;
    struct in_addr h2;
    struct in_addr utun_v4;
    inet_pton(AF_INET, "0.0.0.0", &h1);
    inet_pton(AF_INET, "128.0.0.0", &h2);
    inet_pton(AF_INET, "198.51.100.2", &utun_v4);

    struct sockaddr_storage utun_sdl;
    uint8_t utun_sdl_len = 0;
    if (!copy_interface_sdl(utun_name, &utun_sdl, &utun_sdl_len)) {
        fprintf(stderr, "could not get sockaddr_dl for %s\n", utun_name);
        goto cleanup;
    }
    rtsock = open_route_socket();
    if (rtsock < 0) {
        fprintf(stderr, "open_route_socket failed: %s\n", strerror(errno));
        goto cleanup;
    }

    struct sockaddr_in dst_sa;
    memset(&dst_sa, 0, sizeof(dst_sa));
    dst_sa.sin_len = sizeof(dst_sa);
    dst_sa.sin_family = AF_INET;
    dst_sa.sin_port = htons(port);
    dst_sa.sin_addr = dst_addr;

    printf("step 2 (bound udp before route, utun=%s index=%u):\n", utun_name, utun_idx);
    int udp2 = -1;
    struct in_addr local2;
    if (!bound_udp_connect(ifindex, &dst_sa, iface_addrs, iface_addr_count, &udp2, &local2)) {
        fprintf(stderr, "step 2: bound UDP connect failed\n");
        goto cleanup;
    }
    if (!dump_routes(AF_INET, false, &dump, &n)) {
        close(udp2);
        fprintf(stderr, "step 2: dump failed\n");
        goto cleanup;
    }
    print_dump_entries_v4(dump, n, dst_addr);
    bool clone_existed = false;
    for (size_t i = 0; i < n; ++i) {
        const struct parsed_route *r = &dump[i];
        if (is_v4_host_entry(r, dst_addr) &&
            r->ifindex == ifindex &&
            (r->flags & RTF_IFSCOPE) != 0 &&
            r->am4_dropped) {
            clone_existed = true;
            break;
        }
    }
    free(dump);
    dump = NULL;
    close(udp2);

    int add_err = route_mutate_v4_scoped_host(rtsock, RTM_ADD, dst_addr, gw_addr,
                                              (uint16_t)ifindex, &seq);
    if (add_err == 0) {
        route_added = true;
    } else {
        fprintf(stderr, "step 2: RTM_ADD transport route failed: %s\n", strerror(add_err));
    }

    printf("step 3/4 (after route add):\n");
    if (!dump_routes(AF_INET, false, &dump, &n)) {
        fprintf(stderr, "step 3/4: dump failed\n");
        goto cleanup;
    }
    print_dump_entries_v4(dump, n, dst_addr);
    size_t key_count = 0;
    size_t exact_count = 0;
    for (size_t i = 0; i < n; ++i) {
        const struct parsed_route *r = &dump[i];
        if (is_v4_host_entry(r, dst_addr) &&
            r->ifindex == ifindex &&
            (r->flags & RTF_IFSCOPE) != 0) {
            ++key_count;
            if (is_exact_transport_route(r, dst_addr, gw_addr, (uint16_t)ifindex)) {
                ++exact_count;
            }
        }
    }
    free(dump);
    dump = NULL;

    v11_a = (add_err == 0 && exact_count >= 1);
    printf("%s\n", v11_a ? "V11 A PASS" : "V11 A FAIL");
    if (!clone_existed) {
        printf("V11 E NOT TESTED\n");
    } else if (add_err == 0 && key_count == 1 && exact_count == 1) {
        v11_e = true;
        printf("V11 E PASS\n");
    } else {
        printf("V11 E FAIL\n");
    }
    if (!v11_a) {
        goto cleanup;
    }

    printf("step 5 (existing bound sockets across halves):\n");
    int udp5 = -1;
    int tcp5 = -1;
    struct in_addr udp5_local;
    struct in_addr tcp5_local;
    bool udp5_ok = bound_udp_connect(ifindex, &dst_sa, iface_addrs, iface_addr_count, &udp5, &udp5_local);
    bool tcp5_ok = bound_tcp_connect(ifindex, &dst_sa, iface_addrs, iface_addr_count, &tcp5, &tcp5_local);

    int h1_err = route_mutate_v4(rtsock, RTM_ADD, h1, 1, &utun_sdl, utun_sdl_len, false, 0, &seq);
    if (h1_err == 0) {
        half1_added = true;
    } else {
        fprintf(stderr, "step 5: RTM_ADD 0.0.0.0/1 failed: %s\n", strerror(h1_err));
    }
    int h2_err = h1_err == 0
                     ? route_mutate_v4(rtsock, RTM_ADD, h2, 1, &utun_sdl, utun_sdl_len, false, 0, &seq)
                     : h1_err;
    if (h2_err == 0) {
        half2_added = true;
    } else if (h1_err == 0) {
        fprintf(stderr, "step 5: RTM_ADD 128.0.0.0/1 failed: %s\n", strerror(h2_err));
    }

    if (udp5_ok && tcp5_ok && half1_added && half2_added) {
        uint8_t payload = 0;
        ssize_t su = send(udp5, &payload, 1, 0);
        int su_err = su < 0 ? errno : 0;
        ssize_t st = send(tcp5, &payload, 1, 0);
        int st_err = st < 0 ? errno : 0;
        sleep(1);
        int tcp_so_err = -1;
        socklen_t so_len = sizeof(tcp_so_err);
        bool so_ok = getsockopt(tcp5, SOL_SOCKET, SO_ERROR, &tcp_so_err, &so_len) == 0;
        char u5_str[INET_ADDRSTRLEN];
        char t5_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &udp5_local, u5_str, sizeof(u5_str));
        inet_ntop(AF_INET, &tcp5_local, t5_str, sizeof(t5_str));
        printf("udp_local=%s tcp_local=%s udp_send=%zd(err=%d) tcp_send=%zd(err=%d) tcp_so_error=%d\n",
               u5_str, t5_str, su, su_err, st, st_err, tcp_so_err);
        v11_d = (su == 1 && st == 1 && so_ok && tcp_so_err == 0);
    }
    if (dump_routes(AF_INET, false, &dump, &n)) {
        print_dump_entries_v4(dump, n, dst_addr);
        free(dump);
        dump = NULL;
    }
    if (tcp5 >= 0) {
        close(tcp5);
    }
    if (udp5 >= 0) {
        close(udp5);
    }
    printf("%s\n", v11_d ? "V11 D PASS" : "V11 D FAIL");
    if (!half1_added || !half2_added) {
        goto cleanup;
    }

    printf("step 6 (new bound sockets with halves):\n");
    int udp6 = -1;
    int tcp6 = -1;
    struct in_addr udp6_local;
    struct in_addr tcp6_local;
    bool udp6_ok = bound_udp_connect(ifindex, &dst_sa, iface_addrs, iface_addr_count, &udp6, &udp6_local);
    bool tcp6_ok = bound_tcp_connect(ifindex, &dst_sa, iface_addrs, iface_addr_count, &tcp6, &tcp6_local);
    if (udp6_ok) {
        char u6_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &udp6_local, u6_str, sizeof(u6_str));
        printf("udp bound=%s(%u) local=%s remote=%s:%u\n", iface, ifindex, u6_str, addr_str, port);
    }
    if (tcp6_ok) {
        char t6_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &tcp6_local, t6_str, sizeof(t6_str));
        printf("tcp bound=%s(%u) local=%s remote=%s:%u\n", iface, ifindex, t6_str, addr_str, port);
    }
    size_t surviving = 0;
    size_t surviving_exact = 0;
    bool dump6_ok = dump_routes(AF_INET, false, &dump, &n);
    if (dump6_ok) {
        print_dump_entries_v4(dump, n, dst_addr);
        for (size_t i = 0; i < n; ++i) {
            const struct parsed_route *r = &dump[i];
            if (is_v4_host_entry(r, dst_addr) && !r->am4_dropped) {
                ++surviving;
                if (is_exact_transport_route(r, dst_addr, gw_addr, (uint16_t)ifindex)) {
                    ++surviving_exact;
                }
            }
        }
        free(dump);
        dump = NULL;
    }
    if (tcp6 >= 0) {
        close(tcp6);
    }
    if (udp6 >= 0) {
        close(udp6);
    }
    v11_b = (udp6_ok && tcp6_ok && dump6_ok && surviving == 1 && surviving_exact == 1);
    printf("%s\n", v11_b ? "V11 B PASS" : "V11 B FAIL");

    printf("step 7 (unbound udp and RTM_GET with halves):\n");
    bool unbound_ok = false;
    int udp7 = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp7 >= 0) {
        if (connect(udp7, (const struct sockaddr *)&dst_sa, sizeof(dst_sa)) == 0) {
            struct sockaddr_in local7;
            socklen_t len7 = sizeof(local7);
            if (getsockname(udp7, (struct sockaddr *)&local7, &len7) == 0) {
                char l7_str[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &local7.sin_addr, l7_str, sizeof(l7_str));
                printf("unbound udp local=%s\n", l7_str);
                unbound_ok = (local7.sin_addr.s_addr == utun_v4.s_addr);
            }
        }
        close(udp7);
    }
    struct parsed_route lookup7;
    int err7 = route_lookup_v4(rtsock, addr_str, &seq, &lookup7);
    bool lookup_ok = (err7 == 0 && lookup7.ifindex == utun_idx);
    printf("rtm_get err=%d ifindex=%u expected=%u\n", err7, lookup7.ifindex, utun_idx);
    if (dump_routes(AF_INET, false, &dump, &n)) {
        print_dump_entries_v4(dump, n, dst_addr);
        free(dump);
        dump = NULL;
    }
    v11_c = (unbound_ok && lookup_ok);
    printf("%s\n", v11_c ? "V11 C PASS" : "V11 C FAIL");

cleanup:
    printf("step 8 (cleanup):\n");
    bool clean_ok = true;
    if (half1_added && rtsock >= 0) {
        int e = route_mutate_v4(rtsock, RTM_DELETE, h1, 1, &utun_sdl, utun_sdl_len, false, 0, &seq);
        if (e != 0) {
            fprintf(stderr, "cleanup: delete 0.0.0.0/1 failed: %s\n", strerror(e));
            clean_ok = false;
        }
    }
    if (half2_added && rtsock >= 0) {
        int e = route_mutate_v4(rtsock, RTM_DELETE, h2, 1, &utun_sdl, utun_sdl_len, false, 0, &seq);
        if (e != 0) {
            fprintf(stderr, "cleanup: delete 128.0.0.0/1 failed: %s\n", strerror(e));
            clean_ok = false;
        }
    }
    if (route_added && rtsock >= 0) {
        int e = route_mutate_v4_scoped_host(rtsock, RTM_DELETE, dst_addr, gw_addr,
                                            (uint16_t)ifindex, &seq);
        if (e != 0) {
            fprintf(stderr, "cleanup: delete transport route failed: %s\n", strerror(e));
            clean_ok = false;
        }
    }
    if (dump_routes(AF_INET, false, &dump, &n)) {
        print_dump_entries_v4(dump, n, dst_addr);
        for (size_t i = 0; i < n; ++i) {
            const struct parsed_route *r = &dump[i];
            if (is_v4_host_entry(r, dst_addr) &&
                (r->flags & (RTF_STATIC | RTF_IFSCOPE)) == (RTF_STATIC | RTF_IFSCOPE) &&
                r->ifindex == ifindex) {
                clean_ok = false;
            }
        }
        free(dump);
        dump = NULL;
    } else {
        clean_ok = false;
    }
    if (rtsock >= 0) {
        close(rtsock);
    }
    close(utun_fd);

    if (v11_a && v11_e && v11_d && v11_b && v11_c && clean_ok) {
        printf("V11 PASS\n");
        return 0;
    }
    printf("V11 FAIL\n");
    return 1;
}

static bool parse_cidr(const char *text, int *family, struct in_addr *v4,
                       struct in6_addr *v6, unsigned int *prefix) {
    const char *slash = strchr(text, '/');
    if (slash == NULL || slash == text || slash[1] == '\0') {
        return false;
    }
    size_t addr_len = (size_t)(slash - text);
    if (addr_len >= INET6_ADDRSTRLEN) {
        return false;
    }
    char addr_buf[INET6_ADDRSTRLEN];
    memcpy(addr_buf, text, addr_len);
    addr_buf[addr_len] = '\0';

    char *end = NULL;
    unsigned long p = strtoul(slash + 1, &end, 10);
    if (end == slash + 1 || *end != '\0') {
        return false;
    }
    if (inet_pton(AF_INET, addr_buf, v4) == 1) {
        if (p > 32ul) {
            return false;
        }
        *family = AF_INET;
        *prefix = (unsigned int)p;
        return true;
    }
    if (inet_pton(AF_INET6, addr_buf, v6) == 1) {
        if (p > 128ul) {
            return false;
        }
        *family = AF_INET6;
        *prefix = (unsigned int)p;
        return true;
    }
    return false;
}

static int run_hold(bool halves, const char *prefix_cidr) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_stop_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    int cidr_family = 0;
    struct in_addr cidr_v4;
    struct in6_addr cidr_v6;
    unsigned int cidr_prefix = 0;
    if (prefix_cidr != NULL && !parse_cidr(prefix_cidr, &cidr_family, &cidr_v4, &cidr_v6, &cidr_prefix)) {
        fprintf(stderr, "invalid CIDR: %s\n", prefix_cidr);
        return 2;
    }

    char utun_name[IFNAMSIZ];
    memset(utun_name, 0, sizeof(utun_name));
    unsigned int utun_idx = 0;
    int utun_fd = open_configured_utun(utun_name, sizeof(utun_name), &utun_idx);
    if (utun_fd < 0) {
        return 1;
    }

    if (halves || prefix_cidr != NULL) {
        struct sockaddr_storage utun_sdl;
        uint8_t utun_sdl_len = 0;
        if (!copy_interface_sdl(utun_name, &utun_sdl, &utun_sdl_len)) {
            fprintf(stderr, "could not get sockaddr_dl for %s\n", utun_name);
            close(utun_fd);
            return 1;
        }
        int rtsock = open_route_socket();
        if (rtsock < 0) {
            fprintf(stderr, "open_route_socket failed: %s\n", strerror(errno));
            close(utun_fd);
            return 1;
        }
        int seq = 0;
        if (halves) {
            struct in_addr h1;
            struct in_addr h2;
            inet_pton(AF_INET, "0.0.0.0", &h1);
            inet_pton(AF_INET, "128.0.0.0", &h2);
            int e1 = route_mutate_v4(rtsock, RTM_ADD, h1, 1, &utun_sdl, utun_sdl_len, false, 0, &seq);
            int e2 = e1 == 0 ? route_mutate_v4(rtsock, RTM_ADD, h2, 1, &utun_sdl, utun_sdl_len, false, 0, &seq) : e1;
            if (e2 != 0) {
                fprintf(stderr, "RTM_ADD halves failed: %s\n", strerror(e2));
                close(rtsock);
                close(utun_fd);
                return 1;
            }
        }
        if (prefix_cidr != NULL) {
            int err = cidr_family == AF_INET
                          ? route_mutate_v4(rtsock, RTM_ADD, cidr_v4, cidr_prefix,
                                            &utun_sdl, utun_sdl_len, false, 0, &seq)
                          : route_mutate_v6_iface(rtsock, RTM_ADD, &cidr_v6, cidr_prefix,
                                                  &utun_sdl, utun_sdl_len, &seq);
            if (err != 0) {
                fprintf(stderr, "RTM_ADD %s failed: %s\n", prefix_cidr, strerror(err));
                close(rtsock);
                close(utun_fd);
                return 1;
            }
        }
        close(rtsock);
    }

    printf("%s\n", utun_name);
    fflush(stdout);

    char discard[64];
    while (!g_stop) {
        ssize_t n = read(STDIN_FILENO, discard, sizeof(discard));
        if (n == 0) {
            break;
        }
        if (n < 0 && errno != EINTR) {
            break;
        }
    }
    close(utun_fd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "gate") == 0) {
        if (argc == 2) {
            return run_gate_privileged();
        }
        if (argc == 3 && strcmp(argv[2], "--unprivileged") == 0) {
            return run_gate_unprivileged();
        }
    } else if (argc >= 2 && strcmp(argv[1], "hold") == 0) {
        if (argc == 2) {
            return run_hold(false, NULL);
        }
        if (argc == 3 && strcmp(argv[2], "--halves") == 0) {
            return run_hold(true, NULL);
        }
        if (argc == 4 && strcmp(argv[2], "--prefix") == 0) {
            return run_hold(false, argv[3]);
        }
    } else if (argc >= 5 && argc <= 6 && strcmp(argv[1], "transport") == 0) {
        uint16_t port = 443;
        if (argc == 6) {
            char *end = NULL;
            unsigned long p = strtoul(argv[5], &end, 10);
            if (end == argv[5] || *end != '\0' || p == 0 || p > 65535ul) {
                fprintf(stderr, "invalid port: %s\n", argv[5]);
                return 2;
            }
            port = (uint16_t)p;
        }
        return run_transport(argv[2], argv[3], argv[4], port);
    }
    fprintf(stderr, "usage: route_probe gate [--unprivileged] | hold [--halves | --prefix CIDR] | transport IFACE GATEWAY ADDRESS [PORT]\n");
    return 2;
}
