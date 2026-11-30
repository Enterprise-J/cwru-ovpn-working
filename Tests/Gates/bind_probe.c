#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <unistd.h>

static size_t sa_advance(uint8_t sa_len) {
    return sa_len == 0 ? 4u : ((size_t)sa_len + 3u) & ~(size_t)3u;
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

static bool inspect_dump_for_address(struct in_addr target,
                                     bool has_transport, unsigned int expect_ifindex,
                                     struct in_addr expect_gw,
                                     size_t *out_matches, size_t *out_surviving,
                                     size_t *out_surviving_transport) {
    int mib[6] = { CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP2, 0 };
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

    size_t matches = 0;
    size_t surviving = 0;
    size_t surviving_transport = 0;
    size_t pos = 0;
    while (pos < len) {
        if (len - pos < sizeof(struct rt_msghdr2)) {
            free(buf);
            return false;
        }
        const struct rt_msghdr2 *rtm = (const struct rt_msghdr2 *)(buf + pos);
        if (rtm->rtm_msglen < sizeof(struct rt_msghdr2) || pos + rtm->rtm_msglen > len) {
            free(buf);
            return false;
        }
        if (rtm->rtm_version == RTM_VERSION) {
            const uint8_t *payload = buf + pos + sizeof(struct rt_msghdr2);
            size_t payload_len = rtm->rtm_msglen - sizeof(struct rt_msghdr2);
            size_t offset = 0;
            bool has_dst = false;
            bool has_mask = false;
            bool has_gw4 = false;
            struct in_addr dst4;
            struct in_addr mask4;
            struct in_addr gw4;
            memset(&dst4, 0, sizeof(dst4));
            memset(&mask4, 0, sizeof(mask4));
            memset(&gw4, 0, sizeof(gw4));
            char gw_str[INET6_ADDRSTRLEN + 16];
            strlcpy(gw_str, "-", sizeof(gw_str));

            for (int i = 0; i < RTAX_MAX; ++i) {
                if ((rtm->rtm_addrs & (1 << i)) == 0) {
                    continue;
                }
                if (offset >= payload_len) {
                    free(buf);
                    return false;
                }
                uint8_t sa_len = payload[offset];
                size_t step = sa_advance(sa_len);
                if (offset + step > payload_len) {
                    free(buf);
                    return false;
                }
                const uint8_t *sa = payload + offset;
                uint8_t fam = sa_len >= 2 ? sa[1] : 0;
                if (i == RTAX_DST && fam == AF_INET && sa_len >= sizeof(struct sockaddr_in)) {
                    struct sockaddr_in sin;
                    memcpy(&sin, sa, sizeof(sin));
                    dst4 = sin.sin_addr;
                    has_dst = true;
                } else if (i == RTAX_GATEWAY) {
                    if (fam == AF_INET && sa_len >= sizeof(struct sockaddr_in)) {
                        struct sockaddr_in sin;
                        memcpy(&sin, sa, sizeof(sin));
                        gw4 = sin.sin_addr;
                        has_gw4 = true;
                        inet_ntop(AF_INET, &sin.sin_addr, gw_str, sizeof(gw_str));
                    } else if (fam == AF_LINK && sa_len >= offsetof(struct sockaddr_dl, sdl_data)) {
                        struct sockaddr_dl sdl;
                        memset(&sdl, 0, sizeof(sdl));
                        size_t copy_len = sa_len < sizeof(sdl) ? sa_len : sizeof(sdl);
                        memcpy(&sdl, sa, copy_len);
                        snprintf(gw_str, sizeof(gw_str), "link#%u", sdl.sdl_index);
                    }
                } else if (i == RTAX_NETMASK) {
                    struct sockaddr_in sin;
                    memset(&sin, 0, sizeof(sin));
                    size_t copy_len = sa_len < sizeof(sin) ? sa_len : sizeof(sin);
                    if (copy_len > 0) {
                        memcpy(&sin, sa, copy_len);
                    }
                    mask4 = sin.sin_addr;
                    has_mask = true;
                }
                offset += step;
            }

            bool is_host_match = has_dst && dst4.s_addr == target.s_addr &&
                                 ((rtm->rtm_flags & RTF_HOST) != 0 ||
                                  (has_mask && mask4.s_addr == htonl(0xffffffffu)));
            if (is_host_match) {
                ++matches;
                bool dropped = ((rtm->rtm_flags & RTF_WASCLONED) != 0) &&
                               ((rtm->rtm_parentflags & RTF_PRCLONING) != 0);
                if (!dropped) {
                    ++surviving;
                    int required = RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_STATIC | RTF_IFSCOPE;
                    if (has_transport &&
                        (rtm->rtm_flags & required) == required &&
                        (rtm->rtm_flags & (RTF_WASCLONED | RTF_REJECT | RTF_BLACKHOLE)) == 0 &&
                        rtm->rtm_index == expect_ifindex &&
                        has_gw4 && gw4.s_addr == expect_gw.s_addr) {
                        ++surviving_transport;
                    }
                }
                char dst_str[INET_ADDRSTRLEN];
                char ifname[IFNAMSIZ];
                char flags_str[32];
                char pflags_str[32];
                inet_ntop(AF_INET, &dst4, dst_str, sizeof(dst_str));
                if (if_indextoname(rtm->rtm_index, ifname) == NULL) {
                    snprintf(ifname, sizeof(ifname), "if#%u", rtm->rtm_index);
                }
                format_flags(rtm->rtm_flags, flags_str, sizeof(flags_str));
                format_flags(rtm->rtm_parentflags, pflags_str, sizeof(pflags_str));
                printf("dump dst=%s/32 if=%s gw=%s flags=0x%x(%s) parentflags=0x%x(%s) am4_dropped=%s\n",
                       dst_str, ifname, gw_str,
                       (unsigned int)rtm->rtm_flags, flags_str,
                       (unsigned int)rtm->rtm_parentflags, pflags_str,
                       dropped ? "yes" : "no");
            }
        }
        pos += rtm->rtm_msglen;
    }

    free(buf);
    *out_matches = matches;
    *out_surviving = surviving;
    *out_surviving_transport = surviving_transport;
    return true;
}

int main(int argc, char **argv) {
    if (argc < 3 || argc > 6) {
        fprintf(stderr, "usage: bind_probe IFACE ADDRESS [PORT] [--transport GATEWAY]\n");
        return 2;
    }
    const char *iface = argv[1];
    const char *addr_str = argv[2];
    uint16_t port = 443;
    bool has_transport = false;
    struct in_addr transport_gw;
    memset(&transport_gw, 0, sizeof(transport_gw));

    int argi = 3;
    if (argi < argc && strcmp(argv[argi], "--transport") != 0) {
        char *end = NULL;
        unsigned long p = strtoul(argv[argi], &end, 10);
        if (end == argv[argi] || *end != '\0' || p == 0 || p > 65535ul) {
            fprintf(stderr, "invalid port: %s\n", argv[argi]);
            return 2;
        }
        port = (uint16_t)p;
        ++argi;
    }
    if (argi < argc) {
        if (strcmp(argv[argi], "--transport") != 0 || argi + 2 != argc) {
            fprintf(stderr, "usage: bind_probe IFACE ADDRESS [PORT] [--transport GATEWAY]\n");
            return 2;
        }
        if (inet_pton(AF_INET, argv[argi + 1], &transport_gw) != 1) {
            fprintf(stderr, "GATEWAY must be an IPv4 literal: %s\n", argv[argi + 1]);
            return 2;
        }
        has_transport = true;
    }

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

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_len = sizeof(dst);
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    if (inet_pton(AF_INET, addr_str, &dst.sin_addr) != 1) {
        fprintf(stderr, "ADDRESS must be an IPv4 literal: %s\n", addr_str);
        return 2;
    }

    bool udp_ok = false;
    bool tcp_ok = false;
    int udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    int tcp_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (udp_fd < 0 || tcp_fd < 0) {
        fprintf(stderr, "socket creation failed: %s\n", strerror(errno));
        if (udp_fd >= 0) {
            close(udp_fd);
        }
        if (tcp_fd >= 0) {
            close(tcp_fd);
        }
        return 1;
    }

    if (setsockopt(udp_fd, IPPROTO_IP, IP_BOUND_IF, &ifindex, sizeof(ifindex)) != 0) {
        fprintf(stderr, "UDP IP_BOUND_IF failed: %s\n", strerror(errno));
    } else if (connect(udp_fd, (const struct sockaddr *)&dst, sizeof(dst)) != 0) {
        fprintf(stderr, "UDP connect failed: %s\n", strerror(errno));
    } else {
        struct sockaddr_in local_udp;
        socklen_t local_len = sizeof(local_udp);
        if (getsockname(udp_fd, (struct sockaddr *)&local_udp, &local_len) == 0) {
            char local_str[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &local_udp.sin_addr, local_str, sizeof(local_str));
            udp_ok = contains_ipv4(iface_addrs, iface_addr_count, local_udp.sin_addr);
            printf("udp bound=%s(%u) local=%s remote=%s:%u\n",
                   iface, ifindex, local_str, addr_str, port);
        }
    }

    if (setsockopt(tcp_fd, IPPROTO_IP, IP_BOUND_IF, &ifindex, sizeof(ifindex)) != 0) {
        fprintf(stderr, "TCP IP_BOUND_IF failed: %s\n", strerror(errno));
    } else {
        int err = connect_tcp_with_timeout(tcp_fd, &dst, 10000);
        if (err != 0) {
            fprintf(stderr, "TCP connect failed: %s\n", strerror(err));
        } else {
            struct sockaddr_in local_tcp;
            socklen_t local_len = sizeof(local_tcp);
            if (getsockname(tcp_fd, (struct sockaddr *)&local_tcp, &local_len) == 0) {
                char local_str[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &local_tcp.sin_addr, local_str, sizeof(local_str));
                tcp_ok = contains_ipv4(iface_addrs, iface_addr_count, local_tcp.sin_addr);
                printf("tcp bound=%s(%u) local=%s remote=%s:%u\n",
                       iface, ifindex, local_str, addr_str, port);
            }
        }
    }

    size_t matches = 0;
    size_t surviving = 0;
    size_t surviving_transport = 0;
    bool dump_ok = inspect_dump_for_address(dst.sin_addr, has_transport, ifindex, transport_gw,
                                            &matches, &surviving, &surviving_transport);
    printf("dump_entries=%zu surviving=%zu\n", matches, surviving);

    close(tcp_fd);
    close(udp_fd);

    printf("%s\n", udp_ok ? "V3 UDP PASS" : "V3 UDP FAIL");
    printf("%s\n", tcp_ok ? "V3 TCP PASS" : "V3 TCP FAIL");
    bool third_ok = false;
    if (has_transport) {
        third_ok = udp_ok && tcp_ok && dump_ok && surviving == 1 && surviving_transport == 1;
        printf("%s\n", third_ok ? "V3 ROUTE PASS" : "V3 ROUTE FAIL");
    } else if (!udp_ok || !tcp_ok || (dump_ok && matches == 0)) {
        printf("V3 FILTER NOT TESTED\n");
    } else if (dump_ok && surviving == 0) {
        third_ok = true;
        printf("V3 FILTER PASS\n");
    } else {
        printf("V3 FILTER FAIL\n");
    }
    return (udp_ok && tcp_ok && third_ok) ? 0 : 1;
}
