#include "cwru_system.h"
#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <dns_sd.h>
#include <poll.h>
#include <resolv.h>
#include <strings.h>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <map>
#include <new>
#include <string>
#include <vector>

namespace {
constexpr int limit = 256;
struct Lookup {
    cwru_system_address_fn callback;
    void *context;
    DNSServiceProtocol missing;
    unsigned responses = 0;
    bool more = true;
    bool invalid = false;
};

void collect(DNSServiceRef, DNSServiceFlags flags, uint32_t, DNSServiceErrorType error,
             const char *, const sockaddr *address, uint32_t, void *opaque) {
    auto &lookup = *static_cast<Lookup *>(opaque);
    if (++lookup.responses > limit || !(flags & kDNSServiceFlagsAdd) || !address ||
        (error != kDNSServiceErr_NoError && error != kDNSServiceErr_NoSuchRecord)) {
        lookup.invalid = true;
        return;
    }
    lookup.more = flags & kDNSServiceFlagsMoreComing;
    const void *ip;
    switch (address->sa_family) {
    case AF_INET:
        lookup.missing &= ~kDNSServiceProtocol_IPv4;
        ip = &reinterpret_cast<const sockaddr_in *>(address)->sin_addr;
        break;
    case AF_INET6:
        lookup.missing &= ~kDNSServiceProtocol_IPv6;
        ip = &reinterpret_cast<const sockaddr_in6 *>(address)->sin6_addr;
        break;
    default:
        return;
    }
    char literal[INET6_ADDRSTRLEN];
    if (error == kDNSServiceErr_NoError && inet_ntop(address->sa_family, ip, literal, sizeof literal))
        lookup.callback(lookup.context, literal);
}

bool upstream_address(const char *text, res_sockaddr_union &address) {
    if (inet_pton(AF_INET, text, &address.sin.sin_addr) == 1) {
        address.sin.sin_len = sizeof address.sin;
        address.sin.sin_family = AF_INET;
        address.sin.sin_port = htons(53);
        return true;
    }
    if (inet_pton(AF_INET6, text, &address.sin6.sin6_addr) != 1)
        return false;
    address.sin6.sin6_len = sizeof address.sin6;
    address.sin6.sin6_family = AF_INET6;
    address.sin6.sin6_port = htons(53);
    return true;
}
}

bool cwru_system_resolve_addresses(const char *host, bool dual_stack, int timeout_seconds,
                                   cwru_system_address_fn callback, void *context) {
    if (!host || !callback || timeout_seconds < 1 || timeout_seconds > 30)
        return false;
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_seconds);
    Lookup lookup{callback, context, static_cast<DNSServiceProtocol>(
        kDNSServiceProtocol_IPv4 | (dual_stack ? kDNSServiceProtocol_IPv6 : 0))};
    DNSServiceRef service;
    if (DNSServiceGetAddrInfo(&service, kDNSServiceFlagsReturnIntermediates, 0, lookup.missing,
                              host, collect, &lookup) != kDNSServiceErr_NoError)
        return false;
    pollfd socket{DNSServiceRefSockFD(service), POLLIN, 0};
    while (!lookup.invalid && (lookup.missing || lookup.more)) {
        auto remaining = std::chrono::ceil<std::chrono::milliseconds>(until - std::chrono::steady_clock::now()).count();
        if (remaining <= 0)
            break;
        int ready = poll(&socket, 1, static_cast<int>(remaining));
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready <= 0 || !(socket.revents & POLLIN) || DNSServiceProcessResult(service) != kDNSServiceErr_NoError)
            break;
    }
    DNSServiceRefDeallocate(service);
    return !lookup.invalid && !lookup.missing && !lookup.more;
}

void cwru_system_resolve_gateway(const char *host, const char *server, int timeout_seconds,
                                 cwru_system_address_fn callback, void *context) {
    res_sockaddr_union upstream{};
    if (!host || !server || !callback || timeout_seconds < 1 || timeout_seconds > 30 || !upstream_address(server, upstream))
        return;
    struct __res_9_state state{};
    if (res_ninit(&state) != 0)
        return;
    res_setservers(&state, &upstream, 1);
    state.retry = 1;
    state.retrans = timeout_seconds;
    state.options |= RES_IGNTC;
    std::array<unsigned char, NS_MAXMSG> bytes;
    int size = res_nquery(&state, host, ns_c_in, ns_t_a, bytes.data(), bytes.size());
    res_ndestroy(&state);
    ns_msg reply;
    if (size < 0 || static_cast<size_t>(size) > bytes.size() || ns_initparse(bytes.data(), size, &reply) < 0 ||
        ns_msg_getflag(reply, ns_f_tc) || ns_msg_count(reply, ns_s_an) > limit)
        return;
    struct NameOrder {
        bool operator()(const std::string &a, const std::string &b) const {
            return strcasecmp(a.c_str(), b.c_str()) < 0;
        }
    };
    struct Answer {
        std::string alias;
        std::vector<in_addr> addresses;
    };
    try {
        std::map<std::string, Answer, NameOrder> answers;
        for (int i = 0; i < ns_msg_count(reply, ns_s_an); ++i) {
            ns_rr record;
            if (ns_parserr(&reply, ns_s_an, i, &record) != 0)
                return;
            if (ns_rr_class(record) != ns_c_in)
                continue;
            if (ns_rr_type(record) == ns_t_cname) {
                char target[NS_MAXDNAME];
                if (ns_name_uncompress(bytes.data(), bytes.data() + size, ns_rr_rdata(record), target, sizeof target) != ns_rr_rdlen(record))
                    return;
                auto &answer = answers[ns_rr_name(record)];
                if (answer.alias.empty())
                    answer.alias = target;
            } else if (ns_rr_type(record) == ns_t_a && ns_rr_rdlen(record) == sizeof(in_addr)) {
                in_addr ip;
                std::memcpy(&ip, ns_rr_rdata(record), sizeof ip);
                answers[ns_rr_name(record)].addresses.push_back(ip);
            }
        }
        auto found = answers.find(host);
        for (int depth = 0; depth < 16 && found != answers.end(); ++depth) {
            if (!found->second.alias.empty()) {
                found = answers.find(found->second.alias);
                continue;
            }
            for (const in_addr &ip : found->second.addresses) {
                char literal[INET_ADDRSTRLEN];
                if (inet_ntop(AF_INET, &ip, literal, sizeof literal))
                    callback(context, literal);
            }
            return;
        }
    } catch (const std::bad_alloc &) {
        return;
    }
}
