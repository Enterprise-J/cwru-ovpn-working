#include "cwru_system.h"
#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <dns_sd.h>
#include <mach/mach_time.h>
#include <resolv.h>
#include <strings.h>
#include <sys/event.h>
#include <unistd.h>
#include <array>
#include <cerrno>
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
    int queue = kqueue();
    unsigned responses = 0;
    bool invalid = false;

    ~Lookup() {
        if (queue >= 0)
            close(queue);
    }
};

struct Request {
    Lookup &lookup;
    DNSServiceProtocol protocol;
    DNSServiceRef service = nullptr;
    bool complete = false;

    ~Request() {
        if (service)
            DNSServiceRefDeallocate(service);
    }
};

void collect(DNSServiceRef, DNSServiceFlags flags, uint32_t, DNSServiceErrorType error,
             const char *, const sockaddr *address, uint32_t, void *opaque) {
    auto &request = *static_cast<Request *>(opaque);
    auto &lookup = request.lookup;
    if (++lookup.responses > limit) {
        lookup.invalid = true;
        return;
    }
    if (error == kDNSServiceErr_NoSuchRecord) {
        request.complete = true;
        return;
    }
    if (error != kDNSServiceErr_NoError) {
        lookup.invalid = true;
        return;
    }
    if (!(flags & kDNSServiceFlagsAdd)) {
        lookup.invalid = true;
        return;
    }
    const int family = request.protocol == kDNSServiceProtocol_IPv4 ? AF_INET : AF_INET6;
    const void *ip = family == AF_INET
        ? static_cast<const void *>(&reinterpret_cast<const sockaddr_in *>(address)->sin_addr)
        : static_cast<const void *>(&reinterpret_cast<const sockaddr_in6 *>(address)->sin6_addr);
    char literal[INET6_ADDRSTRLEN];
    inet_ntop(family, ip, literal, sizeof literal);
    lookup.callback(lookup.context, literal);
    request.complete = !(flags & kDNSServiceFlagsMoreComing);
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
    const auto start = mach_continuous_time();
    mach_timebase_info_data_t scale;
    mach_timebase_info(&scale);
    const auto deadline = start + timeout_seconds * 1'000'000'000ULL * scale.denom / scale.numer;
    Lookup lookup{callback, context};
    if (lookup.queue < 0)
        return false;
    kevent64_s timer{};
    timer.filter = EVFILT_TIMER;
    timer.flags = EV_ADD | EV_ONESHOT;
    timer.fflags = NOTE_MACHTIME | NOTE_ABSOLUTE | NOTE_MACH_CONTINUOUS_TIME;
    timer.data = deadline;
    if (kevent64(lookup.queue, &timer, 1, nullptr, 0, 0, nullptr) < 0)
        return false;
    Request requests[] = {{lookup, kDNSServiceProtocol_IPv4}, {lookup, kDNSServiceProtocol_IPv6}};
    const unsigned count = dual_stack ? 2 : 1;
    for (unsigned i = 0; i < count; ++i) {
        auto &request = requests[i];
        DNSServiceRef service;
        if (DNSServiceGetAddrInfo(&service, kDNSServiceFlagsReturnIntermediates, 0, request.protocol,
                                  host, collect, &request) != kDNSServiceErr_NoError)
            return false;
        request.service = service;
        kevent64_s watch{};
        watch.ident = DNSServiceRefSockFD(service);
        watch.filter = EVFILT_READ;
        watch.flags = EV_ADD;
        watch.udata = i;
        if (kevent64(lookup.queue, &watch, 1, nullptr, 0, 0, nullptr) < 0)
            return false;
    }
    unsigned pending = count;
    while (pending) {
        kevent64_s event{};
        int ready = kevent64(lookup.queue, nullptr, 0, &event, 1, 0, nullptr);
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready < 0 || event.filter == EVFILT_TIMER)
            return false;
        auto &request = requests[event.udata];
        if (DNSServiceProcessResult(request.service) != kDNSServiceErr_NoError || lookup.invalid)
            return false;
        if (request.complete) {
            event.flags = EV_DELETE;
            if (kevent64(lookup.queue, &event, 1, nullptr, 0, 0, nullptr) < 0)
                return false;
            --pending;
        }
    }
    return mach_continuous_time() < deadline;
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
    state.options = RES_INIT | RES_RECURSE | RES_IGNTC;
    std::array<unsigned char, NS_MAXMSG> bytes;
    int size = res_nquery(&state, host, ns_c_in, ns_t_a, bytes.data(), bytes.size());
    res_ndestroy(&state);
    ns_msg reply;
    if (size < NS_HFIXEDSZ || static_cast<size_t>(size) > bytes.size() || (bytes[2] & 0x02) ||
        ns_get16(bytes.data() + 4) > 1 ||
        ns_get16(bytes.data() + 6) + ns_get16(bytes.data() + 8) + ns_get16(bytes.data() + 10) > limit ||
        ns_initparse(bytes.data(), size, &reply) < 0)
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
                inet_ntop(AF_INET, &ip, literal, sizeof literal);
                callback(context, literal);
            }
            return;
        }
    } catch (const std::bad_alloc &) {
        return;
    }
}
