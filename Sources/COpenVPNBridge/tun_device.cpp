#include "tun_device.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cstring>
#include <net/if.h>
#include <netinet6/in6_var.h>
#include <stdint.h>
#include <sys/sockio.h>
#include <openvpn/tun/mac/utun.hpp>

bool PendingDevice::add(const std::string &address, int prefix, const std::string &gateway, bool ipv6, bool net30)
{
    const size_t capacity = ipv6 ? INET6_ADDRSTRLEN : INET_ADDRSTRLEN;
    if (prefix < 1 || prefix > (ipv6 ? 128 : 32) || address.size() >= capacity || gateway.size() >= capacity ||
        address.find('\0') != address.npos || gateway.find('\0') != gateway.npos)
        return false;
    if (ipv6) {
        IPv6 value{{}, prefix};
        in6_addr peer;
        if (v6 || inet_pton(AF_INET6, address.c_str(), &value.local) != 1 ||
            (!gateway.empty() && inet_pton(AF_INET6, gateway.c_str(), &peer) != 1))
            return false;
        v6 = value;
    } else {
        IPv4 value{{}, {}, prefix};
        if (v4 || inet_pton(AF_INET, address.c_str(), &value.local) != 1)
            return false;
        value.peer = value.local;
        if (!gateway.empty() && (net30 || gateway != "UNSPEC") && inet_pton(AF_INET, gateway.c_str(), &value.peer) != 1)
            return false;
        v4 = value;
    }
    return true;
}

static openvpn::ScopedFD control_socket(int family)
{
    openvpn::ScopedFD fd(socket(family, SOCK_DGRAM, 0));
    if (fd.defined())
        openvpn::SockOpt::set_cloexec(fd());
    return fd;
}

static sockaddr socket_address(in_addr address)
{
    sockaddr_in v4{};
    v4.sin_len = sizeof(v4);
    v4.sin_family = AF_INET;
    v4.sin_addr = address;
    sockaddr result;
    static_assert(sizeof(result) == sizeof(v4));
    std::memcpy(&result, &v4, sizeof(result));
    return result;
}

int open_tunnel_device(const PendingDevice &device, DeviceRecord &record)
{
    try {
        DeviceRecord next;
        openvpn::ScopedFD tunnel(openvpn::TunMac::UTun::utun_open(next.name));
        auto v4 = control_socket(AF_INET);
        if (!v4.defined())
            return -1;
        ifreq interface{};
        strlcpy(interface.ifr_name, next.name.c_str(), sizeof(interface.ifr_name));
        interface.ifr_mtu = device.mtu;
        if (ioctl(v4(), SIOCSIFMTU, &interface) < 0)
            return -1;
        if (device.v4) {
            const auto &address = *device.v4;
            ifaliasreq alias{};
            strlcpy(alias.ifra_name, next.name.c_str(), sizeof(alias.ifra_name));
            alias.ifra_addr = socket_address(address.local);
            alias.ifra_broadaddr = socket_address(address.peer);
            alias.ifra_mask = socket_address({htonl(UINT32_MAX << (32 - address.prefix))});
            if (ioctl(v4(), SIOCAIFADDR, &alias) < 0)
                return -1;
            char text[INET_ADDRSTRLEN];
            next.ipv4 = inet_ntop(AF_INET, &address.local, text, sizeof(text));
        }
        if (device.v6 && !device.block_ipv6) {
            auto v6 = control_socket(AF_INET6);
            if (!v6.defined())
                return -1;
            in6_aliasreq alias{};
            strlcpy(alias.ifra_name, next.name.c_str(), sizeof(alias.ifra_name));
            alias.ifra_addr.sin6_family = alias.ifra_prefixmask.sin6_family = AF_INET6;
            alias.ifra_addr.sin6_len = alias.ifra_prefixmask.sin6_len = sizeof(sockaddr_in6);
            alias.ifra_addr.sin6_addr = device.v6->local;
            int bits = device.v6->prefix;
            for (auto &byte : alias.ifra_prefixmask.sin6_addr.s6_addr) {
                byte = static_cast<uint8_t>(0xff00u >> std::min(bits, 8));
                bits = std::max(0, bits - 8);
            }
            alias.ifra_lifetime.ia6t_vltime = alias.ifra_lifetime.ia6t_pltime = UINT32_MAX;
            if (ioctl(v6(), SIOCAIFADDR_IN6, &alias) < 0)
                return -1;
            char text[INET6_ADDRSTRLEN];
            next.ipv6 = inet_ntop(AF_INET6, &device.v6->local, text, sizeof(text));
        }
        if (ioctl(v4(), SIOCGIFFLAGS, &interface) < 0)
            return -1;
        interface.ifr_flags |= IFF_UP;
        if (ioctl(v4(), SIOCSIFFLAGS, &interface) < 0)
            return -1;
        next.index = if_nametoindex(next.name.c_str());
        if (!next.index)
            return -1;
        record = std::move(next);
        return tunnel.release();
    } catch (...) {
        return -1;
    }
}
