#pragma once
#include <netinet/in.h>
#include <optional>
#include <string>

struct PendingDevice {
    struct IPv4 { in_addr local, peer; int prefix; };
    struct IPv6 { in6_addr local; int prefix; };
    std::optional<IPv4> v4;
    std::optional<IPv6> v6;
    int mtu = 1500;
    bool block_ipv6 = false;

    bool add(const std::string &address, int prefix, const std::string &gateway, bool ipv6, bool net30);
};

struct DeviceRecord {
    std::string name, ipv4, ipv6;
    unsigned index = 0;
};

int open_tunnel_device(const PendingDevice &device, DeviceRecord &record);
