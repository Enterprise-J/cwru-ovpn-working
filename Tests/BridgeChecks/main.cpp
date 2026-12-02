#include "../../Sources/COpenVPNBridge/bridge_client.cpp"
#include "../../Sources/COpenVPNBridge/tun_device.cpp"
#define OPENVPN_LOG_CLASS openvpn::ClientAPI::LogReceiver
#define OPENVPN_LOG_INFO openvpn::ClientAPI::LogInfo
#include <openvpn/log/logthread.hpp>
#include <openvpn/tun/client/tunprop.hpp>
#include <cstdio>
#include <string_view>

static int failures;

static void check(bool passed, const char *name)
{
    if (!passed) {
        std::fprintf(stderr, "%s\n", name);
        ++failures;
    }
}

struct Capture {
    std::vector<cwru_tunnel_event_kind_t> kinds;
    std::string info;

    static void receive(void *context, const cwru_tunnel_event_t *event)
    {
        auto &capture = *static_cast<Capture *>(context);
        capture.kinds.push_back(event->kind);
        capture.info = event->info ? event->info : "";
        if (event->kind == CWRU_TUNNEL_OVERFLOW)
            check(!event->name && !event->info && !event->connection && !event->request && !event->state &&
                  !event->is_error && !event->is_fatal, "overflow fields");
    }

    bool only(cwru_tunnel_event_kind_t kind)
    {
        const bool matched = kinds == std::vector{kind};
        kinds.clear();
        return matched;
    }
};

static void text_cases(api::OpenVPNClient &client, Capture &capture)
{
    const std::string nul("a\0b", 3);
    std::string oversize(CWRU_TUNNEL_INFO_BYTES + 1, 'a');
    oversize[1] = 0;
    client.acc_event({"proto", nul});
    check(capture.only(CWRU_TUNNEL_OVERFLOW), "NUL payload");
    client.acc_event({nul, "payload"});
    check(capture.only(CWRU_TUNNEL_OVERFLOW), "NUL protocol");
    client.acc_event({"p", oversize});
    check(capture.only(CWRU_TUNNEL_OVERFLOW), "oversized NUL payload");
    std::string payload(CWRU_TUNNEL_INFO_BYTES - 2, 'b');
    client.acc_event({"p", payload});
    check(capture.only(CWRU_TUNNEL_APP_CONTROL) && capture.info == "p:" + payload, "exact app-control limit");
    client.acc_event({"p", payload + "b"});
    check(capture.only(CWRU_TUNNEL_OVERFLOW), "one byte over app-control limit");
    client.event({.name = "CONNECTED", .info = nul});
    check(capture.only(CWRU_TUNNEL_CONNECTED), "unexported CONNECTED info");
    client.event({.error = true, .fatal = true, .name = "CONNECTED", .info = "clean"});
    check(capture.only(CWRU_TUNNEL_CONNECTED), "CONNECTED flags");
    for (const auto &name : {std::string("CONNECTED\0", 10), std::string("INFO\0", 5), nul}) {
        client.event({.name = name, .info = "clean"});
        check(capture.only(CWRU_TUNNEL_OVERFLOW), "NUL in exported name");
    }
    client.event({.name = "RECONNECTING", .info = nul});
    check(capture.only(CWRU_TUNNEL_OVERFLOW), "NUL state info");
    client.event({.name = "INFO", .info = nul});
    check(capture.only(CWRU_TUNNEL_OVERFLOW), "NUL info");
    client.event({.name = "INFO", .info = "ab"});
    check(capture.only(CWRU_TUNNEL_INFO) && capture.info == "ab", "clean info");
}

static bool configure(openvpn::TunBuilderBase &builder, const std::string &gateway)
{
    openvpn::OptionList options;
    options.parse_from_config("topology subnet\nifconfig 10.8.0.2 255.255.255.0\n" + gateway, nullptr);
    options.update_map();
    builder.tun_builder_new();
    try {
        openvpn::TunProp::configure_builder(&builder, nullptr, nullptr, openvpn::IP::Addr::from_string("192.0.2.1"),
                                            {}, options, nullptr, true);
        return true;
    } catch (const std::exception &) {
        return false;
    }
}

static void gateway_cases(openvpn::TunBuilderBase &builder)
{
    check(configure(builder, ""), "builder without route-gateway");
    check(configure(builder, "route-gateway 10.8.0.1"), "builder with route-gateway");
    check(!configure(builder, "route-gateway 10.8.0"), "builder malformed route-gateway");
    for (const std::string gateway : {"", "UNSPEC", "10.8.0.1"}) {
        PendingDevice device;
        in_addr expected{};
        inet_pton(AF_INET, gateway == "10.8.0.1" ? "10.8.0.1" : "10.8.0.2", &expected);
        check(device.add("10.8.0.2", 24, gateway, false, false) && device.v4->peer.s_addr == expected.s_addr,
              ("peer for '" + gateway + "'").c_str());
    }
    for (const char *gateway : {"10.8.0", "unspec", "2001:db8::1"})
        check(!PendingDevice{}.add("10.8.0.2", 24, gateway, false, false), gateway);
    check(!PendingDevice{}.add("10.8.0.2", 30, "UNSPEC", false, true), "net30 UNSPEC");
    check(!PendingDevice{}.add("2001:db8::2", 64, "UNSPEC", true, false), "IPv6 UNSPEC");
}

static void snapshot_cases()
{
    DeviceRecord device{"utun9", "198.51.100.2", "", 9};
    api::ConnectionInfo info;
    info.serverHost = "vpn.case.edu";
    info.serverIp = "192.0.2.1";
    info.vpnIp4 = "203.0.113.9";
    info.vpnIp6 = "2001:db8::9";
    info.dnsOptions.servers[4].addresses.emplace_back("192.0.2.53");
    for (bool ipv6 : {false, true}) {
        if (ipv6) {
            device.ipv6 = "2001:db8::2";
            info.vpnIp6.clear();
        }
        int events = 0;
        connected(device, info, [&](const cwru_tunnel_event_t &e) {
            ++events;
            const auto *s = e.connection;
            check(e.kind == CWRU_TUNNEL_CONNECTED && s && s->device == device.name && s->device_index == 9 &&
                  s->ipv4 == device.ipv4 && (ipv6 ? s->ipv6 && s->ipv6 == device.ipv6 : !s->ipv6) &&
                  s->server_host == info.serverHost && s->server_ip == info.serverIp && s->server_count == 1 &&
                  s->servers[0].priority == 4 && s->servers[0].address_count == 1 &&
                  std::string_view(s->servers[0].addresses[0].address) == "192.0.2.53", "snapshot sources");
        });
        check(events == 1, "one snapshot");
    }
    const std::string nul("a\0b", 3);
    auto &server = info.dnsOptions.servers[4];
    server.domains.emplace_back("case.edu");
    info.dnsOptions.search_domains.emplace_back("case.edu");
    Capture capture;
    auto compose = [&] { connected(device, info, [&](const cwru_tunnel_event_t &e) { Capture::receive(&capture, &e); }); };
    for (auto field : {&device.name, &info.serverHost, &info.serverIp, &server.addresses[0].address,
                       &server.domains[0].domain, &server.sni, &info.dnsOptions.search_domains[0].domain}) {
        const auto clean = *field;
        *field = nul;
        compose();
        check(capture.only(CWRU_TUNNEL_OVERFLOW), "NUL in exported snapshot field");
        *field = clean;
    }
    info.user = info.vpnIp4 = nul;
    compose();
    check(capture.only(CWRU_TUNNEL_CONNECTED), "unexported connection strings");
}

int main()
{
    Capture capture;
    BridgeClient client(Capture::receive, &capture);
    text_cases(client, capture);
    gateway_cases(client);
    snapshot_cases();
    api::OpenVPNClient &base = client;
    const std::string nul("a\0b", 3);
    check(!base.socket_protect(-1, nul, false) && capture.only(CWRU_TUNNEL_OVERFLOW), "active IPv4 NUL endpoint");
    check(!base.socket_protect(-1, nul, true) && capture.kinds.empty(), "IPv6 NUL endpoint");
    client.request_stop();
    check(!base.socket_protect(-1, nul, false) && capture.kinds.empty(), "stopped IPv4 NUL endpoint");
    return failures ? 1 : 0;
}
