#include "cwru_tunnel.h"
#include "tun_device.hpp"
#include <atomic>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <openssl/ssl.h>
#include <openvpn/io/io.hpp>
#include "ovpncli.hpp"

namespace api = openvpn::ClientAPI;
static_assert(std::atomic<uint32_t>::is_always_lock_free);

static cwru_tunnel_state_t state_kind(const std::string &name)
{
    static constexpr std::pair<const char *, cwru_tunnel_state_t> states[] = {
        {"RECONNECTING", CWRU_TUNNEL_STATE_RECONNECTING}, {"AUTH_PENDING", CWRU_TUNNEL_STATE_AUTH_PENDING},
        {"ASSIGN_IP", CWRU_TUNNEL_STATE_ASSIGN_IP}, {"GET_CONFIG", CWRU_TUNNEL_STATE_GET_CONFIG},
        {"ADD_ROUTES", CWRU_TUNNEL_STATE_ADD_ROUTES}, {"DISCONNECTED", CWRU_TUNNEL_STATE_DISCONNECTED},
        {"AUTH_FAILED", CWRU_TUNNEL_STATE_AUTH_FAILED}, {"SESSION_EXPIRED", CWRU_TUNNEL_STATE_SESSION_EXPIRED}
    };
    for (auto [text, kind] : states)
        if (name == text)
            return kind;
    return CWRU_TUNNEL_STATE_OTHER;
}

static bool has_nul(const std::string &value)
{
    return value.find('\0') != value.npos;
}

template <typename Emit>
static void connected(const DeviceRecord &device, const api::ConnectionInfo &info, Emit emit)
{
    struct InvalidText {};
    auto text = [](const std::string &s) {
        if (has_nul(s))
            throw InvalidText{};
        return s.c_str();
    };
    try {
        struct ServerFields {
            std::vector<cwru_tunnel_dns_address_t> addresses;
            std::vector<const char *> domains;
            std::string security, transport;
        };
        std::vector<ServerFields> fields(info.dnsOptions.servers.size());
        std::vector<cwru_tunnel_dns_server_t> servers;
        for (const auto &[priority, server] : info.dnsOptions.servers) {
            auto &f = fields[servers.size()];
            for (const auto &address : server.addresses)
                f.addresses.push_back({text(address.address), static_cast<uint16_t>(address.port)});
            for (const auto &domain : server.domains)
                f.domains.push_back(text(domain.domain));
            f.security = server.dnssec_string();
            f.transport = server.transport_string();
            servers.push_back({priority, f.addresses.data(), f.addresses.size(), f.domains.data(), f.domains.size(),
                               text(f.security), text(f.transport), text(server.sni)});
        }
        std::vector<const char *> search;
        for (const auto &domain : info.dnsOptions.search_domains)
            search.push_back(text(domain.domain));
        cwru_tunnel_connection_t snapshot{text(device.name), device.index,
                                          device.ipv4.empty() ? nullptr : device.ipv4.c_str(),
                                          device.ipv6.empty() ? nullptr : device.ipv6.c_str(),
                                          text(info.serverHost), text(info.serverIp), servers.data(), servers.size(),
                                          search.data(), search.size()};
        emit({.kind = CWRU_TUNNEL_CONNECTED, .connection = &snapshot});
    } catch (const InvalidText &) {
        emit({.kind = CWRU_TUNNEL_OVERFLOW});
    }
}

class BridgeClient final : public api::OpenVPNClient {
public:
    BridgeClient(cwru_tunnel_event_fn deliver, void *context) : deliver_(deliver), context_(context) {}

    void set_index(uint32_t index) noexcept { index_ = index; }

    bool start(const char *profile, const char *gui, const char *server)
    {
        {
            std::lock_guard lock(mutex_);
            if (started_)
                return false;
            started_ = true;
        }
        api::Config config;
        config.content = profile;
        config.guiVersion = gui;
        if (server)
            config.serverOverride = server;
        config.ssoMethods = "webauth";
        config.info = true;
        config.dhcpSearchDomainsAsSplitDomains = false;
        config.dco = false;
        config.allowUnusedAddrFamilies = "yes";
        config.tunPersist = true;
        config.protoVersionOverride = 4;
        if (eval_config(config).error)
            return false;
        worker_ = std::thread([this] {
            bool failed;
            try { failed = connect().error; }
            catch (...) { failed = true; }
            if (failed)
                emit({.kind = CWRU_TUNNEL_STATE, .state = CWRU_TUNNEL_STATE_OTHER, .name = "CORE_STATUS",
                      .info = "", .is_error = true, .is_fatal = true});
            emit({.kind = CWRU_TUNNEL_STOPPED});
        });
        return true;
    }

    void resolve(uint64_t request, bool allowed) noexcept
    {
        std::lock_guard lock(mutex_);
        if (request && request == outstanding_ && !decision_ && !stopping_) {
            decision_ = allowed;
            changed_.notify_one();
        }
    }

    void request_stop() noexcept
    {
        {
            std::lock_guard lock(mutex_);
            if (stopping_)
                return;
            stopping_ = true;
            changed_.notify_one();
        }
        stop();
    }

    void request_reconnect(int seconds) noexcept { reconnect(seconds); }

    ~BridgeClient() override
    {
        if (worker_.joinable())
            worker_.join();
    }

private:
    cwru_tunnel_event_fn deliver_;
    void *context_;
    PendingDevice pending_;
    DeviceRecord device_;
    std::atomic<uint32_t> index_{0};
    std::mutex mutex_;
    std::condition_variable changed_;
    uint64_t sequence_ = 0, outstanding_ = 0;
    std::optional<bool> decision_;
    bool started_ = false, stopping_ = false;
    std::thread worker_;

    void emit(const cwru_tunnel_event_t &value) { deliver_(context_, &value); }

    bool socket_protect(openvpn_io::detail::socket_type socket, std::string remote, bool ipv6) override
    {
        std::unique_lock lock(mutex_);
        if (ipv6 || stopping_)
            return false;
        if (has_nul(remote)) {
            lock.unlock();
            emit({.kind = CWRU_TUNNEL_OVERFLOW});
            return false;
        }
        const auto request = ++sequence_;
        outstanding_ = request;
        decision_.reset();
        lock.unlock();
        emit({.kind = CWRU_TUNNEL_ENDPOINT, .info = remote.c_str(), .request = request});
        lock.lock();
        changed_.wait(lock, [this] { return decision_.has_value() || stopping_; });
        outstanding_ = 0;
        const auto index = index_.load();
        return !stopping_ && *decision_ && index && setsockopt(socket, IPPROTO_IP, IP_BOUND_IF, &index, sizeof(index)) == 0;
    }

    bool tun_builder_new() override { pending_ = {}; return true; }
    bool tun_builder_set_layer(int layer) override { return layer == 3; }
    bool tun_builder_add_address(const std::string &address, int prefix, const std::string &gateway, bool ipv6, bool net30) override
    {
        return pending_.add(address, prefix, gateway, ipv6, net30);
    }
    bool tun_builder_set_mtu(int mtu) override
    {
        if (mtu < 576 || mtu > 9000)
            return false;
        pending_.mtu = mtu;
        return true;
    }
    bool tun_builder_set_allow_family(int family, bool allow) override
    {
        if (family == AF_INET6)
            pending_.block_ipv6 = !allow;
        return true;
    }
    bool tun_builder_set_remote_address(const std::string &, bool) override { return true; }
    bool tun_builder_set_route_metric_default(int) override { return true; }
    bool tun_builder_reroute_gw(bool, bool, unsigned) override { return true; }
    bool tun_builder_add_route(const std::string &, int, int, bool) override { return true; }
    bool tun_builder_exclude_route(const std::string &, int, int, bool) override { return true; }
    bool tun_builder_set_dns_options(const openvpn::DnsOptions &) override { return true; }
    bool tun_builder_set_session_name(const std::string &) override { return true; }
    bool tun_builder_add_proxy_bypass(const std::string &) override { return true; }
    bool tun_builder_set_proxy_auto_config_url(const std::string &) override { return true; }
    bool tun_builder_set_proxy_http(const std::string &, int) override { return true; }
    bool tun_builder_set_proxy_https(const std::string &, int) override { return true; }
    bool tun_builder_add_wins_server(const std::string &) override { return true; }
    bool tun_builder_set_allow_local_dns(bool) override { return true; }
    int tun_builder_establish() override
    {
        DeviceRecord established;
        int fd = open_tunnel_device(pending_, established);
        if (fd >= 0) {
            std::lock_guard lock(mutex_);
            device_ = std::move(established);
        }
        return fd;
    }

    void event(const api::Event &e) override
    {
        if (e.name == "CONNECTED") {
            DeviceRecord device;
            {
                std::lock_guard lock(mutex_);
                device = device_;
            }
            connected(device, connection_info(), [this](const cwru_tunnel_event_t &value) { emit(value); });
            return;
        }
        const auto kind = e.name == "INFO" ? CWRU_TUNNEL_INFO : CWRU_TUNNEL_STATE;
        if (has_nul(e.name) || has_nul(e.info))
            emit({.kind = CWRU_TUNNEL_OVERFLOW});
        else
            emit({.kind = kind, .state = state_kind(e.name),
                  .name = e.name.c_str(), .info = e.info.c_str(), .is_error = e.error, .is_fatal = e.fatal});
    }
    void acc_event(const api::AppCustomControlMessageEvent &e) override
    {
        if (e.protocol.size() >= CWRU_TUNNEL_INFO_BYTES ||
            e.payload.size() > CWRU_TUNNEL_INFO_BYTES - 1 - e.protocol.size() ||
            has_nul(e.protocol) || has_nul(e.payload)) {
            emit({.kind = CWRU_TUNNEL_OVERFLOW});
            return;
        }
        auto info = e.protocol + ":" + e.payload;
        emit({.kind = CWRU_TUNNEL_APP_CONTROL, .info = info.c_str()});
    }
    void log(const api::LogInfo &line) override { emit({.kind = CWRU_TUNNEL_LOG, .info = line.text.c_str()}); }
    bool pause_on_connection_timeout() override { return false; }
    void external_pki_cert_request(api::ExternalPKICertRequest &request) override { request.error = true; }
    void external_pki_sign_request(api::ExternalPKISignRequest &request) override { request.error = true; }
};

struct cwru_tunnel { BridgeClient client; };

cwru_tunnel_t *cwru_tunnel_create(cwru_tunnel_event_fn callback, void *context)
{
    try {
        if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, nullptr) != 1)
            return nullptr;
        return new cwru_tunnel{{callback, context}};
    } catch (...) {
        return nullptr;
    }
}
bool cwru_tunnel_start(cwru_tunnel_t *t, const char *profile, const char *gui, const char *server)
{
    try { return t->client.start(profile, gui, server); }
    catch (...) { return false; }
}
void cwru_tunnel_set_physical_index(cwru_tunnel_t *t, uint32_t index) { t->client.set_index(index); }
void cwru_tunnel_resolve_endpoint(cwru_tunnel_t *t, uint64_t request, bool allowed) { t->client.resolve(request, allowed); }
void cwru_tunnel_stop(cwru_tunnel_t *t) { t->client.request_stop(); }
void cwru_tunnel_reconnect(cwru_tunnel_t *t, int seconds) { t->client.request_reconnect(seconds); }
void cwru_tunnel_destroy(cwru_tunnel_t *t) { delete t; }
