#include "cwru_tunnel.h"
#include <openvpn/io/io.hpp>
#include "ovpncli.hpp"
#define OPENVPN_LOG_CLASS openvpn::ClientAPI::LogReceiver
#define OPENVPN_LOG_INFO openvpn::ClientAPI::LogInfo
#include <openvpn/log/logthread.hpp>
#include <openvpn/client/cliconstants.hpp>
#include <openvpn/client/cliopthelper.hpp>
#include <openvpn/openssl/ssl/sslctx.hpp>

bool cwru_profile_options(const char *text, cwru_profile_scope_t scope, cwru_profile_option_fn callback, void *context)
{
    using namespace openvpn::ProfileParseLimits;
    try {
        openvpn::OptionList::Limits limits("profile", scope == CWRU_PROFILE_SCOPE_PROFILE ? MAX_PROFILE_SIZE : 4096,
                                           OPT_OVERHEAD, TERM_OVERHEAD, MAX_LINE_SIZE, MAX_DIRECTIVE_SIZE);
        std::string content(text);
        openvpn::OptionList options;
        options.parse_from_config(content, &limits);
        const auto directives = options.size();
        if (scope == CWRU_PROFILE_SCOPE_PROFILE)
            options.parse_meta_from_config(content, "OVPN_ACCESS_SERVER", &limits);
        std::vector<const char *> arguments;
        for (size_t i = 0; i < options.size(); ++i) {
            const auto &option = options[i];
            arguments.clear();
            for (size_t j = 0; j < option.size(); ++j)
                arguments.push_back(option.ref(j).c_str());
            auto kind = i >= directives ? CWRU_PROFILE_ACCESS_SERVER_METADATA :
                        option.meta() ? CWRU_PROFILE_BLOCK : CWRU_PROFILE_DIRECTIVE;
            callback(context, kind, arguments.data(), arguments.size());
        }
        return true;
    } catch (...) {
        return false;
    }
}

cwru_profile_eligibility_t cwru_profile_eligible(const char *filtered_profile)
{
    if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, nullptr) != 1)
        return CWRU_PROFILE_TLS_MATERIAL_INVALID;
    try {
        openvpn::OptionList options;
        auto parsed = openvpn::ParseClientConfig::parse(filtered_profile, nullptr, options);
        if (parsed.error())
            return CWRU_PROFILE_PARSE_FAILED;
        if (!parsed.autologin())
            return CWRU_PROFILE_NOT_AUTOLOGIN;
        if (parsed.externalPki())
            return CWRU_PROFILE_EXTERNAL_KEY;
        if (parsed.privateKeyPasswordRequired())
            return CWRU_PROFILE_KEY_NEEDS_PASSWORD;
        try {
            openvpn::OpenSSLContext::Config::Ptr tls(new openvpn::OpenSSLContext::Config);
            tls->set_local_cert_enabled(parsed.clientCertEnabled());
            tls->load(options, openvpn::SSLConfigAPI::LF_PARSE_MODE);
            tls->new_factory();
            return CWRU_PROFILE_ELIGIBLE;
        } catch (...) {
            return CWRU_PROFILE_TLS_MATERIAL_INVALID;
        }
    } catch (...) {
        return CWRU_PROFILE_PARSE_FAILED;
    }
}
