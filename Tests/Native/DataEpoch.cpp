#include <openvpn/log/logsimple.hpp>
#include <openvpn/ssl/sslchoose.hpp>
#include <openvpn/crypto/data_epoch.hpp>
#include <array>
#include <cstdint>
#include <exception>
#include <iostream>

int main()
{
    std::array<std::uint8_t, 32> send_key{0x23};
    std::array<std::uint8_t, 32> receive_key{0x27};
    openvpn::DataChannelEpoch epoch{openvpn::CryptoAlgs::AES_256_GCM, openvpn::StaticKey{send_key.data(), send_key.size()},
                                    openvpn::StaticKey{receive_key.data(), receive_key.size()}, nullptr, 4};
    const openvpn::SessionStats::Ptr stats{new openvpn::SessionStats{}};
    try
    {
        epoch.replace_update_recv_key(5, stats);
        epoch.replace_update_recv_key(9, stats);
    }
    catch (const std::exception &error)
    {
        std::cerr << "Promotion to the last precomputed receive key failed: " << error.what() << '\n';
        return 1;
    }
    if (!epoch.lookup_decrypt_key(9) || !epoch.lookup_decrypt_key(5) || !epoch.lookup_decrypt_key(13) || epoch.lookup_decrypt_key(14))
    {
        std::cerr << "The receive window did not advance past the promoted key\n";
        return 1;
    }
    return 0;
}
