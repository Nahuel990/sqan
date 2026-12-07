#include "secure_channel.hpp"
#include <stdexcept>

SecureChannel::SecureChannel()
{
    if (sodium_init() < 0)
        throw std::runtime_error("libsodium init failed");
    crypto_box_keypair(boxPk_.data(), boxSk_.data());
    crypto_sign_ed25519_keypair(signPk_.data(), signSk_.data());
}

std::vector<unsigned char> SecureChannel::sealFor(const unsigned char* peerPk, const std::vector<unsigned char>& msg)
{
    std::vector<unsigned char> out(crypto_box_NONCEBYTES + crypto_box_MACBYTES + msg.size());
    randombytes_buf(out.data(), crypto_box_NONCEBYTES);
    if (crypto_box_easy(out.data() + crypto_box_NONCEBYTES, msg.data(), msg.size(), out.data(), peerPk,
                        boxSk_.data()) != 0)
        throw std::runtime_error("seal failed");
    return out;
}

std::array<unsigned char, crypto_sign_BYTES> SecureChannel::signHandshake(const std::vector<unsigned char>& transcript)
{
    std::array<unsigned char, crypto_sign_BYTES> sig{};
    crypto_sign_ed25519_detached(sig.data(), nullptr, transcript.data(), transcript.size(), signSk_.data());
    return sig;
}
