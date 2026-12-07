#pragma once
#include <array>
#include <cstdint>
#include <vector>
#include <sodium.h>

class SecureChannel {
public:
    SecureChannel();
    const std::array<unsigned char, crypto_box_PUBLICKEYBYTES>& boxPublic() const { return boxPk_; }
    std::vector<unsigned char> sealFor(const unsigned char* peerPk, const std::vector<unsigned char>& msg);
    std::array<unsigned char, crypto_sign_BYTES> signHandshake(const std::vector<unsigned char>& transcript);

private:
    std::array<unsigned char, crypto_box_PUBLICKEYBYTES> boxPk_{};
    std::array<unsigned char, crypto_box_SECRETKEYBYTES> boxSk_{};
    std::array<unsigned char, crypto_sign_PUBLICKEYBYTES> signPk_{};
    std::array<unsigned char, crypto_sign_SECRETKEYBYTES> signSk_{};
};
