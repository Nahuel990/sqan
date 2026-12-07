#include <iostream>
#include "secure_channel.hpp"

int main()
{
    SecureChannel me;
    SecureChannel peer;
    std::vector<unsigned char> hello{'h', 'i'};
    auto sig = me.signHandshake(hello);
    auto box = me.sealFor(peer.boxPublic().data(), hello);
    std::cout << "sig " << sig.size() << " box " << box.size() << std::endl;
}
