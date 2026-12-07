require "openssl"

module Billing
  class DeviceLink
    def initialize
      @key = OpenSSL::PKey::EC.generate("prime256v1")
    end

    def public_der
      @key.public_to_der
    end

    def shared_secret(peer_der)
      peer = OpenSSL::PKey.read(peer_der)
      secret = @key.derive(peer)
      OpenSSL::Digest::SHA256.digest(secret)
    end
  end
end
