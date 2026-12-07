require "openssl"
require "jwt"

module Billing
  class Signer
    ALG = "RS256".freeze

    def initialize(pem_path = ENV.fetch("BILLING_KEY", "config/billing.pem"))
      @key = OpenSSL::PKey::RSA.new(File.read(pem_path))
    end

    def token(claims)
      JWT.encode(claims, @key, ALG)
    end

    def verify(token)
      JWT.decode(token, @key.public_key, true, algorithm: ALG).first
    end
  end
end
