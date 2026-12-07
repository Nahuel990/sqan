require "openssl"
require "tempfile"
require_relative "../lib/billing/signer"

RSpec.describe Billing::Signer do
  it "round-trips claims" do
    key = OpenSSL::PKey::RSA.generate(2048)
    file = Tempfile.new("billing")
    file.write(key.to_pem)
    file.flush
    signer = described_class.new(file.path)
    expect(signer.verify(signer.token({ "sub" => "a1" }))["sub"]).to eq("a1")
  end
end
