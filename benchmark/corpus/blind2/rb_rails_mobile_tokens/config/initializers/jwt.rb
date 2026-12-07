JWT_SETTINGS = Rails.application.config_for(:jwt)

JWT_SIGNING_KEY =
  if (pem = ENV["JWT_SIGNING_KEY_PEM"]).present?
    OpenSSL::PKey.read(pem)
  else
    OpenSSL::PKey::EC.generate("prime256v1")
  end
