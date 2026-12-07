class MobileToken
  def self.issue(user)
    now = Time.now.to_i
    claims = { sub: user.id, iss: JWT_SETTINGS[:issuer], iat: now, exp: now + JWT_SETTINGS[:ttl_seconds] }
    JWT.encode(claims, JWT_SIGNING_KEY, JWT_SETTINGS[:algorithm])
  end

  def self.decode(token)
    JWT.decode(token, JWT_SIGNING_KEY, true, algorithm: JWT_SETTINGS[:algorithm], iss: JWT_SETTINGS[:issuer]).first
  end
end
