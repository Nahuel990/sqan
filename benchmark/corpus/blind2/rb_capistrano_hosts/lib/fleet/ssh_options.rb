module Fleet
  SSH_OPTIONS = {
    kex: %w[sntrup761x25519-sha512@openssh.com curve25519-sha256],
    host_key: %w[ssh-ed25519 ecdsa-sha2-nistp256],
    encryption: %w[chacha20-poly1305@openssh.com aes256-gcm@openssh.com],
    verify_host_key: :always,
    keys_only: true
  }.freeze
end
