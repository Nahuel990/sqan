resource "google_kms_key_ring" "app" {
  name     = "app"
  location = "europe-west1"
}

resource "google_kms_crypto_key" "receipts" {
  name     = "receipt-signer"
  key_ring = google_kms_key_ring.app.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm = "RSA_SIGN_PKCS1_3072_SHA256"
  }
}

resource "google_kms_crypto_key" "pq_receipts" {
  name     = "receipt-signer-pq"
  key_ring = google_kms_key_ring.app.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = "PQ_SIGN_ML_DSA_65"
    protection_level = "SOFTWARE"
  }
}

resource "google_kms_crypto_key" "ec_trial" {
  count    = 0
  name     = "ec-trial"
  key_ring = google_kms_key_ring.app.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm = "EC_SIGN_P256_SHA256"
  }
}

resource "google_kms_crypto_key" "cookie_mac" {
  name     = "cookie-mac"
  key_ring = google_kms_key_ring.app.id
  purpose  = "MAC"

  version_template {
    algorithm = "HMAC_SHA256"
  }
}
