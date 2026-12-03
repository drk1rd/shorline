resource "google_compute_ssl_policy" "legacy" {
  name                      = "legacy"
  min_tls_version           = "TLS_1_2"
  post_quantum_key_exchange = "DEFERRED"
}

resource "google_compute_ssl_policy" "modern" {
  name                      = "modern"
  post_quantum_key_exchange = "ENABLED"
}

resource "google_kms_crypto_key" "sig" {
  name     = "sig"
  purpose  = "ASYMMETRIC_SIGN"
  version_template {
    algorithm = "EC_SIGN_P256_SHA256"
  }
}

resource "google_kms_crypto_key" "pq" {
  name    = "pq"
  purpose = "ASYMMETRIC_SIGN"
  version_template {
    algorithm = "PQ_SIGN_ML_DSA_65"
  }
}
