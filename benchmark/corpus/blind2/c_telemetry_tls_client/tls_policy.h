#ifndef TLS_POLICY_H
#define TLS_POLICY_H

/* Groups in preference order. Collectors that are not yet upgraded only speak the classic ones. */
#define TCLIENT_GROUPS "X25519MLKEM768:X25519:P-256"
/* Collectors on TLS 1.2 */
#define TCLIENT_TLS12_CIPHERS "ECDHE-ECDSA-AES256-GCM-SHA384"
#define TCLIENT_SIGALGS "ed25519:rsa_pss_rsae_sha256"

#endif
