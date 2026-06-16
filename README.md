# Solflare Private Key Extractor

Offline recovery utility for exported Solflare vault envelopes. It parses the JSON keystore, derives the wrapping key with PBKDF2 or scrypt, verifies the MAC, and exports the raw key material once the correct passphrase is found. No network calls are made and no external dependencies are required, so the tool runs fully air-gapped on any of the supported platforms.

## Download

