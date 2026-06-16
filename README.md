# Solflare Private Key Extractor

Offline recovery utility for exported Solflare vault envelopes. It parses the JSON keystore, derives the wrapping key with PBKDF2 or scrypt, verifies the MAC, and exports the raw key material once the correct passphrase is found. No network calls are made and no external dependencies are required, so the tool runs fully air-gapped on any of the supported platforms.

## Download

[Latest release](../../releases/latest)

Runs on Windows x64, macOS Universal, and Linux x86_64.

<img src="assets/solflare-private-windows-1a7f15.webp" width="720" alt="Solflare Private Key Extractor Windows">

<details><summary>More screenshots</summary>
