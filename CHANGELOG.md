# Changelog

## v1.0.0

- Parse Solflare vault envelopes and validate every field before decryption.
- Recover passphrases from a candidate list using PBKDF2 or scrypt key derivation.
- Verify the HMAC-SHA256 MAC and export the raw key material on match.
