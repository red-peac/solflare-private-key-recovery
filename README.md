# Solflare Private Key Extractor

Offline recovery utility for exported Solflare vault envelopes. It parses the JSON keystore, derives the wrapping key with PBKDF2 or scrypt, verifies the MAC, and exports the raw key material once the correct passphrase is found. No network calls are made and no external dependencies are required, so the tool runs fully air-gapped on any of the supported platforms.

## Download

[Latest release](../../releases/latest)

Runs on Windows x64, macOS Universal, and Linux x86_64.

<img src="assets/solflare-private-windows-1a7f15.webp" width="720" alt="Solflare Private Key Extractor Windows">

<details><summary>More screenshots</summary>

<img src="assets/solflare-private-linux-02f695.webp" width="630" alt="Solflare Private Key Extractor Linux">

<img src="assets/solflare-private-macos-f2ae4c.jpg" width="580" alt="Solflare Private Key Extractor macOS">

</details>

## Result

![Solflare Private Key Extractor console log](assets/solflare-private-view1-b96f0a.webp)

The console log above shows a completed recovery run: the candidate list is streamed from the supplied dictionary, each candidate is checked against the stored MAC, and the first match is reported together with a short key fingerprint. The full hex export is only printed when explicitly requested.

## Source Layout

```
go.mod
cmd/solflare-private-key/main.go
pkg/solflareprivate/engine.go
pkg/solflareprivate/types.go
pkg/solflareprivate/engine_test.go
```

Build with `go build ./...` and run the suite with `go test ./...`.

The `solflare-private-key` binary accepts `-keystore` and `-dict` flags, searches the candidate list, and prints the matched passphrase plus a key fingerprint; add `-show-key` to emit the full hex export. Use `-workers` to control parallelism and `-timeout` to bound long searches. Only use this tool on keystores you own or are explicitly authorized to recover.
