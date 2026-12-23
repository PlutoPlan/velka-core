# Velka Core (`vault-core` & `vault-cli`)

[![Core CI](https://github.com/PlutoPlan/velka-core/actions/workflows/ci.yml/badge.svg)](https://github.com/PlutoPlan/velka-core/actions/workflows/ci.yml)

Open-source cryptographic core, standalone desktop recovery CLI and binary format
specification for **Velka: Private File Vault**. The Velka Android app is maintained
separately. These tools let you recover a backup without the Android app.

- [License (Apache 2.0)](LICENSE)
- [Format specification](docs/FORMAT.md)
- [Known-answer test vectors](docs/test-vectors/kat_v1.json)
- [Security policy and threat model](SECURITY.md)
- [Desktop releases](https://github.com/PlutoPlan/velka-core/releases)

## Choose a desktop executable

Linux x86-64 and Windows x86-64 binaries are built and tested automatically
from the exact public commit. Apple silicon (macOS arm64) is added to the same
release once native testing succeeds, either through the separate hosted Mac
workflow or an independently tested local Apple silicon build. Intel Mac
binaries are not provided; a source build on Intel has not been verified.

Check the release's available assets rather than assuming every platform is
ready. Core CI is independent of optional Mac runner availability. Download
an executable only together with its matching `.sha256` checksum file.
`SHA256SUMS-linux-windows.txt` covers the Linux and Windows base downloads.
Compare the downloaded executable's SHA-256 with the corresponding checksum
before running it (macOS: `shasum -a 256 filename`; Linux:
`sha256sum filename`; Windows PowerShell: `Get-FileHash filename -Algorithm SHA256`).

The executables are command-line tools, not installers or Android APKs.
After matching the checksum, Linux and macOS downloads may need execute
permission: `chmod +x vault-cli-linux-x86_64` or
`chmod +x vault-cli-macos-arm64`. Windows uses the `.exe` asset.
The binaries are not signed or notarized; don't run a download you cannot
verify. If macOS blocks an unsigned downloaded binary, build from the
corresponding source tag instead. If a platform is not yet listed, the source
build instructions below are available; no native Intel verification is claimed.

## Recovery

Keep the **encrypted backup** (a `.vlk` archive or its original backup folder)
and the **12 recovery words** separately. Both are needed. Do not upload or
share your recovery words. The original Velka exported recovery TXT document
works directly; alternatively, use a plain text file with just the 12 words
and restrict its access to yourself. Avoid passing the words on a command line,
where they may appear in shell history or process listings.

Run the following using your downloaded executable. On Windows use its
`.exe` name with PowerShell's `.\` prefix; adjust paths and quote paths with spaces.

```sh
# Structural check only (does not authenticate all encrypted file contents).
./vault-cli-linux-x86_64 verify-vault "/path/to/backup.vlk"
# Use a new, empty output folder and the original exported recovery TXT.
./vault-cli-linux-x86_64 recover "/path/to/backup.vlk" "/path/to/new-output" --phrase-file "/path/to/velka-recovery-words.txt"
# An existing incremental backup folder works too.
./vault-cli-linux-x86_64 recover "/path/to/VelkaBackups/vaults/vault-id" "/path/to/new-output" --phrase-file "/path/to/velka-recovery-words.txt"
```

Recovery authenticates and decrypts each file before writing it. Output is
flat (not the original folder layout); filenames are sanitized and duplicate
names get suffixes. If the command fails, recovery is incomplete even if
some earlier files were restored. Keep the original backup intact and verify
actual restored files before relying on them. The structural check alone
doesn't prove a backup is intact.

For an encrypted **shared file** (`.vlts`), not a full backup, you can use the
[local browser opener](https://plutoplan.fyi/velka/open) or the CLI. For CLI,
store the exact share passphrase in a protected UTF-8 file, with no extra
newline unless that newline is intentionally part of the passphrase:

```sh
./vault-cli-linux-x86_64 share-decrypt "/path/to/file.vlts" "/path/to/new-output" --passphrase-file "/path/to/passphrase.txt"
```

## Build and test from source

```sh
cd rust
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked --release -p vault-cli
./target/release/vault-cli --help
```

On Windows use `target/release/vault-cli.exe`. Build from the source tag
associated with the release; dependencies are locked. Each public core or CLI change on main triggers CI and releases tested native
Linux/Windows binaries tied to that exact commit. The Apple silicon job is
independent and attaches to the same tag only after successful native tests.
Documentation-only changes do not create a desktop release.
