# Changelog

All notable changes to OxiCrypto are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.2] - Unreleased

### Added

### Changed

### Fixed

## [0.3.1] - 2026-12-14

### Added

- **`crates/oxicrypto-hash/formal/`** — a standalone verification package (`oxicrypto-hash-formal`, its own workspace, `publish = false`) with ten cargo-formal harnesses over the digest-length, builder and name API of `oxicrypto-hash`, and an `EXPECTED.toml` that records the verdict of each obligation. It is not a member of the root workspace and is not part of any published crate.

### Changed

- **One-shot digest helpers no longer go through a fallible path** (oxicrypto) — `sha256`, `sha512` and `blake3` call the infallible `hash_fixed` instead of `Hash::hash` plus `expect`. The digests are the same.
- **Ed25519 key expansion** (oxicrypto-sig) — `ed25519_ext` fills its 32-byte scalar with `copy_from_slice` instead of `try_into().expect`. No behaviour change.
- **Pre-release dependency pins moved to their final releases** (workspace) — `rsa` 0.10.0-rc.18 → 0.10.0, `p384` 0.14.0-rc.15 → 0.14.0, `p521` 0.14.0-rc.15 → 0.14.1, `k256` 0.14.0-rc.15 → 0.14.0, `argon2` 0.6.0-rc.8 → 0.6.0, `aes-gcm-siv` 0.12.0-rc.3 → 0.12.1, `ocb3` 0.2.0-rc.3 → 0.2.0, `ccm` 0.6.0-rc.3 → 0.6.1, `blake2` 0.11.0-rc.6 → 0.11.0, `slh-dsa` 0.2.0-rc.5 → 0.2.0. `ed448-goldilocks` and `x448` stay on their pre-releases (no final 0.14 on crates.io yet).
- **`rsa` 0.10 type names** (oxicrypto-sig) — `rsa::RsaPrivateKey` / `rsa::RsaPublicKey` (deprecated aliases in `rsa` 0.10.0) replaced by `rsa::PrivateKey` / `rsa::PublicKey`. No public API change.
- **Dependency upgrades** (workspace) — majors: `ed25519-dalek` 2.2.0 → 3.0.0, `x25519-dalek` 2.0.1 → 3.0.0, `curve25519-dalek` 4.1.3 → 5.1.0 (still exactly one `curve25519-dalek` in the tree). The dalek 5 line is on the same RustCrypto generation as the rest of the workspace (`digest` 0.11, `sha2` 0.11, `rand_core` 0.10, `signature` 3), so `digest` 0.10, `sha2` 0.10, `rand_core` 0.6, `signature` 2 and their dependants leave the lock file. No source change was needed beyond comments; `oxicrypto-sig`'s `std` feature now enables `ed25519-dalek/alloc`, because `ed25519-dalek` 3 removed its `std` feature. **Semver note:** `oxicrypto_sig::frost` and `oxicrypto_sig::musig2::aggregate_keys` take and return `curve25519_dalek::{Scalar, EdwardsPoint}`, so their signatures now name `curve25519-dalek` 5 types; code that passes `curve25519-dalek` 4 values to them must move its own `curve25519-dalek` requirement to 5.1. Nothing else in the public API of the published crates names a dalek type. Compatible: `sha2` 0.11.3, `blake3` 1.8.9, `aes-gcm` 0.11.1, `aes` 0.9.4 (also the `aes-cipher05` alias), `chacha20` 0.10.2, `getrandom` 0.4.4, `zeroize` 1.9.2, `serde` 1.0.230, `poly1305` 0.9.1, `ml-kem` 0.3.8, `ml-dsa` 0.1.3, `cpufeatures` 0.3.2, `aws-lc-rs` 1.20.0, `cryptoki` 0.12.1.

### Fixed

- **`oxicrypto-sig` 0.3.0 fails to build on a fresh dependency resolve** — the requirement `rsa = "0.10.0-rc.18"` now resolves to `rsa` 0.10.0 (released 2026-11-08), which moved the `rsa::pkcs1v15` module behind a new, non-default `pkcs1v15` feature. With `default-features = false`, `use rsa::pkcs1v15;` failed with E0432, so any crate depending on `oxicrypto-sig` 0.3.0 (or the `oxicrypto` facade) without an existing lock file could not compile. The workspace now requires `rsa` 0.10.0 with `features = ["encoding", "pkcs1v15"]`.

### Security

- **RUSTSEC-2026-0620: scalar multiplication arithmetic bug in the `curve25519-dalek` AVX-512 backend** (oxicrypto-sig) — on x86_64, the AVX-512 backend of `curve25519-dalek` 1.1.0–5.0.0 could return incorrect results for Edwards or Ristretto computations that include a scalar multiplication on an attacker-chosen point; the `serial`, `fiat` and `simd` (AVX2) backends are not affected. For `curve25519-dalek` 4.0.0–4.1.3, the version 0.3.0 resolved to, the advisory lists only builds made with a nightly compiler and run on a CPU with `avx512ifma` and `avx512vl` (runtime backend selection); stable-compiler builds do not use that backend. The advisory states that the x-only multiplication used by `x25519-dalek` is unaffected, and that for `ed25519-dalek` the worst case is a valid signature under an attacker-chosen public key being rejected. 0.3.1 requires `curve25519-dalek` >= 5.1.0, which contains the fix.
- **Curve25519 secrets are wiped on drop in every build** (oxicrypto-sig, oxicrypto-kex, oxicrypto-pq) — `ed25519-dalek` and `x25519-dalek` are now built with their `zeroize` feature unconditionally. Until 0.3.0, `ed25519-dalek` got it only through `oxicrypto-sig`'s `std` feature, and `x25519-dalek` never did: the `StaticSecret` and `SharedSecret` values that X25519 key agreement, X25519 key generation and the X-Wing hybrid KEM create internally were dropped without being cleared. The `SecretKey` / `SecretVec` containers that the public API returns were already zeroize-on-drop and are unchanged. No API change.

## [0.3.0] - 2026-08-06

### Added

- **SLH-DSA: final 2 FIPS 205 parameter sets** (oxicrypto-pq) — `SlhDsaShake192s`/`SlhDsaShake192f` (security category 3, SHAKE), completing all 12 FIPS 205 parameter sets (previously 10 of 12; `Shake192s`/`Shake192f` were available in the pinned `slh-dsa 0.2.0-rc.5` dependency but not yet wired up). Added via the existing `impl_slh_dsa_param!` macro, with SK/VK/signature length constants and key-size + sign/verify/tamper tests.
- **`negotiate_aead` TLS 1.3 cipher-suite negotiation** (oxicrypto-aead) — new `src/tls.rs`: `TlsCipherSuite` (5 TLS 1.3 suites, RFC 8446 §B.4), `from_iana_name`/`wire_code`, `aead_name_for_suite`, and `negotiate_aead(suite) -> Result<Box<dyn Aead>, CryptoError>`. Mirrors the `negotiate_mac`/`negotiate_sig`/`negotiate_kex` pattern already shipped in `oxicrypto-mac`/`oxicrypto-sig`/`oxicrypto-kex` — no `OxiTLS` dependency needed, so the "requires OxiTLS crate coordination" deferral on this item did not hold.
- **Coverage-guided `cargo-fuzz` harnesses** for the AEAD/MAC/PQ/KDF untrusted-input decoders that previously had none (`oxicrypto-hash` was the only crate with a `fuzz/` directory): `oxicrypto-aead` (`fuzz_sealed_box_open_no_panic` for `open_box`, `fuzz_key_unwrap_no_panic` for the RFC 3394 `aes{128,256}_key_unwrap`), `oxicrypto-mac` (`fuzz_hmac_truncated_no_panic`, exercising `verify_truncated`/`mac_truncated` on all three HMAC-SHA-2 variants — a direct regression guard for the truncated-HMAC panics fixed in 0.2.1), `oxicrypto-pq` (`fuzz_pq_key_share_from_wire`, exercising `PqKeyShare::from_wire` plus a decode/re-encode round-trip invariant), and `oxicrypto-kdf` (`fuzz_bcrypt_verify_no_panic`, a direct regression guard for the bcrypt char-boundary panic fixed below). Each new `fuzz/Cargo.toml` carries its own `[workspace]` table so these nightly-only, `libfuzzer-sys`-dependent crates stay out of the parent workspace's normal `cargo build`/`cargo test`. In the course of adding these, discovered and fixed that `oxicrypto-hash`'s pre-existing `fuzz/` crate was itself not actually buildable — `cargo metadata`/`cargo build` from inside it failed with "current package believes it's in a workspace when it's not" for lack of that same `[workspace]` table; all five fuzz crates (existing + 4 new) now build and were smoke-tested (tens of thousands to 1M+ iterations each, `cargo +nightly fuzz run`) with zero crashes.
- **Runnable `examples/`** for all 9 previously-example-less publishable sub-crates — `oxicrypto-aead`, `-cipher`, `-hash`, `-kdf`, `-kex`, `-mac`, `-pq`, `-rand`, `-sig` (previously only the `oxicrypto` facade crate had any). Each example is a real, `cargo run -p <crate> --example <name>`-verified walkthrough of that crate's headline API (e.g. AES-256-GCM/ChaCha20-Poly1305 seal+open with tamper detection, Ed25519/ECDSA-P256 sign+verify, X25519 key agreement into an HKDF-derived session key, ML-KEM-768 encapsulation + ML-DSA-65 signing, HKDF + bcrypt, HMAC + BLAKE3-keyed MAC, CSPRNG usage, one-shot vs. streaming hashing, and QUIC header protection per RFC 9001 §5.4). `oxicrypto-hash`'s example additionally builds under `--no-default-features` (alloc-free).
- **`rustfmt.toml` / `clippy.toml`** at the workspace root — pin formatting/lint configuration instead of inheriting whatever toolchain defaults happen to be active (`cargo fmt --check` already passed against the codebase's existing style; these files make that pinned rather than incidental). `clippy.toml` sets `msrv = "1.89"` to match `Cargo.toml`'s `rust-version`.
- **`crates/oxicrypto-cipher/TODO.md`** — this was the only one of 14 member crates without a tracked per-crate backlog file (and was missing from the root `TODO.md`'s per-crate index); both are now present. The crate itself needed no functional changes — its 3-function QUIC header-protection API was already complete and fully tested.

### Changed

- **`PqKeyShare::to_wire` is now fallible** (oxicrypto-pq, **breaking**) — returns `Result<Vec<u8>, CryptoError>` instead of `Vec<u8>`, returning `Err(CryptoError::Encoding)` for a payload longer than `u16::MAX` bytes instead of silently truncating the 2-byte wire length field via `len as u16` (which would wrap and desync the TLS 1.3 `key_share` frame for any consumer of the encoded bytes). Unreachable via any of the five currently-defined `PqGroup` values (the largest, `HybridMlKem1024P384`, is 1617 bytes), but `encode_encap_key`/`encode_ciphertext` accept arbitrary caller-supplied byte slices, so the bound is not guaranteed by the type system. New tests cover both the rejection and the `u16::MAX` boundary (accepted).
- **`deny.toml`**: the `ring` ban now carries a scoped `wrappers = ["oxicrypto-bench"]` exception (with a `reason`) instead of banning it unconditionally. `oxicrypto-bench` dev-depends on `ring` for its comparative benchmarks — a deliberate, dev-only edge that `cargo deny check bans` was nonetheless failing on, since `ring` is otherwise correctly banned workspace-wide. `cargo deny check bans` now passes; `aws-lc-rs` (also banned) does not appear in the default-feature dependency graph cargo-deny evaluates, so it needed no equivalent exception.
- **`.gitignore`**: `fuzz/corpus/`/`fuzz/artifacts/` widened to `**/fuzz/corpus/`/`**/fuzz/artifacts/` (plus a new `**/fuzz/coverage/`) — the previous pattern (a path containing a slash) is anchored to the repo root and only matched a top-level `fuzz/` directory, which doesn't exist; the workspace now has a `fuzz/` under five `crates/*/` directories.
- **Dependency upgrades** (workspace) — `oxicode` 0.2.4 → 0.2.5 → 0.2.6.

### Fixed

- **Broken intra-doc link in `oxicrypto-aead`'s new `tls` module** — the module-level doc comment used rustdoc intra-doc-link syntax for `oxicrypto_mac::negotiate_mac`, a crate `oxicrypto-aead` does not depend on, so `RUSTDOCFLAGS="-D warnings" cargo doc` failed with `unresolved link`. Demoted to a plain code span, matching the adjacent `oxicrypto_sig::negotiate_sig` / `oxicrypto_kex::negotiate_kex` references on the following lines.

### Security

- **Non-ASCII bcrypt hash string caused a byte/char-boundary panic** (oxicrypto-kdf) — `bcrypt_verify`/`parse_bcrypt_string`/`extract_hash_part` validated only the *byte* length of a hash string before indexing it as `&str` (e.g. `&hash_part[..22]`); a multi-byte UTF-8 character straddling one of those byte offsets panicked with "byte index N is not a char boundary" instead of returning an error — a panic-DoS on any path that verifies a bcrypt hash sourced from outside the process (e.g. read from a database). Fixed with an ASCII gate (`ensure_ascii_hash`, justified because the bcrypt modular-crypt format and its base64 alphabet are ASCII-only by definition) enforced independently in all three functions, so none depends on call order. New regression tests cover the exact repro (`$2b$04$` + 21 ASCII + `'é'` + 30 ASCII), a sweep of a 2-byte character across every byte offset of an otherwise-valid hash string, and a 4-byte emoji case.

## [0.2.1] - 2026-07-17

### Added

- **`stack_safe` module — `run_on_large_stack` / `mldsa87_generate_stack_safe` / `mldsa87_sign_stack_safe` / `mldsa87_verify_stack_safe` / `OXICRYPTO_MLDSA_STACK`** (oxicrypto-pq) — stack-safe helpers for ML-DSA-87 (FIPS 204, security category 5), the crate's largest parameter set. Key generation, signing, and verification build large transient buffers (the `expand_a` NTT matrix and the `y`/`w`/`cs1`/`cs2`/`z`/`ct0` vectors) on the stack inside the upstream `ml-dsa` crate; the persistent `SigningKey`/`VerifyingKey`/`Signature` objects are already heap-backed via `module-lattice`'s `MaybeBox` (see the `ml-kem` `alloc` change in 0.1.1), so nothing further can be relocated to the heap from `oxicrypto-pq` without forking `ml-dsa`. `run_on_large_stack<F: FnOnce() -> T + Send, T: Send>` runs a closure on a scoped worker thread sized to `OXICRYPTO_MLDSA_STACK`; the three `mldsa87_*_stack_safe` functions wrap keygen/sign/verify around it and exchange owned byte vectors (32-byte seed, 2592-byte verifying key, 4627-byte signature) so callers never thread the large working set back across the thread boundary. A binary-search probe against the live crate measured the actual worst-case requirement at 768 KiB (debug) / 512 KiB (release); `OXICRYPTO_MLDSA_STACK` is set to 2 MiB (≈2.7× headroom). New `crates/oxicrypto-pq/tests/stack_safe.rs` proves the round trip succeeds on the *default* libtest worker-thread stack — no manual high-stack wrapper needed by the caller.
- **Genuine alloc-free (`core`-only) builds — new default-on `alloc` Cargo feature** (oxicrypto-core, oxicrypto-hash) — `cargo build --no-default-features` now links only `core`, no heap allocator required. In `oxicrypto-core`, `alloc` gates the `Vec`/`String`/`Box` re-exports, `SecretVec`, the `KeyGenerator` trait, and the `*_to_vec`/`seal_*`/`open_*`/`agree_to_vec`/`mac_to_vec` default methods on the `Aead`/`Hash`/`KeyAgreement`/`Mac`/`Signer` traits; the alloc-free surface (`SecretKey<N>`, `Hash::hash`, `Hash::hash_to_array::<N>`, the constant-time utilities, `CryptoError`, `AlgorithmId`) stays unconditionally available. In `oxicrypto-hash`, `alloc` gates `Hash::hash_to_vec`, `blake3_xof`, `parallel_hash*_xof`, the streaming `HashBuilder`, and the SHAKE/cSHAKE/TupleHash XOF helpers; the inherent `hash_fixed::<N>()` methods and `Hash::hash`/`hash_to_array::<N>()` remain available with `--no-default-features`. New `crates/oxicrypto-hash/tests/no_alloc.rs` exercises SHA-256, SHA-512, and BLAKE3 through only the alloc-free surface. This supersedes `oxicrypto-hash`'s old `no_std` feature (see ### Changed).
- **PQ KEM → HKDF → AEAD hybrid public-key encryption test** (oxicrypto, `pq-preview` feature) — `crates/oxicrypto/tests/pq_hybrid_encryption.rs` exercises the full KEM-DEM construction end to end for `MlKem768` and `XWing768`: encapsulate → HKDF-SHA-256 Extract-then-Expand (RFC 5869) → AES-256-GCM seal/open, asserting both sides derive an identical key, the plaintext round-trips, a tampered ciphertext is rejected with `CryptoError::InvalidTag`, and independent encapsulations derive distinct keys. The facade crate is the only place that sees `oxicrypto-pq`, `oxicrypto-kdf`, and `oxicrypto-aead` simultaneously, so this closes three previously-deferred cross-crate coordination TODOs (pq↔kdf, pq↔aead, aead↔pq) without inverting the dependency graph.
- **`bench_arch_profile.sh`** (oxicrypto-bench) — records a native-CPU-architecture Criterion baseline for the SIMD-sensitive AEAD and hash benchmark groups, saved under a per-architecture `arch-<uname -m>` baseline name (e.g. `arch-aarch64`) so runs from different machines never overwrite each other; `--archive` forwards a per-arch label to `bench_archive.sh`. The x86_64/AES-NI leg is documented as an intentional deferral — it must be recorded on x86_64 hardware/CI, not synthesized.
- **`Hash` / `StreamingHash` / `CryptoError` re-exported from the crate root** (oxicrypto-hash) — these `oxicrypto-core` items are now `pub use`-d so downstream code and integration tests can bring them into scope without an explicit `oxicrypto-core` dependency.
- **`CONTRIBUTING.md` / `SECURITY.md`** — new governance docs: build/test/lint commands and the Pure-Rust / no-panic-on-untrusted-input contributor rules; a private vulnerability-disclosure process (info@kitasan.io) with a latest-0.x-only support policy.

### Changed

- Workspace version bumped 0.2.0 → 0.2.1 (all `oxicrypto-*` member crates).
- **AEAD backend migrated to the `aead` 0.6 `AeadInOut` trait generation** (oxicrypto-aead) — `Aes128Gcm`, `Aes256Gcm`, `ChaCha20Poly1305`, `XChaCha20Poly1305`, `Aes128GcmSiv`/`Aes256GcmSiv`, the OCB3 backend, and the STREAM chunked-AEAD construction (Hoang-Reyhanitabar-Rogaway-Vizár 2015) all move from `aead 0.5`'s `AeadInPlace` (`encrypt_in_place_detached`, `GenericArray::from_slice`, `Tag::clone_from_slice`) to `aead 0.6`'s `AeadInOut` (`encrypt_inout_detached`/`decrypt_inout_detached`, `Nonce::<C>::try_from`, `Tag::<C>::try_from`). Internal only — the public `Aead` trait surface, error variants, and behavior are unchanged. Nonce/tag construction now goes through a fallible `try_from` instead of a length-panicking `GenericArray::from_slice`; every call site already validates the length beforehand, so this is a robustness improvement rather than a behavior change.
- **Dependency upgrades** (workspace) — `aes-gcm` 0.10.3 → 0.11.0, `chacha20poly1305` 0.10.1 → 0.11.0, `aead` 0.5.2 → 0.6.1, `chacha20` 0.10.0 → 0.10.1, `aes-gcm-siv` 0.11.1 → 0.12.0-rc.3 (tracks the `aead` 0.6 chain; no stable 0.12 yet), `ocb3` 0.1.0 → 0.2.0-rc.3 (ditto), `p256`/`p384`/`p521`/`k256` `0.14.0-rc.12` → `0.14.0-rc.15`, `ed448-goldilocks` `0.14.0-pre.13` → `0.14.0-pre.15`, `x448` `0.14.0-pre.10` → `0.14.0-pre.12`, `aws-lc-rs` 1.17.0 → 1.17.1.
- **`oxicrypto-hash`'s `no_std` feature replaced by `alloc`/`std`** (oxicrypto-hash) — the old `no_std` feature was a documentation-only signal with no link-time effect; it is removed in favor of a default-on `alloc` feature and a `std` feature that implies it. Breaking for anyone who referenced `--features no_std` by name directly (the crate has been pre-1.0 throughout).
- **ML-DSA-87 stack-size requirement re-measured and lowered from 8/16 MiB to 2 MiB** (oxicrypto-pq) — all ML-DSA-87 tests (`mldsa.rs`, `kat_acvp_mldsa.rs`, `kat_mldsa.rs`, `kat_nist_mldsa.rs`, `prop_mldsa.rs`) and the `pq_benchmarks.rs` criterion group now spawn worker threads sized to the new `OXICRYPTO_MLDSA_STACK` constant instead of a hardcoded `8 * 1024 * 1024` (one test previously used 16 MiB).
- **`oxicrypto-bench` marked `publish = false`** (oxicrypto-bench) — this crate is dev-only (criterion benchmarks vs. `ring`/`aws-lc-rs`); the manifest now prevents it from being accidentally published to crates.io.

### Security

- **Panic-on-oversized-length in truncated HMAC verification** (oxicrypto-mac) — `HmacSha256`/`HmacSha384`/`HmacSha512::mac_truncated` and `::verify_truncated` validated only a lower bound (`len >= 16`) before slicing the full-length digest buffer to the caller-supplied length (`&full[..n]` / `&buf[..n]`). A caller-supplied `out`/`tag` longer than the underlying digest — 33+ bytes for HMAC-SHA-256, 49+ for HMAC-SHA-384, 65+ for HMAC-SHA-512 — sliced past the end of the buffer and panicked instead of returning an error, a denial-of-service vector on any path that runs `verify_truncated` over an attacker-controlled tag length. Both methods now validate an inclusive range (`16..=digest_len`) and return `CryptoError::BadInput` for any out-of-range length. New regression tests in `crates/oxicrypto-mac/src/tests_inline.rs` cover the oversized case for all three HMAC variants plus the full-digest-length boundary.

## [0.2.0] - 2026-06-22

### Removed

- **`oxicrypto` facade**: removed `aws-lc`, `pkcs11`, and `hsm` feature flags and
  their corresponding `pub mod aws_lc`, `pub mod pkcs11`, and `pub mod hsm` re-exports
  (Pure Rust Policy v2 §5 quarantine enforcement).
- Optional dependencies `oxicrypto-adapter-aws-lc` and `oxicrypto-adapter-pkcs11`
  are no longer part of the default `oxicrypto` facade closure.

### Changed

- Workspace version bumped 0.1.3 → 0.2.0.
- The quarantine crates `oxicrypto-adapter-aws-lc` and `oxicrypto-adapter-pkcs11`
  remain as workspace members and are independently usable, but are no longer
  re-exported through the `oxicrypto` facade.

### Security

- The default feature set of `oxicrypto` is now strictly 100% Pure Rust with zero
  C-FFI crates reachable through any documented facade feature flag.

## [0.1.3] - 2026-06-19

### Added

- **RFC 8032 §7.4 KAT suite for Ed448ph / Ed448ctx** (oxicrypto-sig) — new `kat_ed448ph.rs` integration-test file pins the exact 114-byte signatures published in RFC 8032 §7.4 for two test vectors: (1) `Ed448ph` with pre-hash `SHAKE256(msg, 64)` over `"abc"` with an empty context; (2) `Ed448ctx` over `0x03` with context `"foo"`. Six tests in total cover sign, verify, tampered-message rejection (wrong message byte, mismatched context), wrong-context cross-verification, and oversized-context (> 255 bytes) rejection on sign.

## [0.1.2] - 2026-06-10

### Added

- **`generate_hmac_key` / `generate_extractable_aes_key` / `extract_key_value`** (oxicrypto-adapter-pkcs11) — pure PKCS#11 HSM key-generation and extraction primitives relocated to a new `hsm_keygen.rs` module. All three methods are `pub` on `Pkcs11Provider` and carry no cross-workspace dependencies: `generate_hmac_key` provisions a non-extractable HMAC-SHA-256 capable `CKO_SECRET_KEY` on the token; `generate_extractable_aes_key` provisions a 32-byte AES key with `CKA_EXTRACTABLE=true`; `extract_key_value` retrieves the raw `CKA_VALUE` of an extractable key.
- **Hybrid KEM benchmarks** (oxicrypto-bench) — new criterion groups for `XWing768` and `HybridKem1024P384` key encapsulation, covering keygen, encapsulate, and decapsulate round-trips.
- **`oxicrypto` facade integration tests** (crates/oxicrypto/tests.rs) — end-to-end round-trip tests for the full facade: sign/verify (Ed25519, ECDSA P-256/P-384/P-521, RSA), AEAD (AES-GCM, ChaCha20-Poly1305), key exchange (X25519), KDF (HKDF), and password hashing (Argon2id).
- **`rustls` / `rustls-pki-types` workspace dependency alignment** (oxicrypto-adapter-pkcs11) — version pins moved to workspace `[dependencies]` for consistency; `rustls` and `rustls-pki-types` are now optional deps resolved from the single workspace declaration.

### Changed

- **Dependency inversion — oxicrypto is now a pure leaf** — removed the `oxistore` feature and all `oxistore_encrypt::KeyProvider` implementations from `oxicrypto-adapter-pkcs11`. The `Pkcs11KeyProvider` / `Pkcs11ExtractableKeyProvider` bridge types that depended on `oxistore-encrypt` are removed; the equivalent HSM key-generation primitives are now in `hsm_keygen.rs` without cross-workspace ties. Cross-workspace integration tests `oxistore_encrypt_compat.rs` and `oxitls_coexist.rs` have been deleted from `oxicrypto-adapter-aws-lc` — they will live on the `oxistore` / `oxitls` side.
- **Dependency upgrades** — `p256`, `p384`, `p521`, `k256` bumped to `0.14.0-rc.10`; `ed448-goldilocks` to `0.14.0-pre.13`; `x448` to `0.14.0-pre.10`.

### Fixed

- **`oxicrypto-adapter-aws-lc` compile fix** — removed the stale cross-workspace `dev-dependencies` on `oxistore-encrypt`, `oxistore-core`, and `oxitls-adapter-aws-lc` that caused compilation failures after the dependency-inversion refactor.

## [0.1.1] - 2026-06-04

### Added

- **`CommittingAead<'a>`** (oxicrypto-aead) — UtC/CMT-1 key-committing AEAD wrapper: prepends a 32-byte HKDF-SHA-256 commitment to every ciphertext, preventing invisible-salamander and partitioning-oracle attacks (Bellare & Hoang, EUROCRYPT 2022).
- **`bcrypt`/`BcryptKdf`** (oxicrypto-kdf) — OpenBSD-compatible `$2b$` bcrypt password hashing implemented from scratch in pure Rust (Blowfish + Eksblowfish key schedule; full `$2b$cc$22-char-salt 31-char-hash` string format).
- **`StreamingHashHmac<H, F>`** (oxicrypto-mac) — generic RFC 2104 HMAC over any `StreamingHash` implementation, decoupling `oxicrypto-mac` from specific digest crates.
- **`ed25519ctx_sign` / `ed25519ctx_verify`** (oxicrypto-sig) — Ed25519ctx context-variant signatures per RFC 8032 §5.1.5, providing protocol-level domain separation via a `dom2(0, ctx)` prefix.
- **`ed25519ph_sign` / `ed25519ph_verify` / `ed25519ph_sign_prehash`** (oxicrypto-sig) — Ed25519ph prehash variant (RFC 8032 §5.1.6) for streaming large messages.
- **MuSig2 multi-signature** (oxicrypto-sig) — two-round n-of-n multi-signature protocol for Ed25519 (Nick–Ruffing–Seurin 2021): `musig2_commit`, `musig2_sign`, `musig2_aggregate`, `musig2_verify`, `musig2_verify_ed25519`, types `MuSig2SecretKey`, `MuSig2PublicKey`, `SecNonce` (single-use, zeroized on drop), `PubNonce`, `PartialSig`, `MuSig2Signature`.
- **`negotiate_kex`** (oxicrypto-kex) — resolve TLS named group strings (`"x25519"`, `"secp256r1"`, `"P-384"`, …) to a boxed `KeyAgreement` implementation for TLS stack integration.
- **`X25519::agree_with_key` / `EcdhP256::agree_with_secret`** (oxicrypto-kex) — typed-key overloads accepting `SecretKey<N>` / `SecretVec` for compile-time type safety.
- **`NonceSequence::with_random_prefix`** (oxicrypto-aead, `rand` feature) — construct a `NonceSequence` with a cryptographically secure random prefix drawn from `OxiRng`.
- **`AlgorithmId::Blake2s256`, `Aes128Ocb3`, `Aes256Ocb3`, `RsaPssSha384`, `RsaPssSha512`** (oxicrypto-core) — new algorithm identifiers for previously-missing variants.
- **`AwsLcHkdf`** (oxicrypto-adapter-aws-lc) — HKDF-SHA-256/384/512 backed by `aws-lc-rs`, implementing the `Kdf` trait.
- **`AwsLcHmac`** (oxicrypto-adapter-aws-lc) — HMAC-SHA-256/384/512 backed by `aws-lc-rs`, implementing the `Mac` trait.
- **`Pkcs11KeyProvider` / `Pkcs11ExtractableKeyProvider`** (oxicrypto-adapter-pkcs11, `oxistore` feature) — `oxistore-encrypt::KeyProvider` bridge: derives a 32-byte key via HMAC-SHA-256 on the HSM or extracts an AES key directly from a `CKA_EXTRACTABLE` token object; key bytes are zeroized on drop.
- **PKCS#11 session pool** (oxicrypto-adapter-pkcs11) — `Pkcs11SessionPool` with bounded slot reuse and `Pkcs11TlsProvider` for TLS-layer sign/verify offload to an HSM.
- **`SigningKey44/65/87::verifying_key`** (oxicrypto-pq) — ergonomic accessor returning the matching `VerifyingKey*` without separate derivation.
- **`hash_fixed`** methods (oxicrypto-hash) — alloc-free `[u8; N]`-returning hash helpers on all concrete hash types (`Sha256`, `Sha384`, `Sha512`, `Sha512_256`, `Sha3_*`, `Blake2b*`, `Blake2s256`, `Blake3`), recommended for `no_std`/embedded callers.
- **`OUTPUT_LEN` constants** (oxicrypto-hash) — added `OUTPUT_LEN: usize` alias to all hash types alongside `DIGEST_LEN` for use in generic const contexts.
- **`serde` feature for `CryptoError`** (oxicrypto-core) — `Serialize` derived and a hand-written `Deserialize` (avoids lifetime issues with `Internal(&'static str)`; the payload is intentionally dropped on round-trip).
- **`serde` and `oxicode`** added to workspace dependencies.
- **Wycheproof KAT tests** (oxicrypto-hash, oxicrypto-mac) — `kat_wycheproof.rs` for hash algorithms; `kat_cmac_nist.rs`, `kat_hmac_sha384.rs`, `kat_hmac_wycheproof.rs`, `kat_kmac_nist.rs`, `kat_poly1305_rfc8439.rs` for MAC algorithms.
- **ACVP/NIST KAT tests** (oxicrypto-pq) — `kat_acvp_mldsa.rs`, `kat_nist_mldsa.rs`, `kat_mldsa.rs` with FIPS 204 test vectors.
- **`ECDSA::sign_fmt` / `verify_fmt`** (oxicrypto-sig) — `SignatureFormat` enum (`Der` | `Raw`) on P-256/P-384/P-521 signers/verifiers to output raw `r ‖ s` or DER-encoded signatures.
- **`EcdsaP256Signer::sign_with_hash` / `EcdsaP256Verifier::verify_with_hash` / `verify_prehash`** (oxicrypto-sig) — hash-agnostic signing and pre-hash verification paths for P-256.
- **RSA PKCS#1 DER helpers** (oxicrypto-sig) — `from_pkcs1_der` / `to_pkcs1_der` / `from_pkcs8_pem` / `to_pkcs8_pem` shared helpers for RSA key import/export.
- **Benchmark scripts** (oxicrypto-bench) — `bench_archive.sh`, `bench_compare.sh`, `bench_ratios.py`, `bench_simd_compare.sh`, `bench_summary.py`; new criterion groups for RNG, factory overhead, and AEAD throughput.
- **Fuzz targets** (oxicrypto-hash, oxicrypto-sig) — `fuzz_hash_no_panic`, `fuzz_streaming_equivalence`, `fuzz_xof_no_panic`, `fuzz_sig`.

### Changed

- **`ml-kem` workspace dep** — enabled `alloc` feature so ML-KEM and ML-DSA key structs (`A_hat` matrix ~48 KB for ML-DSA-65) are heap-allocated via `MaybeBox`, eliminating test-thread stack overflows.
- **`OxiRng` RNG in ML-KEM/ML-DSA/hybrid KEMs** — replaced ad-hoc `getrandom + rand_chacha::from_seed` pattern with `OxiRng::new().map(rand_core::UnwrapErr)` for consistent fork-safe entropy sourcing across the workspace.
- **`OxiRng` / `OxiRng8` / `OxiRng12` thread-safety documentation** — explicitly documents `Send` + `!Sync` semantics; added compile-time `_assert_send` assertions for all three types.
- **`AlgorithmId` category routing** — `Blake2s256`, `Aes128Ocb3`, `Aes256Ocb3`, `RsaPssSha384`, `RsaPssSha512` now route to the correct `AlgorithmCategory` in `AlgorithmId::category()`.
- **`Aead` trait documentation** — expanded with a key-length reference table and note on `debug` feature supertrait.
- **`EcdsaP256Signer::signing_key` / `EcdsaP256Verifier::verifying_key` visibility** — changed from private to `pub(crate)` to enable intra-crate composition (e.g. `sign_with_hash`).
- **`serde` and `oxicode` added to workspace `[dependencies]`** — available for all member crates with consistent versions.
- **Dev profile optimization** — `[profile.dev.package."*"]` set to `opt-level = 3` so crypto-heavy external deps (SLH-DSA, Keccak, SHAKE) compile fast in tests; workspace crates stay at opt-level 0. `oxicrypto-pq` explicitly set to opt-level 3 to handle SLH-DSA monomorphization.

### Fixed

- **ML-DSA test-thread stack overflow** — ML-DSA-65 `A_hat` key matrix (~48 KB) previously lived on the stack; enabling `ml-kem`'s `alloc` feature boxes it via `MaybeBox`, fixing intermittent stack overflows in nextest.
- **`oxicrypto-hash` `no_std` doc comment** — corrected misleading note about `alloc` linkage: the crate always links `alloc`; the `no_std` feature flag is an API-guidance signal, not a link-time exclusion.

## [0.1.0] — 2026-06-01

Initial public release of the OxiCrypto Pure Rust cryptographic primitive
workspace. All milestones M0–M5 are complete.

### Crates

| Crate | Description |
|---|---|
| `oxicrypto-core` | Trait surface: `Hasher`, `Mac`, `Aead`, `Signer`, `Verifier`, `Kex`, `Kem`, `Kdf`, `PasswordHasher`, `CryptoRng` |
| `oxicrypto-hash` | SHA-2, SHA-3, BLAKE2, BLAKE3, SHAKE/cSHAKE/KMAC XOFs, ParallelHash, TupleHash |
| `oxicrypto-aead` | AES-GCM, ChaCha20-Poly1305, AES-GCM-SIV, XChaCha20-Poly1305, AES-CCM, OCB3, Deoxys-II, HPKE (RFC 9180) |
| `oxicrypto-cipher` | AES single-block ECB, ChaCha20 keystream (QUIC header protection) |
| `oxicrypto-mac` | HMAC-SHA-{256,384,512}, HMAC-SHA3-{256,512}, CMAC-AES, Poly1305, KMAC128/256 |
| `oxicrypto-sig` | Ed25519, Ed448, ECDSA (P-256/384/521), BIP-340 Schnorr (secp256k1), RSA PKCS#1v15/PSS, FROST threshold (RFC 9591) |
| `oxicrypto-kex` | X25519, X448, ECDH (P-256/384/521), HPKE key exchange |
| `oxicrypto-kdf` | HKDF, PBKDF2 (SHA-256/512), Argon2id, scrypt, Balloon, KBKDF |
| `oxicrypto-rand` | ChaCha20 CSPRNG, fork-safe reseeding RNG, thread-local RNG |
| `oxicrypto-pq` | ML-KEM-512/768/1024 (FIPS 203), ML-DSA-44/65/87 (FIPS 204), SLH-DSA all 12 param sets (FIPS 205), hybrid X-Wing/ML-KEM+P-384 |
| `oxicrypto` | Unified façade re-exporting all sub-crates; `pq-preview` feature for post-quantum primitives |
| `oxicrypto-bench` | Criterion benchmarks vs. `ring` and `aws-lc-rs` (dev-only) |
| `oxicrypto-adapter-aws-lc` | Bounded FFI adapter: FIPS-leaning AES-GCM/ChaCha20/Ed25519/ECDSA via `aws-lc-rs` (off by default) |
| `oxicrypto-adapter-pkcs11` | Bounded FFI adapter: HSM sign/decrypt via `cryptoki` (off by default) |

### Added

**M0 — Workspace skeleton (2026-05-24)**
- Workspace Cargo.toml with `resolver = "2"`, MSRV 1.89, edition 2021
- `oxicrypto-core` trait surface: `CryptoError`, `Hasher`, `Mac`, `Aead`, `Signer`,
  `Verifier`, `Kex`, `Kem`, `Kdf`, `PasswordHasher`, `CryptoRng`
- `SecretKey<N>`, `SecretVec` with `Zeroize + ZeroizeOnDrop`
- `deny.toml` — cargo-deny policy (zero `*-sys` on default closure)
- `Dockerfile.ffi-audit` — FFI audit container

**M1 — Core symmetric + asymmetric primitives (2026-05-24)**
- SHA-256, SHA-512, SHA3-256, SHA3-512, BLAKE3 hashing
- AES-128/256-GCM, ChaCha20-Poly1305 AEAD
- Ed25519 sign/verify (dalek ecosystem)
- X25519 key exchange
- HMAC-SHA-256, HMAC-SHA-512
- HKDF-SHA-256, HKDF-SHA-512
- ChaCha20 CSPRNG seeded via `getrandom`
- 45 tests, zero `*-sys` in default closure

**M2 — Full RustCrypto coverage parity (2026-05-25)**
- RSA PKCS#1v15 and PSS signatures (SHA-256/384/512)
- ECDSA P-256, P-384, P-521
- Ed448 sign/verify (goldilocks curve)
- PBKDF2 (SHA-256/512), Argon2id, scrypt
- AES-GCM-SIV, XChaCha20-Poly1305 AEAD
- 81 tests pass

**M3 — Post-quantum preview (2026-05-25)**
- `oxicrypto-pq` sub-crate: ML-KEM-512/768/1024 (FIPS 203), ML-DSA-44/65/87 (FIPS 204)
- `pq-preview` feature on `oxicrypto` façade
- KAT vectors from NIST ACVP

**M4 — SIMD dispatch + criterion benchmarks (2026-05-25)**
- `simd` feature: `cpufeatures` runtime detection of AES-NI, SHA-NI, AVX2
- `oxicrypto-bench`: criterion groups for AES-GCM, ChaCha20-Poly1305,
  SHA-256/512, Ed25519, X25519 vs. `ring` and `aws-lc-rs`
- `ring` and `aws-lc-rs` appear only as bench dev-dependencies (never on default closure)

**M5 — Bounded FFI adapters (2026-05-25)**
- `oxicrypto-adapter-aws-lc`: AES-128/256-GCM, ChaCha20-Poly1305, Ed25519,
  ECDSA P-256/P-384, SHA-256/384/512 via `aws-lc-rs 1.17.0`; off by default
- `oxicrypto-adapter-pkcs11`: `Pkcs11Provider` (C_Initialize, C_OpenSession,
  C_Sign, C_Decrypt) via `cryptoki 0.12.0`; off by default
- KAT parity: aws-lc adapter produces byte-identical outputs to RustCrypto default

**Post-M5 extensions (2026-05-25 – 2026-05-31)**
- BLAKE2b/BLAKE2s keyed-hash, SHAKE128/256 XOFs, cSHAKE, KMAC128/256, TupleHash,
  ParallelHash (SP 800-185)
- CMAC-AES (RFC 4493), Poly1305 standalone
- AES-CCM, AES-OCB3, Deoxys-II AEAD
- HPKE RFC 9180 (Base, PSK, Auth, AuthPSK modes; X25519+SHA-256+AES-128-GCM,
  X25519+SHA-256+ChaCha20-Poly1305, P-256+SHA-256+AES-128-GCM)
- SLH-DSA all 12 parameter sets (SHA2/SHAKE × 128/192/256 × s/f) — FIPS 205
- Hybrid KEMs: X-Wing (ML-KEM-768 + X25519), ML-KEM-768 + P-384
- BIP-340 Schnorr signatures (secp256k1/k256)
- FROST Ed25519 threshold signatures (RFC 9591)
- Balloon password hashing, KBKDF (SP 800-108)
- X448 key exchange
- 1116 tests pass; 24 slow SLH-DSA `-s` parameter tests marked `#[ignore]`

### Security

All algorithms are implemented via reviewed RustCrypto crates pinned at exact
versions in `Cargo.toml`. No custom cryptographic primitives are written.
The default feature set is 100% Pure Rust with zero `*-sys` crates.
Bounded FFI adapters (aws-lc, pkcs11) are strictly feature-gated.

[0.3.1]: https://github.com/cool-japan/oxicrypto/releases/tag/v0.3.1
[0.3.0]: https://github.com/cool-japan/oxicrypto/releases/tag/v0.3.0
[0.2.1]: https://github.com/cool-japan/oxicrypto/releases/tag/v0.2.1
[0.2.0]: https://github.com/cool-japan/oxicrypto/releases/tag/v0.2.0
[0.1.3]: https://github.com/cool-japan/oxicrypto/releases/tag/v0.1.3
[0.1.2]: https://github.com/cool-japan/oxicrypto/releases/tag/v0.1.2
[0.1.1]: https://github.com/cool-japan/oxicrypto/releases/tag/v0.1.1
[0.1.0]: https://github.com/cool-japan/oxicrypto/releases/tag/v0.1.0
