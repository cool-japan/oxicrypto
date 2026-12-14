# OxiCrypto TODO

**v0.3.1 released 2026-12-14 — maintenance release: `oxicrypto-sig` builds again on a fresh dependency resolve (`rsa` 0.10.0 final moved `rsa::pkcs1v15` behind a `pkcs1v15` feature, which broke 0.3.0 for anyone without a lock file); the pre-release pins of `rsa`, `p384`, `p521`, `k256`, `argon2`, `aes-gcm-siv`, `ocb3`, `ccm`, `blake2` and `slh-dsa` moved to their final releases; a standalone cargo-formal verification package for `oxicrypto-hash` (`crates/oxicrypto-hash/formal/`, unpublished). 1627 tests pass. QR-UOV, planned as the 0.3.1 headline, moves to 0.3.2 (below).**

**v0.3.0 released 2026-08-06 — SLH-DSA completed to all 12 FIPS 205 parameter sets (`SlhDsaShake192s`/`SlhDsaShake192f`), `negotiate_aead` TLS 1.3 cipher-suite negotiation in `oxicrypto-aead` (completing the `negotiate_mac`/`negotiate_sig`/`negotiate_kex` set), coverage-guided `cargo-fuzz` harnesses for the AEAD/MAC/PQ/KDF untrusted-input decoders (4 new fuzz crates plus a build fix for the pre-existing `oxicrypto-hash` one), runnable `examples/` for all 9 previously-example-less publishable sub-crates, workspace-root `rustfmt.toml`/`clippy.toml`, a scoped `ring` `wrappers` exception in `deny.toml` (`cargo deny check bans` now clean), `PqKeyShare::to_wire` made fallible (**breaking** — `Result<Vec<u8>, CryptoError>` instead of a silently-truncating `len as u16`), `oxicode` 0.2.4 → 0.2.6, and a security fix (`oxicrypto-kdf` bcrypt verification no longer panics on a non-ASCII hash string — a char-boundary panic-DoS on externally-sourced hashes). 1627 tests pass with default features (25 `#[ignore]`-gated), plus 26 doctests; the workspace is validated with **default features only** — the two bounded-FFI adapter crates are outside the Pure-Rust `--all-features` validation matrix.**

**v0.2.1 released 2026-07-17 — ML-DSA-87 stack-safety (`stack_safe` module: `run_on_large_stack` + `mldsa87_*_stack_safe`, a measured 2 MiB worker-thread stack vs. the old hardcoded 8 MiB), genuine `core`-only builds via a new default-on `alloc` Cargo feature on `oxicrypto-core`/`oxicrypto-hash` (supersedes the old `no_std` feature; `cargo build --no-default-features` now links only `core`), a PQ→HKDF→AEAD hybrid public-key encryption integration test in the facade, the `aead` 0.5→0.6 `AeadInOut` migration (internal, non-breaking), a new `bench_arch_profile.sh` per-architecture benchmarking script, new `CONTRIBUTING.md`/`SECURITY.md` governance docs, dependency upgrades, and a security fix (`oxicrypto-mac` truncated-HMAC `verify_truncated`/`mac_truncated` now reject an oversized tag/output length with `CryptoError::BadInput` instead of panicking). 1736 tests pass (`--all-features`; 1612 with default features).**

**v0.2.0 released 2026-06-22 — Quarantine closure: `aws-lc` and `pkcs11` features removed from the `oxicrypto` facade. `oxicrypto-adapter-aws-lc` and `oxicrypto-adapter-pkcs11` remain as workspace members but must be depended on directly. Default facade closure is now 100% Pure Rust (`--all-features` on `oxicrypto` pulls zero C dependencies). 1673 tests pass.**

**v0.1.3 released 2026-06-19 — RFC 8032 §7.4 KAT suite for Ed448ph/Ed448ctx (6 new tests: sign, verify, tampered-message rejection, wrong-context cross-verification, oversized-context rejection). 1718 tests pass. Backlog items below are post-1.0 scope.**

**v0.1.2 released 2026-06-10 — dependency inversion (oxicrypto is now a pure leaf), HSM keygen primitives, hybrid KEM benchmarks, facade integration tests, dep upgrades (p256/p384/p521/k256 rc.10, ed448-goldilocks pre.13, x448 pre.10). Backlog items below are post-1.0 scope.**

**v0.1.1 released 2026-06-04 — version bump; all milestones M0–M5 complete.
1558 tests pass. Backlog items below are post-1.0 scope.**

## 0.3.2 Headline (beta) — QR-UOV in a new crate `oxicrypto-qruov`

_Added 2026-11-14. A **new initiative**, **beta** by design. The bar is a faithful, readable Pure Rust port of the official QR-UOV reference implementation that reproduces the official KATs byte-for-byte — enough to learn the scheme from and iterate on; not production-hardened, not optimized, not constant-time. QR-UOV is a Japanese-designed multivariate signature: UOV whose quadratic-form matrices are built from L×L blocks representing elements of F_q[x]/(f), which shrinks the public key roughly L-fold. It is a NIST Additional Digital Signatures **Round 3** candidate (announced 2026-05-14, NIST IR 8610; Round 3 is expected to run ~2 years), **not a standard** — the beta label stays until NIST's process concludes._

**Upstream sources** (verified 2026-11-14; `github.com/qruov/qruov` is only an umbrella README of links, not code):
- **Porting source — https://github.com/qruov/round3**: the frozen Round 3 submission (listed 2026-09-07; `src/ref` / `src/opt` / `src/avx2`; PRs ignored). Port `src/ref/qruov.c` plus the shared `src/*.{c,h}`. Non-NIST files are 0BSD.
- **Live fixes — https://github.com/qruov/round3-liboqs** (2026-11-05): upstream now takes PRs here; diff it against `round3` before release and decide (and document) which one the crate tracks.
- **KATs — https://github.com/qruov/kat** → `round3/kat_q{7,31,127}_{aes,shake}.zip`; `test/KAT_SHA256SUMS.txt` in `qruov/round3` (30 lines) holds the SHA-256 of every `<set>-<prg>/PQCsignKAT_32.rsp`.
- **Spec / NIST package — https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures**: `qruov_specifications.pdf`, `QR_UOV - Round3.zip` (152 MB), `QR_UOV-Round3-KAT.zip` (222 MB), Round 3 IP statements. Team site: https://info.isl.ntt.co.jp/crypt/qruov/
- History / later optimization only: `qruov/round2` (portable64 / AVX2 / AVX512; Round 2 seed expansion and parameter list differ), `qruov/round1`; Amagasa–Ueno–Homma, "AVX2 Implementation of QR-UOV for Modern x86 Processors", TCHES 2026(2):325–346, doi:10.46586/tches.v2026.i2.325-346.

**Parameter sets** — all 15 are in scope, each with both public-seed PRGs (AES-128-CTR, SHAKE128) → **30 variants**. Values from `src/qruov_param.h`; δ is fixed by q; pk/sig byte sizes are derived from the `src/qruov.h` macros (sk is always the 32-byte `seed_sk`). The quotient polynomial f is given by `fc`/`fc0`/`fe` — take its exact form from `qrop.c`/`fql.h`, do not guess it.

| Set | Level | q | L | v | m | δ | fc | fc0 | fe | pk (B) | sig (B) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1q7L10 | I | 7 | 10 | 740 | 100 | 4 | 2 | 1 | 1 | 20641 | 331 |
| 1q31L3 | I | 31 | 3 | 165 | 60 | 3 | 1 | 1 | 1 | 23641 | 157 |
| 1q31L10 | I | 31 | 10 | 600 | 70 | 3 | 5 | 1 | 3 | 12266 | 435 |
| 1q127L3 (upstream default) | I | 127 | 3 | 156 | 54 | 2 | 1 | 1 | 1 | 24256 | 200 |
| 1q127L10 (new in Round 3) | I | 127 | 10 | 540 | 60 | 2 | 2 | 1 | 3 | 11041 | 541 |
| 3q7L10 | III | 7 | 10 | 1100 | 140 | 4 | 2 | 1 | 1 | 55141 | 489 |
| 3q31L3 | III | 31 | 3 | 246 | 87 | 3 | 1 | 1 | 1 | 70976 | 233 |
| 3q31L10 | III | 31 | 10 | 890 | 100 | 3 | 5 | 1 | 3 | 34391 | 643 |
| 3q127L3 | III | 127 | 3 | 228 | 78 | 2 | 1 | 1 | 1 | 71884 | 292 |
| 3q127L10 (new in Round 3) | III | 127 | 10 | 820 | 90 | 2 | 2 | 1 | 3 | 35454 | 821 |
| 5q7L10 | V | 7 | 10 | 1490 | 190 | 4 | 2 | 1 | 1 | 135391 | 662 |
| 5q31L3 | V | 31 | 3 | 324 | 114 | 3 | 1 | 1 | 1 | 158405 | 306 |
| 5q31L10 | V | 31 | 10 | 1120 | 120 | 3 | 5 | 1 | 3 | 58516 | 807 |
| 5q127L3 | V | 127 | 3 | 306 | 105 | 2 | 1 | 1 | 1 | 173660 | 392 |
| 5q127L10 (new in Round 3) | V | 127 | 10 | 1040 | 110 | 2 | 2 | 1 | 3 | 63541 | 1039 |

- [ ] **`oxicrypto-qruov` — QR-UOV Round 3, Pure Rust reference port (beta)**
  - **Goal:** keygen / sign / verify for all 30 variants, byte-exact with the official Round 3 KATs. Pure Rust (`#![forbid(unsafe_code)]`, no `unwrap`, no FFI): the C reference builds against OpenSSL `libcrypto` ≥ 3.0 for AES/SHAKE; this crate uses the workspace's RustCrypto `aes` + `shake` instead. **Gate:** for every variant, SHA-256 of the regenerated `PQCsignKAT_32.rsp` equals its line in upstream `test/KAT_SHA256SUMS.txt`.
  - **Design** (facts from `src/qruov.h`, `src/prg.h`, `src/qruov_common.h` and the `round3` README; ⚑ = confirm in the not-yet-read sources before coding):
    - Keys: sk = `seed_sk` (32 B) only; `seed_pk` (16 B) = SHAKE256(`seed_sk` ‖ 0x0001) (⚑ byte order of the 2-byte separator). pk = `seed_pk` + P3 bit-packed at 7/5/3 bits per coefficient for q = 127/31/7 (`m·L·M(M+1)/2` coefficients, M = m/L). sig = salt (16/24/32 B for level I/III/V) + packed s (`L·N` coefficients, N = (v+m)/L). (⚑ field and bit-packing order.)
    - Expansion: secret side = SHAKE256 from `seed_sk`; public side = AES-128-CTR (upstream default, `PRG_IS_AES=1`) or SHAKE128 from `seed_pk` through the index-addressed `prg_yield(ctx, out, index: u16, len)` — its counter/IV layout is upstream-specific (⚑ `prg.c`), so hand-roll CTR over `aes::Aes128` rather than pulling in `ctr`.
    - Signing takes three 32-byte seeds `seed_y` / `seed_r` / `seed_sol`, fails (and retries) when the rank of the oil linear system is < m − δ (⚑ retry / salt-resample semantics in `qruov_common_sign_solve_oil` / `sign.c`), and canonicalizes s; verification enforces the matching canonical-s check (`qruov_common_is_canonical_s`, ⚑ where it is applied) and consumes no randomness.
    - **RNG injection reproduces the KATs through the public API:** `generate(rng)` / `sign(sk, msg, rng)` draw from the caller's RNG in exactly the C reference's `randombytes` order and chunk sizes (including the extra draws a rank-failure retry consumes), so a test-only NIST AES-256 CTR_DRBG (`tests/common/`) replays `PQCgenKAT_sign` without any deterministic hazmat API. Unlike `oxicrypto-pq`'s ML-KEM KAT files (gated on `hazmat-test-vectors`, which no member enables, so the default-features validation skips them), the QR-UOV KATs must run in the default-features validation.
    - API mirrors `oxicrypto-pq`: one marker type per variant (e.g. `QrUov1q127L3Aes` / `QrUov1q127L3Shake`, 30 in total) generated by an `impl_qruov_param!` macro (cf. `impl_slh_dsa_param!` in `slh_dsa.rs`) over a single runtime-parameterized core, so the arithmetic is written once; each type has `generate` / `sign` / `verify`, `to_bytes` / `from_bytes`, `PUBLIC_KEY_LEN` / `SECRET_KEY_LEN` / `SIGNATURE_LEN`, `oxicrypto_core::Signer` / `Verifier` impls (as for `MlDsa65`), and `#[must_use]`.
    - Secret hygiene: the signing key and every expanded secret buffer are `Zeroize` + `ZeroizeOnDrop`; `Debug` prints the algorithm and length only; malformed-length or out-of-range input → `CryptoError`, never a panic.
    - Memory: all matrices are heap `Vec`s — the P1 expansion alone reaches ~21.2 M F_q coefficients for 5q7L10 (`m·L·V(V+1)/2`, V = v/L) — stream it per PRG index where the reference's structure allows; everything must pass on the default 2 MiB test-thread stack (the ML-DSA-87 lesson, `oxicrypto-pq/src/stack_safe.rs`).
  - **Files:**
    - Workspace `Cargo.toml`: `members += "crates/oxicrypto-qruov"`; `[workspace.dependencies] oxicrypto-qruov = { path = "crates/oxicrypto-qruov", version = "0.3.2" }`; `[profile.dev.package.oxicrypto-qruov] opt-level = 3` (the arithmetic lives in this crate, so the L10/q7 sets crawl at opt-level 0 — same reason as the `oxicrypto-pq` entry).
    - `crates/oxicrypto-qruov/` (NEW): `Cargo.toml` (`*.workspace = true` only: `oxicrypto-core`, `aes`, `shake`, `rand_core`, `zeroize`, …; `default = []`); `README.md` with a beta / not-constant-time / Round-3-candidate banner; `src/` split by concern (params, F_q + quotient-ring arithmetic, bit-packing, PRG, expansion, keygen, sign, verify, linear solver), every file < 2000 lines; `tests/` (KAT tiers, round-trip, chaos, default-stack); `tests/data/` (`KAT_SHA256SUMS.txt` verbatim + a small count-0 subset — never the multi-hundred-MB zips); `examples/qruov_basics.rs`; a criterion bench; `fuzz/` with its own `[workspace]` table (`verify` / `from_bytes` never panic).
    - Facade `crates/oxicrypto`: new off-by-default feature `qruov-preview = ["dep:oxicrypto-qruov"]` → `pub mod qruov`, deliberately **separate from `pq-preview`** (QR-UOV is a candidate, not a FIPS standard); update the `lib.rs` feature tables and `enabled_features()` / `available_algorithms()`.
    - Outside the repo: `../pub_oxicrypto.sh` `CRATES=(…)` — insert `"oxicrypto-qruov"` before `"oxicrypto"`.
    - At release only: root `README.md` crate table, `CHANGELOG.md` `[0.3.2]`, the release line at the top of this file.
  - **Prerequisites:** (1) read the not-yet-read upstream sources — `src/ref/qruov.c`, `src/sign.c`, `src/qruov_common.c`, `src/prg.c`, `src/prim.c`, `src/qrop.c`, `src/fql.h`, `src/gf.h`, `src/qruov_tau.h`, `src/linsys.c`, `src/rng.c`, `src/PQCgenKAT_sign.c` — and the spec PDF; (2) diff `round3` vs `round3-liboqs` for KAT-affecting changes; (3) download one KAT zip per q into a scratch dir (outside the repo) and extract the count-0 records. No new external crates: `aes`, `shake`, `rand_core`, `zeroize`, `subtle` are already workspace deps.
  - **Tests:**
    - **Tier 1** (default features, every run): the count-0 record of all 30 variants, compared field by field (sk → pk → sm, as vendored hex or SHA-256 digests) so a divergence is localized. With the stock NIST harness, count 0's `seed` is the familiar `061550234D158C5E…` that opens every NIST PQC KAT file — a DRBG smoke check.
    - **Tier 2** (`#[ignore]`, release, `--run-ignored`): regenerate all 100 records per variant and match the whole-file SHA-256 against `KAT_SHA256SUMS.txt` — 30/30.
    - Sign → verify round-trips for every variant; wrong message / flipped salt or s bit / non-canonical s / wrong-length pk or sig → `CryptoError`, no panic; keygen + sign + verify on the default test stack; fuzz smoke run.
  - **Risk:**
    - Reproduction details not yet read (the ⚑ items) — bring up `1q127L3`/AES first and compare field by field; optionally build the C reference in a scratch dir (`gmake`, OpenSSL 3) purely as a dev-time oracle for intermediate values, never as a dependency.
    - Cost: big variants are heavy (pk up to 173,660 B for 5q127L3; P1 up to ~21.2 M coefficients for 5q7L10) — mitigated by the opt-level-3 profile entry and the ignore-gated full KATs.
    - Side channels: the upstream reference is explicitly not constant-time (data-dependent rank / retry) — make no CT claim; say so in the README and rustdoc.
    - Spec churn during Round 3: Round 3 already changed the seed expansion and added the q127/L10 sets relative to Round 2 — record the targeted upstream commit in the KAT test's doc comment and re-check on every release.
    - License / IP: non-NIST upstream files are 0BSD (port freely; keep an acknowledgement anyway). The NIST-derived pieces (`rng.c` DRBG, `PQCgenKAT_sign.c`, `api.h`) carry NIST's notice — a modified work states its changes and their date and acknowledges NIST — so put that notice on the Rust DRBG / KAT-formatter test code. The Round 3 IP statements (scanned PDF, signed 2026-07/08) show all 16 submitters declaring no patents or patent applications on QR-UOV (Amagasa's form is a single-option variant with only that clause) — consistent with the Patent-Free policy.
  - **Phases (ordered):**
    - [ ] P0 — prerequisites (1)–(3); count-0 subset into `tests/data/`
    - [ ] P1 — crate scaffold + workspace / profile wiring + README banner
    - [ ] P2 — primitives with unit tests: F_q (7/31/127), quotient-ring ops, bit-packing, AES-128-CTR / SHAKE128 PRG, SHAKE256 expansion; test-side NIST DRBG + `.rsp` formatter
    - [ ] P3 — keygen for `1q127L3` (AES) → count-0 pk matches
    - [ ] P4 — sign + verify for `1q127L3` (AES) → count-0 sm matches; retry path exercised
    - [ ] P5 — all 15 sets × {AES, SHAKE} via the macro: Tier 1 30/30, then Tier 2 30/30
    - [ ] P6 — API polish (Signer/Verifier, zeroize, Debug, errors), example, bench, fuzz, facade `qruov-preview`, publish-script entry
    - [ ] P7 — gates: nextest (default features) + clippy `-D warnings` + fmt + `cargo deny check bans` + `rslines 50` + purity tree-grep (no `openssl` / `*-sys`)
  - **Non-goals for the beta:** the `opt` / `avx2` techniques (evaluation–interpolation keygen, precomputed verification terms), constant-time hardening, liboqs / SUPERCOP glue, Round 1/2 parameter sets.
  - **Graduation (post-0.3.2):** drop "beta" only after NIST's Round 3 outcome and a re-check against the final spec; then consider the `opt`-style keygen and a `formal/` package (cargo-formal) for the F_q / bit-packing invariants, following `crates/oxicrypto-hash/formal`.

Milestones derived from `../phase2/oxicrypto_blueprint.md` §Phased milestones.

## Milestones

- [x] **M0** — workspace skeleton, `-core` traits, error enum, CI scripts, `deny.toml`, `Dockerfile.ffi-audit`.
  - Gate: `cargo tree` shows zero `*-sys`. ✓ CLEAN
- [x] **M1** — SHA-2/3 + BLAKE3 + AES-GCM + ChaCha20-Poly1305 + Ed25519 + X25519 + HMAC + HKDF + rand_chacha CSPRNG.
  - Gate: rustls-rustcrypto provider can be wired by OxiTLS using only OxiCrypto re-exports.
  - All 9 sub-crates implemented, 45 tests pass, clippy clean, FFI audit clean.
- [x] **M2** — RSA + ECDSA P-256/P-384/P-521 + Ed448 + PBKDF2 + Argon2 + scrypt + AES-GCM-SIV + XChaCha20-Poly1305.
  - Gate: full RustCrypto coverage parity. ✓ 81 tests pass, clippy clean, FFI audit clean.
- [x] **M3 — `oxicrypto-pq`: ML-KEM-512/768/1024, ML-DSA-44/65/87 behind `pq-preview`** (done 2026-05-25)
  - **Goal:** New sub-crate `oxicrypto-pq` exposing `MlKem512/768/1024` (encapsulate/decapsulate)
    and `MlDsa44/65/87` (sign/verify), re-exported from the `oxicrypto` façade behind an
    off-by-default `pq-preview` feature. Gate: passes NIST FIPS 203/204 KAT vectors.
  - **Design (ultrathink):**
    - `oxicrypto-pq` (`default = []`): wraps RustCrypto `ml-kem 0.3.2` + `ml-dsa 0.1.0`.
    - KEM API: `MlKem768::generate(rng) -> (DecapKey, EncapKey)`, `EncapKey::encapsulate(rng) -> (Ciphertext, SharedKey)`, `DecapKey::decapsulate(&ct) -> SharedKey`. For KAT use `ml-kem`'s `hazmat` feature → deterministic `encapsulate_deterministic(seed)` + `from_seed` keygen.
    - DSA API: `MlDsa65::generate(rng)`, `SigningKey::sign(msg) -> Signature`, `VerifyingKey::verify(msg, sig)`. `ml-dsa`'s default `try_sign` is the deterministic (empty-context) variant → directly KAT-comparable.
    - Map all RustCrypto errors → `CryptoError::{Sign,Kex}` (add variants if missing). No `unwrap` in lib.
    - Façade `oxicrypto`: `#[cfg(feature="pq-preview")] pub mod pq { pub use oxicrypto_pq::*; }`.
  - **Files:** `oxicrypto/Cargo.toml` (member += `oxicrypto-pq`; ws deps += ml-kem, ml-dsa);
    `oxicrypto/crates/oxicrypto-pq/{Cargo.toml, src/lib.rs, src/mlkem.rs, src/mldsa.rs,
    tests/kat_mlkem.rs, tests/kat_mldsa.rs}` (NEW); `oxicrypto/crates/oxicrypto/{Cargo.toml
    (feature `pq-preview`), src/lib.rs (gated re-export)}`.
  - **Prerequisites:** none (both crates verified Pure + available).
  - **Tests:** ML-KEM KAT (FIPS 203 ACVP encap/decap, deterministic seed) per param set;
    ML-DSA KAT (FIPS 204 ACVP sigGen/sigVer) per param set; encap→decap shared-secret-equal
    and sign→verify roundtrip property tests; `cargo tree` grep asserts no `*-sys`.
    Vectors: vendor a small subset from RustCrypto's own `tests/` fixtures (match upstream)
    plus a couple of NIST ACVP quads.
  - **Risk:** `ml-dsa 0.1.0` is young — pin exactly; if a deterministic-context API gap
    appears, use the multipart/lower-level path. `pq-preview` stays off-by-default (OQ#2
    ties stabilization to FIPS-final + RustCrypto 1.0).
- [x] **M4** — `cpufeatures` runtime dispatch (AES-NI, CLMUL, SHA-NI, NEON), criterion benches vs ring/aws-lc-rs published.
  - [x] **M4 — `simd` feature (cpufeatures dispatch) + `oxicrypto-bench` (criterion vs ring/aws-lc-rs)** (done 2026-05-25)
    - **Goal:** A `simd` façade feature threads `cpufeatures`-based runtime CPU detection (AES-NI, SHA-NI, AVX2) through the symmetric/hash paths; `oxicrypto-bench` benchmarks OxiCrypto against `ring` + `aws-lc-rs` (dev-only, never shipped). Gate: benches build and run; default closure unchanged + still Pure.
    - **Design:** `cpufeatures 0.3.0` is already transitively pulled by RustCrypto AES/SHA crates. The `simd` feature makes that dispatch explicit + measurable and lets OxiCrypto's own hot loops pick a wide path at runtime via `cpufeatures::new!`-generated token checks. No `unsafe` SIMD intrinsics unless guarded by a detected token; scalar fallback always present. `oxicrypto-bench`: criterion groups for AES-GCM, ChaCha20Poly1305, SHA-256/512, Ed25519 sign/verify, X25519. `ring` and `aws-lc-rs` are **dev-dependencies of the bench crate only**.
    - **Files:** `oxicrypto/Cargo.toml` (ws deps += cpufeatures, criterion dev; member += `oxicrypto-bench`); symmetric+hash crates (thread `simd` cfg); `oxicrypto/crates/oxicrypto-bench/{Cargo.toml, benches/*.rs}` (NEW); facade `Cargo.toml` (feature `simd`).
    - **Tests:** `simd` on/off produce identical outputs (KAT parity); bench crate compiles + `cargo bench --no-run`; tree-grep asserts ring/aws-lc appear ONLY under bench dev edges.
    - **Risk:** bench dev-deps leaking onto normal edges — keep in `[dev-dependencies]` of bench crate; assert via tree-grep.
  - Gate: AES-GCM ≤ 1.5× ring; ChaCha20-Poly1305 ≤ 1.1×.
- [x] **M5 — `oxicrypto-adapter-aws-lc` + `oxicrypto-adapter-pkcs11` (Bounded FFI, off default)** (done 2026-05-25)
  - **Goal:** Two adapter crates expose OxiCrypto-compatible AEAD/sig/hash via FIPS-leaning (`aws-lc-rs 1.17.0`) and HSM (`cryptoki 0.12.0`) backends, both strictly feature-gated; default closure remains Pure. Gate: adapters compile + test; tripwire confirms aws-lc-sys/cryptoki-sys appear ONLY on adapter feature edges, never on the default closure.
  - **Design:** `oxicrypto-adapter-aws-lc` (`default=[]`, feature `aws-lc`): OxiCrypto traits via aws-lc-rs AES-128/256-GCM, ChaCha20-Poly1305, Ed25519, ECDSA-P256/P384, SHA-256/384/512; KAT parity with the RustCrypto default path (byte-identical outputs). `oxicrypto-adapter-pkcs11` (`default=[]`, feature `pkcs11`): wraps `cryptoki` — `Pkcs11Provider::new(module_path, slot, pin)` drives `C_Initialize`/`C_OpenSession`/`C_Sign`/`C_Decrypt` on token; `#[ignore]` SoftHSM integration test if `SOFTHSM2_MODULE` env set; headless unit tests for session lifecycle otherwise. Façade gated re-exports `aws_lc` and `pkcs11` modules; default depends on neither.
  - **Files:** `oxicrypto/Cargo.toml` (members += `oxicrypto-adapter-aws-lc`, `oxicrypto-adapter-pkcs11`; ws deps += cryptoki 0.12.0; aws-lc-rs promoted from M4 bench dev-dep to optional adapter dep; features `aws-lc`, `pkcs11`); `crates/oxicrypto-adapter-aws-lc/{Cargo.toml, src/{lib,aead,sign,hash}.rs, tests/{parity,purity}.rs}` (NEW); `crates/oxicrypto-adapter-pkcs11/{Cargo.toml, src/{lib,provider,sign,sym}.rs, tests/softhsm.rs}` (NEW); `crates/oxicrypto/src/lib.rs` (gated re-exports).
  - **Prerequisites:** none (aws-lc-rs already in lockfile via M4 bench dep).
  - **Tests:** parity — aws-lc-rs and RustCrypto default produce byte-identical KAT outputs for each primitive. purity — `cargo tree -p oxicrypto --edges normal` grep for `aws-lc|cryptoki` returns empty. pkcs11 — `#[ignore]` SoftHSM IT; headless session-lifecycle unit tests.
  - **Risk:** aws-lc-sys on adapter's own edges is expected; tripwire prevents façade leakage. cryptoki MSRV 1.77 < oxicrypto's floor; safe.

## Dependency inversion (2026-06-05)

- [x] Dependency inversion → oxicrypto is now a pure leaf (zero oxistore/oxitls refs). Removed adapter-pkcs11's `oxistore` feature and the `oxistore_encrypt::KeyProvider` impls; relocated the pure PKCS#11 keygen primitives (`generate_hmac_key`/`generate_extractable_aes_key`/`extract_key_value`) to `hsm_keygen.rs` (kept `pub`, `find_secret_key`/`with_session` already `pub`). Deleted the cross-workspace integration tests `oxistore_encrypt_compat.rs` / `oxitls_coexist.rs` — they now live on the oxistore/oxitls side. (done 2026-06-05)

## Per-Crate Implementation Backlog

Each subcrate has a detailed `TODO.md` in its directory. Below is a summary index with estimated total new SLOC per crate.

### oxicrypto-core (crates/oxicrypto-core/TODO.md)
**Current:** 1835 SLOC (was 187 at M0). **Priority:** High (foundational — all other crates depend on it).
- `SecretKey<N>` / `SecretVec` wrappers with `Zeroize + ZeroizeOnDrop`
- `KeyPair<SK, PK>` abstraction
- Constant-time utilities (`ct_eq`, `ct_is_zero`, `ct_select`) via `subtle`
- `StreamingHash`, `StreamingMac`, `StreamingAead` traits
- `Kem` trait for key encapsulation mechanisms
- `PasswordHash` trait, `KeyGenerator` trait
- New error variants: `Rng`, `Encoding`, `UnsupportedAlgorithm`
- Estimated new SLOC: ~450

### oxicrypto-hash (crates/oxicrypto-hash/TODO.md)
**Current:** 2129 SLOC (was 252 at M0). **Priority:** High.
- Streaming hash adapters for all existing algorithms
- SHAKE128/256 XOFs (FIPS 202), cSHAKE, TupleHash (NIST SP 800-185)
- BLAKE2b/BLAKE2s (RFC 7693) with keyed-hash mode
- BLAKE3 keyed-hash, key-derivation, XOF modes
- ParallelHash (SP 800-185) with Rayon
- SHA-512/256 truncated variant
- Estimated new SLOC: ~600

### oxicrypto-aead (crates/oxicrypto-aead/TODO.md)
**Current:** 3492 SLOC (was 359 at M0). **Priority:** High.
- Streaming/chunked AEAD API for large messages
- AES-CCM (RFC 3610), AES-OCB3 (RFC 7253), Deoxys-II
- `Aead` trait impl for AES-GCM-SIV and XChaCha20 (currently inherent methods only)
- Nonce counter manager, random-nonce helper, SealedBox format
- Key-committing AEAD construction (anti-invisible-salamander)
- Estimated new SLOC: ~750

### oxicrypto-cipher (crates/oxicrypto-cipher/TODO.md)
**Current:** 156 SLOC (tokei, 2026-08-03). **Priority:** Low — feature-complete for its stated scope.
- Raw, unauthenticated AES-128/AES-256 single-block ECB (`aes128_encrypt_block`, `aes256_encrypt_block`) and ChaCha20 keystream (`chacha20_keystream_block`) primitives for QUIC header protection (RFC 9001 §5.4)
- Distinct from `oxicrypto-aead`'s authenticated ciphers — deliberately narrow, no streaming/decrypt API planned (see crate `TODO.md` § Non-Goals)
- 6 tests: FIPS-197 AES-128/AES-256 KATs, RFC 9001 §A.5 ChaCha20 header-mask KAT, RFC 8439 determinism check, invalid-length error-path coverage
- Optional/non-blocking remaining items: fuzz target, AES-192 (not required by RFC 9001); `examples/` added 2026-08-03
- Estimated new SLOC: ~0 (no known functional gaps for the QUIC header-protection use case)

### oxicrypto-mac (crates/oxicrypto-mac/TODO.md)
**Current:** 1851 SLOC (was 170 at M0). **Priority:** Medium.
- Streaming HMAC adapter
- HMAC-SHA-384, HMAC-SHA3-256, HMAC-SHA3-512
- CMAC-AES (RFC 4493 / SP 800-38B)
- KMAC128/256 (SP 800-185) with XOF mode
- Standalone Poly1305 (RFC 8439)
- Truncated HMAC support
- Estimated new SLOC: ~490

### oxicrypto-sig (crates/oxicrypto-sig/TODO.md)
**Current:** 4586 SLOC (was ~624 at M0). **Priority:** High.
- Ed25519 batch verification, Ed25519ctx/ph, Ed448ph
- BIP-340 Schnorr signatures (secp256k1)
- ECDSA batch verification, deterministic nonce (RFC 6979)
- RSA-PSS SHA-384/512, RSA-OAEP, RSA key generation
- `Signer`/`Verifier` trait impls for ECDSA, Ed448, RSA (currently inherent methods)
- FROST threshold signatures, MuSig2 multisig
- Track RC deps: `rsa 0.10.0-rc.18`, `p256/p384/p521 0.14.0-rc.9`, `ed448-goldilocks 0.14.0-pre.12` (original plan; since 0.3.1 only `ed448-goldilocks` 0.14.0-pre.15 is still a pre-release)
- Estimated new SLOC: ~1200

### oxicrypto-kex (crates/oxicrypto-kex/TODO.md)
**Current:** 2669 SLOC (was 114 at M0). **Priority:** Medium-High.
- X448 (RFC 7748), ECDH P-256/P-384/P-521 (SP 800-56A)
- Key encapsulation API (KEM trait adapter)
- Ephemeral key generation for all algorithms
- Hybrid KEM (X25519 + ML-KEM-768)
- HPKE mode 0 (Base) per RFC 9180
- Shared-secret validation (reject all-zero)
- Estimated new SLOC: ~700

### oxicrypto-kdf (crates/oxicrypto-kdf/TODO.md)
**Current:** 3517 SLOC (was ~280 at M0). **Priority:** Medium.
- HKDF-Extract-only / Expand-only (RFC 5869 for TLS 1.3)
- `Kdf` trait for PBKDF2, `PasswordHash` trait for Argon2/scrypt
- Balloon hashing, bcrypt
- KBKDF (SP 800-108)
- PHC string format for Argon2
- Recommended parameter presets
- Track RC dep: `argon2 0.6.0-rc.8` (original plan; `argon2` 0.6.0 final since 0.3.1)
- Estimated new SLOC: ~650

### oxicrypto-rand (crates/oxicrypto-rand/TODO.md)
**Current:** 1062 SLOC (was 77 at M0). **Priority:** Medium.
- Fork-safe RNG with PID tracking
- Thread-local RNG, reseeding RNG (SP 800-90A)
- Secure random integers with rejection sampling
- Weighted random selection, Fisher-Yates shuffle
- ChaCha12/ChaCha8 variants
- `CryptoRng` marker trait for interop with ml-kem/ml-dsa
- Estimated new SLOC: ~500

### oxicrypto-pq (crates/oxicrypto-pq/TODO.md)
**Current:** 3242 SLOC (was ~606 at M0). **Priority:** Medium-High.
- [x] SLH-DSA (FIPS 205) parameter sets — all 12 implemented as of 0.3.0 (SHA2 128s/128f/192s/192f/256s/256f + SHAKE 128s/128f/192s/192f/256s/256f); the final two, `SlhDsaShake192s`/`SlhDsaShake192f`, were added via the existing `impl_slh_dsa_param!` macro with length constants and key-size/sign/verify/tamper tests (2026-08-06)
- Hybrid KEM (ML-KEM + X25519, ML-KEM + ECDH P-384)
- PQ-TLS integration helpers
- Key/signature serialization
- `Signer`/`Verifier` and `Kem` trait implementations
- Zeroize on drop for private keys and shared secrets
- [x] Fix ML-DSA-87 stack overflow — measured (~768 KiB debug, not 8 MiB) + `stack_safe` module (`run_on_large_stack`, `mldsa87_*_stack_safe`, `OXICRYPTO_MLDSA_STACK` = 2 MiB); large arrays are already heap-backed upstream by `ml-dsa` (2026-07-17)
- Estimated new SLOC: ~800
- QR-UOV (NIST additional-signatures Round 3 candidate) is deliberately **not** added to this crate — it gets its own beta crate `oxicrypto-qruov` (0.3.2 headline; see § "0.3.2 Headline (beta)" at the top of this file).

### oxicrypto (facade) (crates/oxicrypto/TODO.md)
**Current:** 2520 SLOC (was 477 at M0). **Priority:** Medium.
- [x] Complete `SigAlgo` enum — now 12 variants (Ed25519, Ed448, EcdsaP256/384/521, RsaPkcs1v15Sha256/384/512, RsaPssSha256/384/512, SchnorrBip340), each wired through `signer_impl`/`verifier_impl` (verified against `crates/oxicrypto/src/algo/sig.rs`, 2026-07-17)
- [x] Complete `KexAlgo` enum — now 5 variants (X25519, EcdhP256/384/521, X448), wired through `kex_impl` (verified against `crates/oxicrypto/src/algo/kex.rs`, 2026-07-17)
- [x] Complete `KdfAlgo` enum — now 8 variants including `Pbkdf2Sha256`/`Pbkdf2Sha512`, `Argon2id`, `Scrypt`, `Balloon` (no longer missing PBKDF2/Argon2/scrypt), wired through `kdf_impl` (verified against `crates/oxicrypto/src/algo/kdf.rs`, 2026-07-17)
- [x] Factory functions updated for all current algorithms — `aead_impl`, `hash_impl`, `signer_impl`/`verifier_impl`, `kex_impl`, `kdf_impl`, `mac_impl` each cover every variant of their selector enum
- [x] Algorithm suite presets — `Suite` (TLS 1.3) and `PqSuite` (PQ-TLS 1.3 hybrid + hash-based-sig variant) in `crates/oxicrypto/src/version.rs`
- [x] Version info, available-algorithms listing — `version()`/`VersionInfo`, `enabled_features()`, `available_algorithms()` in `crates/oxicrypto/src/version.rs`
- Remaining: `MacAlgo` selector + `mac_impl` exist (`crates/oxicrypto/src/algo/mac.rs`) alongside a direct `HmacSha384` re-export at the crate root; most concrete signer/hasher/AEAD types are otherwise reachable only via the `*_impl()` factory functions, not as directly re-exported types (see the Quick Start section in README.md for the confirmed-working call pattern).
- Actual growth: 477 → 2520 SLOC (+2043) across 0.1.1–0.2.1, well past the original ~500-SLOC estimate.

### oxicrypto-bench (crates/oxicrypto-bench/TODO.md)
**Current:** 2966 SLOC (was ~341 at M0). **Priority:** Low-Medium.
- SHA-512, SHA3-256, BLAKE3 benchmark groups
- HMAC, AES-128-GCM, AES-GCM-SIV, XChaCha20 benchmarks
- X25519, ECDSA P-256, RSA-2048 benchmarks
- ML-KEM-768, ML-DSA-65 benchmarks
- Large-payload AEAD (64 KiB, 1 MiB)
- Constant-time statistical timing tests (dudect-style)
- Estimated new SLOC: ~550

### Total Estimated Backlog
- Current total (src/ only, 12 crates tracked above — `oxicrypto-cipher` added to the index 2026-08-03, tokei 2026-07-17 for the other 11): ~29,869 SLOC (+156 for `oxicrypto-cipher`), up from ~3,487 SLOC at M0 — already well past the original ~10,677 SLOC target.
- Full workspace (src + tests + examples + benches, all 14 crates, tokei 2026-08-06): ~48,717 SLOC across 227 Rust files, excluding the 5 nightly-only `fuzz/` crates (see README.md).
- The per-crate estimates above are historical (M0-era) sizing guesses kept for context; most of the enumerated backlog items are now implemented (see the `[x]` markers above) and each crate's own `TODO.md` tracks current, detailed backlog status.

## Open Questions

1. **GOVERNANCE §7 substitution-table inclusion.** Should `ring` and `aws-lc-rs` be added explicitly to the substitution table with **OxiCrypto** as the required replacement? Today §8 only deflects users to `oxitls-adapter-rustls-rustcrypto`, which is a downstream OxiTLS concern; OxiCrypto is the more accurate canonical answer.
2. **PQ stabilization timing.** When (not whether) to graduate `pq-preview` to default-on. Tied to NIST FIPS 203/204 final + RustCrypto 1.0 releases.
3. **Audit sponsorship.** Does COOLJAPAN sponsor a formal third-party audit of `aes-gcm` + `chacha20poly1305` + `hkdf`, or rely on community review? Cost vs. ecosystem trust signal.
4. **`no_std` scope.** Full `no_std` + `alloc` from M0, or `std`-only until M2? Embedded/wasm users push for the former; complexity argues for the latter.
5. **Constant-time test harness.** Adopt `dudect`-style statistical timing tests in `oxicrypto-bench`, or rely on upstream RustCrypto's per-crate constant-time discipline? The former is a meaningful ecosystem differentiator.


---

<!-- production-readiness-backlog 2026-07-16 -->
## Production-Readiness Backlog — 2026-07-16

_Consolidated from static audit + Opus adversarial bug-hunt (48 verified defects across noffi) + baseline nextest/clippy + design investigation. See `../NOFFI_PRODUCTION_BACKLOG.md` for the full cross-project list and severity/model legend. The 4 OxiCrypto-local HMAC bugs below were fixed in 0.2.1 (2026-07-17); other items on the cross-project list may still be open — check `../NOFFI_PRODUCTION_BACKLOG.md` directly._

**Confirmed bugs — Opus-verified (untrusted-tag panics in HMAC verify/truncate):**
- [x] **S · high** `oxicrypto-mac/src/lib.rs:154` — `HmacSha256::verify_truncated` checks `n<16` but not upper bound vs 32-byte buf → `buf[..n]` OOB panic when attacker tag > digest. R2/N0 — FIXED 2026-07-17: bounded to `16..=32`, returns `CryptoError::BadInput` (verified in current source).
- [x] **S · high** `oxicrypto-mac/src/lib.rs:241` — same for `HmacSha512::verify_truncated` (n>64). R2/N0 — FIXED 2026-07-17: bounded to `16..=64`, returns `CryptoError::BadInput`.
- [x] **S · high** `oxicrypto-mac/src/lib.rs:328` — same for `HmacSha384::verify_truncated` (n>48). R2/N0 — FIXED 2026-07-17: bounded to `16..=48`, returns `CryptoError::BadInput`.
- [x] **S · med** `oxicrypto-mac/src/lib.rs:139` — `mac_truncated` (256/384/512) missing upper-bound → `copy_from_slice(&full[..n])` panic when out buf larger than digest. R2/N0 — FIXED 2026-07-17: all three `mac_truncated` variants now bound-check before `copy_from_slice`.
- Fixed: `n` is now bounded to an inclusive `16..=digest_len` range in both `mac_truncated` and `verify_truncated` for all three HMAC variants; out-of-range lengths return `CryptoError::BadInput` instead of panicking. Regression tests added in `crates/oxicrypto-mac/src/tests_inline.rs` (`hmac_sha256_truncated_oversized_rejected`, `hmac_sha512_truncated_oversized_rejected`, `hmac_sha384_truncated_oversized_rejected`, plus full-digest-length boundary cases). See `CHANGELOG.md` `[0.2.1]` § Security.
**Designed / audit:**
- [x] **A/med · Y2** sub-TODO triage 17 items (pq 8 / kdf 5 / aead 2 / hash 1 / bench 1) — DONE 2026-07-17. Implemented: (b) ML-DSA-87 stack measured + `stack_safe` mitigation (2 MiB, was 8); (c) genuine alloc-free path via new `alloc` feature on `oxicrypto-core` + `oxicrypto-hash` (`--no-default-features` = core-only, `tests/no_alloc.rs`); (d) PQ→HKDF→AEAD hybrid-encryption integration test in the facade (closes the pq/kdf + pq/aead + aead/pq coordination items with one non-cyclic deliverable); bench `bench_arch_profile.sh` records the native aarch64/NEON baseline (x86_64/AES-NI leg documented as CI deferral). RC/version-gate re-check under Latest policy: `ml-kem 0.3.2` / `ml-dsa 0.1.1` / `argon2 0.6.0-rc.8` / `slh-dsa 0.2.0-rc.5` are all already the newest crates.io releases — no bump possible. Remaining items are genuine upstream/cross-crate deferrals (pq-preview 1.0 graduation, ML-KEM keygen heap profiling, composite sigs, OxiTLS negotiation) documented precisely in each sub-crate TODO.

<!-- production-readiness-backlog-wave3 2026-08-03 -->
## Production-Readiness Backlog — Wave 3 (hygiene/infrastructure) — 2026-08-03

_Wave 3 of the 2026-08 production push (see `../NOFFI_PRODUCTION_BACKLOG.md`); scope = every `severity:"B"` item with `difficulty:"easy"`/`"med"` from the oxicrypto audit's `remaining_work`/`new_findings`. Built on top of prior-wave changes already present in the working tree at the start of this wave (bcrypt ASCII-boundary fix, SLH-DSA Shake192s/f, `negotiate_aead`) — see `CHANGELOG.md` `[0.3.0]` for the consolidated, dated summary of all of it. Deferred: the bcrypt panic (S), SLH-DSA gap (A), and `negotiate_aead` gap (A) findings were already resolved in the working tree before this wave started — see backlog_verification; the SLH-DSA and `negotiate_aead` root-TODO/per-crate-TODO entries above already reflect that. No B-difficulty-hard items existed in this wave's scope._

- [x] **B/easy** rustfmt.toml + clippy.toml at the workspace root — added; `cargo fmt --check` passes clean across the whole repo (verified: default-adjacent settings needed only a handful of line-wrap fixes in newly-added files, zero reformatting of pre-existing source); `clippy.toml` sets `msrv = "1.89"` matching `Cargo.toml`.
- [x] **B/easy** `deny.toml` bans `ring`/`aws-lc-rs` but `oxicrypto-bench` dev-depends on `ring` — confirmed empirically (`cargo deny check bans` failed with exactly one `error[banned]: crate 'ring = 0.17.14'` via `(dev) oxicrypto-bench`, no `aws-lc-rs` hit since cargo-deny doesn't enable non-default features). Fixed with a scoped `wrappers = ["oxicrypto-bench"]` exception on the `ring` ban entry (not a blanket `skip`, which in cargo-deny 0.19 only affects multiple-versions detection, not the `deny` list — verified via `cargo deny init`'s generated template). `cargo deny check bans` now reports `bans ok`.
- [x] **B/med** Fuzz targets existed only for `oxicrypto-hash` — added 4 new `fuzz/` crates (`oxicrypto-aead` ×2 targets, `oxicrypto-mac`, `oxicrypto-pq`, `oxicrypto-kdf`) covering the untrusted wire/string decoders named in the finding (`open_box`, AES key unwrap, HMAC truncated mac/verify, `PqKeyShare::from_wire`, `bcrypt_verify`). Discovered and fixed along the way: `oxicrypto-hash`'s pre-existing fuzz crate was not actually buildable (`cargo metadata` from inside it errored — missing the standard cargo-fuzz `[workspace]` isolation table); all 5 fuzz crates (1 existing + 4 new) build and were smoke-tested with `cargo +nightly fuzz run` (tens of thousands to 1M+ iterations each), zero crashes. `.gitignore`'s `fuzz/corpus/`/`fuzz/artifacts/` patterns were anchored to the repo root and silently didn't cover the new nested `crates/*/fuzz/` dirs — widened to `**/fuzz/{corpus,artifacts,coverage}/`.
- [x] **B/easy** `examples/` existed only in the `oxicrypto` facade crate — added one real, `cargo run`-verified example to each of the 9 other publishable sub-crates (`oxicrypto-aead`, `-cipher`, `-hash`, `-kdf`, `-kex`, `-mac`, `-pq`, `-rand`, `-sig`). Deliberately excluded `oxicrypto-adapter-aws-lc`/`-adapter-pkcs11` per the KNOWN-BROKEN `--all-features` caveat.
- [x] **B/easy** `oxicrypto-cipher` was the only member crate without a `TODO.md` and without a root-`TODO.md` index entry — both added (see `crates/oxicrypto-cipher/TODO.md`); no functional gap found (the crate's 3-function QUIC header-protection API was already complete with FIPS-197/RFC 9001/RFC 8439 KAT coverage).
- [x] **B/easy** `PqKeyShare::to_wire` silently truncated the length field via `len as u16` for a payload over 65535 bytes — made fallible (`Result<Vec<u8>, CryptoError>`, breaking on 0.3.0), rejecting the oversized case instead of wrapping; new tests cover both the rejection and the `u16::MAX` boundary (accepted). Unreachable via any of the 5 currently-defined `PqGroup` values, but the encode helpers accept arbitrary caller byte slices.
- Verification (wave-3 snapshot, 2026-08-03 — superseded by the 0.3.0 release figures at the top of this file): `cargo build --workspace --all-targets` (excl. the 2 known-broken adapters), `cargo nextest run --workspace` (same exclusion) → 1626 passed / 25 skipped / 0 failed, `cargo clippy --workspace --all-targets -- -D warnings` → zero warnings, `cargo fmt --check` → clean, `cargo deny check bans` → `bans ok`. All four ran on top of, not instead of, the prior-wave changes already in the tree.
