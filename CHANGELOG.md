<!--
SPDX-FileCopyrightText: 2026 OpenBasil Contributors

SPDX-License-Identifier: Apache-2.0
-->

# Changelog

## 0.8.0-alpha.2

### Security

- 2026-12-10 - at debug level the rejected response key id of a sealed
  invocation is now written escaped and quoted; before, a caller holding a
  policy-known signature key could forge log lines or inject terminal escapes
  when debug logging was on.
- 2026-12-10 - `basil.audit.authz` denials recorded after the request
  signature verified and before a subject resolved (`response_key_rejected`,
  `freshness_challenge_denied`, `invalid_actor_proof`) now list the verified
  proof in `authenticated_by`: `signature-key:unresolved:sha256:...` (the same
  fingerprint the key's allowed records carry) or
  `provider-jwt:<subject>:<digest>`. Before, the list was empty, so a probing
  sweep through a courier was attributed only to the courier.
- 2026-12-10 - RUSTSEC-2026-0543 (chrono unmaintained) is now an accepted
  exception in `deny.toml` and `.cargo/audit.toml`. Basil does not use chrono;
  it comes only through turso 0.8.4 (`turso_core`, `turso_ext`) via
  db-keystore. The entry is removed when turso drops chrono (basil-rp0o).
- 2026-12-10 - a rejected catalog response key on a sealed invocation (unknown,
  not class `sealing`, or not `broker_key_use=response-encryption`) now returns
  one fixed `INVALID_REQUEST` status, `response encryption key rejected`, with
  no key id, so a caller cannot probe the catalog before the policy decision.
  The reason is in the `basil.audit.authz` record
  (`response_key_rejected: <reason>`) and at debug level. Clients that matched
  the three old messages must match the new one. `courier_observed_source` is
  now documented as required on courier listeners and forbidden on host
  listeners.
- 2026-12-10 - the GCP KMS backend (feature `gcp-kms`) moves from
  google-cloud-kms 0.6.0 to gcloud-kms 1.5.0, the same project under its
  current crate names. This removes tonic 0.12, reqwest 0.12, jsonwebtoken 9
  and the unmaintained rustls-pemfile (RUSTSEC-2025-0134) from the dependency
  graph, and that exception is gone from `deny.toml`. The GCP connection now
  uses the aws-lc-rs provider and offers `X25519MLKEM768` first, like the
  other TLS clients; ring is no longer in any shipped dependency path. The
  OAuth token requests to Google now verify the server against the system
  trust store, as Basil's other HTTPS clients do, where they used a bundled
  root list; the gRPC channel to Cloud KMS still uses the bundled webpki
  roots. So `gcp-kms` now needs a system CA bundle (or `SSL_CERT_FILE` /
  `SSL_CERT_DIR`): without one, startup fails with
  `gcp-kms-trust-store-unavailable` rather than a panic. The HTTPS courier reads its certificate and key with the PEM parser
  in rustls-pki-types. The new client has not yet been run against live
  Cloud KMS.
- 2026-12-10 - `cargo audit` applies the accepted advisory that `cargo deny`
  already records: RUSTSEC-2026-0620 is listed in `.cargo/audit.toml`, with the
  owner's approval, and the ids `deny.toml` no longer holds are removed from
  it. curve25519-dalek 4.1.3 stays in the lockfile beside 5.1.0 because
  async-nats 0.53 requires nkeys 0.4, and it is linked into
  `basil-nats-bridge`. Its affected AVX-512 code is compiled only by a nightly
  compiler; every Basil package and release is built with the pinned stable
  toolchain. Do not run a nightly-built `basil-nats-bridge` on an x86-64
  machine with AVX-512.
- 2026-12-10 - the RUSTSEC-2026-0620 exception names its open tracking
  ticket, basil-985o (removal once async-nats or nkeys moves to
  curve25519-dalek 5), in place of the closed basil-0niq. A new
  `advisory_ledger_parity` test in basil-tests fails `cargo test` when the
  ignored advisory ids in `deny.toml` and `.cargo/audit.toml` differ, or a
  `deny.toml` entry names no tracking ticket.
- 2026-12-10 - a federated invocation whose provider token names an unknown
  key ID refetches the rule's discovery and JWKS documents at most once per
  60 s (`JwksCachePolicy::unknown_kid_refresh_interval`) while the rule's
  cache still holds a servable key set; before, any local client could drive
  one fetch pair per second per rule with fabricated key IDs. With nothing
  servable (cold cache or past `max_age + stale_if_error`) retries stay at
  the 1 s `refresh_cooldown`. A key the provider starts signing with less
  than 60 s after Basil's last fetch is rejected until the interval passes.
- 2026-12-08 - updated the lockfile to the fixed releases for RUSTSEC-2026-0384
  (tokio 1.54.1), RUSTSEC-2026-0649 and RUSTSEC-2026-0650 (serde_json 1.0.157),
  RUSTSEC-2026-0382 (rustls-webpki 0.103.17), RUSTSEC-2026-0620
  (curve25519-dalek 5.1.0), RUSTSEC-2026-0592 (url 2.5.9), RUSTSEC-2026-0414
  and RUSTSEC-2026-0433 (pulldown-cmark 0.13.6), and RUSTSEC-2026-0486 (rustix
  1.1.6); rustls moves to 0.23.48.
- 2026-12-08 - TLS uses the aws-lc-rs provider (1.19.0) in place of ring, with
  rustls `prefer-post-quantum`: every Basil TLS client and server offers the
  `X25519MLKEM768` hybrid key exchange first. This covers the HTTPS courier,
  the JWKS and OIDC listener, outbound reqwest clients, the NATS bridge and
  the AWS KMS client. Building Basil now needs a C compiler.
- 2026-12-08 - the AWS KMS backend no longer links the legacy hyper 0.14 and
  rustls 0.21 stack. It uses the SDK's hyper 1 and rustls 0.23 client, which removes
  RUSTSEC-2026-0258 (h2 0.3), RUSTSEC-2026-0346 and RUSTSEC-2026-0349 (rustls
  0.21), and the rustls-webpki 0.101 advisories from the dependency graph.
  aws-config moves to 1.13.4 and aws-sdk-kms to 1.134.0.

- 2026-12-08 - moved the RustCrypto stack to its current major line: rsa 0.10
  (constant-time arithmetic; resolves the Marvin timing advisory
  RUSTSEC-2023-0071), p256, p384 and p521 0.14 with ecdsa 0.17, pkcs8 0.11,
  rand 0.10, jsonwebtoken 12, ml-kem 0.3.4 and ml-dsa 0.1.2. This removes the
  vulnerable crypto-bigint 0.5 (RUSTSEC-2026-0387) and ctutils 0.4.2
  (RUSTSEC-2026-0385) and drops the `sha2` 0.10 alias that RSA-OAEP needed.
  `cargo deny check` now passes with one accepted advisory: RUSTSEC-2026-0620
  in curve25519-dalek 4.1.3, which reaches the graph through nkeys 0.4.5 and
  applies only to builds with a nightly compiler.
- 2026-12-08 - spiffe 0.19 and spiffe-rustls 0.11, which tighten offline
  JWT-SVID verification (header fields, `nbf` and `exp` bounds, key
  restrictions, a 2048-bit RSA minimum).
- 2026-12-08 - ML-DSA and ML-KEM key generation returns a provider error when
  the operating-system random source fails instead of panicking.

### Breaking changes

- 2026-12-10 - `basil-keystore-backend`: `StoreError` and
  `KeystoreRekeyError` gain the variant `RekeyRunning { lock }`. An agent
  started while `basil keystore rekey` is running now refuses with "keystore
  rekey is running: advisory lock `<path>` is held exclusively; wait for
  `basil keystore rekey` to finish, then retry". It used to print the
  intent-marker text that told the operator to run `--resume`.
  `StoreError::RekeyInProgress` now means only the on-disk intent marker. Code
  that matches `StoreError` exhaustively needs a new arm.
- 2026-12-10 - the catalog loader refuses a `generate` recipe that produces a
  private key (`age-pq`, `age-x25519`, `self-signed-tls-pair-of`) on a
  `class: public` key, because every registered subject can read that class.
  Loading fails with "key `<name>` (public) carries a generate recipe for a
  private key, but class public is readable by every subject; use class
  value". Such a catalog must move the key to `class: value`.
- 2026-12-10 - `basil-core` API: `GithubSelection`, `ForgejoSelection`,
  `ProviderCatalog::select_github` and `ProviderCatalog::select_forgejo` are
  removed; use `ProviderCatalog::select_verified`. Each provider's rule
  selectors are now stated once and shared by token verification and rule
  selection; the set of accepted tokens is unchanged.
- 2026-12-10 - the NixOS module writes policy subjects in the schema-3
  `domain` / `match` form the agent loads; before, it wrote the removed
  `allOf` principal arrays and the agent refused the generated policy.
  `services.basil.policy.subjects.<name>` now takes `domain`, `breakGlass` and
  a `match` evidence expression in place of `allOf` / `anyOf`, and
  `services.basil.policy.unauthenticatedSubject` is removed. `unixSubjects`
  entries render as a `host-process` subject on `process.uid` (user) or
  `process.gid.supplementary` (group).
- 2026-12-10 - `JwksCachePolicy` gains the public field
  `unknown_kid_refresh_interval`; struct literals must set it or use
  `..JwksCachePolicy::default()`. `GenerationJwksCache::try_begin_refresh` now
  gates revalidation only, and `should_refresh_on_unknown_kid` returns `false`
  within the longer interval while a key set is servable.
- 2026-12-10 - `Client::connections` and `BlockingClient::connections`
  return the new `AgentConnectionInventory` (`connections`,
  `rewire_required`) instead of `Vec<AgentConnection>`.
- 2026-12-08 - the minimum supported Rust version of `basil`, `basil-proto`
  and `basil-nats` rises from 1.85 to 1.88. The fixed ctutils and ml-kem
  releases need Rust 1.87.

### Changed

- 2026-12-10 - the `nats_bridge_cose_e2e` Go courier test now finds the
  `clients/go` checkout in the same order as
  `scripts/resolve-go-client-dir.sh`: `BASIL_GO_CLIENT_DIR`, the workspace's
  own populated `clients/go`, then the main checkout named by
  `.beads/redirect`. It passes from a fresh `jj` workspace, whose submodule
  is empty, and fails with a message naming `BASIL_GO_CLIENT_DIR` when no
  populated checkout is found.
- 2026-12-10 - new catalog generate format `age-pq`: a hybrid post-quantum
  age identity (ML-KEM-768 with X25519, `age::pq`), stored as
  `AGE-SECRET-KEY-PQ-1...` with recipient `age1pq1...`. It is recommended for
  new identities over `age-x25519`; consumers need an age implementation that
  supports the `mlkem768x25519` recipient type (the age crate from 0.13).
  `age-x25519` is unchanged. Switching an existing key's format takes effect
  at its next generate or rotate, which yields a new recipient; files
  encrypted to the old one still need the old identity.
- 2026-12-10 - `ListConnections` and `basil connections list [--json]` also
  return the named listener rewire diagnostics (`rewire_required`, the entries
  `Reload` returns), so a subject with `op:connection_status` and no
  `op:reload` can list listeners still awaiting an external rewire without a
  reload validation pass. An existing `op:connection_status` grant therefore
  now also reveals the old and new socket paths of those listeners. The JSON
  object gains an always-present `rewire_required` array; `Status` and
  `Readiness` are unchanged (readiness keeps the count only).
- 2026-12-10 - new `ProviderCatalog::select_verified` selects exactly one rule
  from verified provider claims. The federated invocation path now requires
  it to name the rule that verified the token, and denies with the uniform
  `UNAUTHORIZED` status on no match, an ambiguous match or a different rule.
- 2026-12-10 - db-keystore 0.6.1-pre.2 with the exact Turso 0.8.4 family (WAL/SHM
  sidecar set re-verified unchanged: `-wal`, `-tshm`; `PINNED_TURSO_VERSION`
  moved to 0.8.4).
- 2026-12-10 - `gate check` passes in a jj workspace: `.gate/portability.toml`
  lists the machine-local paths the repository accepts, each with its reason,
  and dprint no longer reads the `.gitignore` above the workspace.
- 2026-12-10 - the NixOS module gains `settings.invocation.requireChallenge`,
  `settings.invocation.runQuotaBucketsPerRule` and
  `settings.invocation.challenge.{trackedPartitions,globalRate,perJktRate,perSourceRate}`,
  written to `[invocation]` and `[invocation.challenge]` of the generated agent
  config. Their defaults equal the agent's. `challenge.capacity` and the new
  table sizes are now checked against 1 to 1000000 when the configuration is
  evaluated, rather than when the agent starts; the bucket fields are checked
  against the agent's 32-bit range.
- 2026-12-10 - the `basil-keystore-backend` README now has an operator runbook
  for `basil keystore rekey` and `--resume`. It covers backup hygiene, why the
  epoch sidecar is no defence against a local writer, the window in which the
  staged candidate is the only readable copy, stale staging and DEK files on
  tmpfs.
- 2026-12-09 - the flake follows `nixpkgs-26.11` and its lock is refreshed
  (nixpkgs, fenix, flake-utils). The 26.11 cargo hook asks crates to link
  system libraries (`AWS_LC_SYS_USE_SYSTEM=1`); the Basil packages opt out
  with `dontCargoUseSystemLibs`, so aws-lc-sys still builds its vendored
  AWS-LC. The opt-in patched Nix pilot is rebased from a
  July 2.36.0 pre-release commit onto the Nix 2.36.0 release tag (`88907193`,
  the `nixVersions.latest` that nixos-26.11 ships), and its master
  compatibility lane moves to master `70bcf940` (2.37.0 pre-release). Upstream
  removed `overlays.internal`, so the flake builds each lane's Nix component
  scope from that revision's own `packaging/scopes.nix` (master needs boost
  1.93, which the 2.36 packaging lacks). The signer calls the now-portable
  `nix::closeOnExec` and verifies returned signatures with Nix's own
  `PublicKey::verifyDetachedAnon` instead of calling libsodium, because Nix
  master moved Ed25519 to OpenSSL; its unit tests sign with Nix's `SecretKey`.
  NXSG batch and request identifiers come from OpenSSL's `RAND_bytes`. New
  tests reject a tampered signature and a signature over another fingerprint
  under a valid key. The base patch applies to that master as well, so the
  compatibility check no longer requires it to fail there.
- 2026-12-08 - age 0.13.0 replaces 0.11.5. It shares Basil's ml-kem 0.3 line,
  removes the unmaintained proc-macro-error2 from the graph, and adds native
  post-quantum identities (`age::pq`, ML-KEM-768 with X25519). The `age-x25519`
  generate format and classic X25519 unlock recipients work as before; the
  post-quantum generate format is `age-pq`.
- 2026-12-08 - async-nats 0.53, bip39 3, tpm2-protocol 1.0.2 (no source
  change from the reviewed 1.0.0), rcgen 0.14.12 in basil-tests, and
  ed25519-dalek 3 and x25519-dalek 3 in the examples. Manifest floors rise to
  the fixed releases: rustls 0.23.48, hyper 1.13.1, tonic 0.14.9, prost
  0.14.6, sha2 0.11.3, zeroize 1.9.2, getrandom 0.4.4, toml 1.2.3,
  keyring-core 1.1.0.
- 2026-12-08 - `cargo deny check` runs again under cargo-deny 0.22: the
  db-keystore ceiling uses the `crate:req` form and matches the pinned 0.6.0,
  and the ignore entries for the removed AWS TLS stack, rsa 0.9 and
  proc-macro-error2 are gone.
- 2026-12-08 - the workspace allows the new `clippy::assert_is_empty` lint.
- 2026-12-08 - the NATS courier qualification tests pin nats-server 2.15.3.
- 2026-12-08 - the couriers report a declined challenge issuance as the
  retryable `CHALLENGE_ISSUANCE_DECLINED` (HTTP 429) instead of
  `BASIL_REJECTED` (HTTP 502). They now read the reason from the broker's
  `BrokerErrorInfo` detail, where the broker has always put it, and retry a
  decline up to three times (5, 10 and 20 ms apart) before reporting it, so
  two challenge requests that arrive together no longer make one fail.
  `basil_proto::broker_error_reason` exposes the reason lookup.

## 0.8.0-alpha.1

### Changed

- 2026-09-30 - updated dependencies: db-keystore 0.6.0 with the exact Turso
  0.8.1 family (WAL/SHM sidecar set re-verified unchanged: `-wal`, `-tshm`;
  `PINNED_TURSO_VERSION` moved to 0.8.1), aws-sdk-kms 1.122.0, hyper-util
  0.1.21, jsonwebtoken 11.1.0, OpenTelemetry 0.33, thiserror 2.0.21, toml
  1.1.6, and rcgen 0.14 in basil-tests.
- 2026-09-15 - updated dependencies; updated rustls to 0.23.45 to resolve RUSTSEC-2026-0285.
- 2026-09-04 - bumped rust-toolchain to 1.98.1.

- CI and the Nix development shell qualify the local action under Node.js 24
  through `just test-actions`. `just check-actions` includes the same lifecycle
  and provider-workflow policy tests in local gates. Branch-dispatched CI
  verifies that protected workflows pin a published ancestor of the selected
  revision whose action payload matches the checked-in runtime.

## 0.8.0 2026-08-27

### Breaking API and protocol changes

- Generated Rust `AdminService` server implementations must add
  `ListConnections` and `DropConnections`; `InvocationService` implementations
  must add `GetInvocationChallenge` and `GetInvocationCapabilities`. Reload
  and readiness responses gain listener-rewire fields, and the protocol adds
  the purpose-specific `NixCacheService`.
- In the Rust `basil` client, `AgentReadiness`, `AgentReload`, and
  `SealedInvocationOptions` gain fields, and `Error` gains `Protocol`.
  Exhaustive matches on `InvocationStatusCode` must handle
  `ChallengeUnknown` and `PerRunQuotaExceeded`.
- In `basil-cose`, `Claims`, `ProtectedHeaders`, and `VerifiedSealed` gain
  fields. `ProfileError`, `DecodeError`, `ClaimsError`, and `BuildError` gain
  variants.
- In `basil-core`, `ReloadInputs` changes from an enum to a struct;
  `PrincipalSpec`, `SubjectMatch`, and unauthenticated policy subjects are
  replaced by domain-scoped evidence expressions; unauthenticated actor
  resolution and invocation replay-capacity interfaces are replaced by
  stricter context and challenge-table interfaces. Bundle-opening helpers are
  now crate-private.
- In `basil-nats-bridge`, `MESSAGE_HEADER` and `BridgeErrorReply::message` are
  removed; `BasilInvokeError` is replaced by `CourierCallError`.
  `BasilInvoker::invoke` changes its error type and implementers must add
  `get_challenge`; `BasilGrpcInvoker::connect` now takes `&BasilConfig` and a
  `bool` challenge requirement. `BasilConfig` and `BridgeConfig` gain fields,
  and the closed `BridgeErrorCode` and `ConfigError` enums gain variants.
- Schema 3 is required in 0.8.0. Legacy agent configuration, catalog v1,
  policy v2, and the removed direct `--catalog`, `--policy`, and `--bundle`
  source flags fail closed. Policy subjects must move from principal arrays and
  `unauthenticatedSubject` to domain-scoped recursive evidence expressions.
  Migrate the complete corpus and select its schema-3 bootstrap with
  `-c`/`--config` or `BASIL_CONFIG` before upgrading.

### Support boundaries

- GitHub OIDC federation, the `basil-ci-session` action, and real-provider
  workflows are preview features until the external provider and runner
  qualification tracked by `basil-jjgi.10` completes. Forgejo remains an
  unsupported experimental provider that requires an operator opt-in.
- The Nix cache service, clients, local mutation commands, external signer,
  and patched-Nix integration are preview features until native platform
  qualification and the contract-freeze work under `basil-bimd` completes.
- The matching Go client source is frozen at commit
  `97266ce4885d3ed208a0d25e5c22666e356eda69`. Release publication must tag
  that exact boundary as `v0.8.0`; release-candidate users must pin the commit
  until the tag exists.

### Configuration and policy

- Adds corpus schema 3 as the canonical agent, catalog, and policy format. A
  schema-3 agent bootstrap names its catalog, policy, and sealed bundle under
  `[import]`; typed `-o PATH=VALUE` startup overrides are validated, bounded,
  reapplied on reload, and reported without logging their values.
- Startup, offline validation, and reload use bounded, race-checked reads and
  emit source provenance with the resolved path, size, modification time, and
  SHA-256 digest. A rejected reload leaves the active generation serving.

### Security and reliability

- Unix sockets are created inside a private mode-`0700` staging directory,
  changed to mode `0600`, and published without replacement. Concurrent starts
  cannot expose a permissive socket or change the process-wide umask.
- Sealed-bundle maintenance now uses a lock and durable pinned-file writes, and
  replacing one unlock method preserves the other configured methods.
- A wrong data-encryption key or corrupt `db-keystore` is contained at the
  adapter boundary and fails closed with a stable, secret-free startup error
  instead of unwinding through the broker.
- Adds focused `just` check/test targets and makes Go interop checkout discovery
  work from Jujutsu workspaces while keeping the sandbox sealed from unrelated
  host paths.

### Changed

- GitHub Actions now pass actionlint and its embedded ShellCheck analysis.
  Release workflow regeneration preserves the shell fixes, and non-runnable
  release job fragments live outside GitHub's workflow discovery directory.
- 2026-08-22 clean under Rust 1.98 clippy: allow `unused_async_trait_impl`
  workspace-wide (the AFIT signing/verify/transport traits keep synchronous
  local implementations by design), adopt `is_ok_and`/`as_chunks`/`const fn`
  where the new lints asked, and drop unused test imports. No behavior change.

## 0.7.1 2026-07-08

### `basil demo`: a zero-dependency guided tour

- New `basil demo` subcommand: one command, no external backend, no config
  authoring. It scaffolds a throwaway workdir on the built-in db-keystore
  backend, seals the credential bundle, starts the broker on a temp socket,
  and drives a scripted sequence: status → list → sign → verify → a
  deliberately DENIED `get` → `basil explain` for the deny and the allow →
  encrypt → mint-jwt → the audit trail (one JSON event per decision). Every
  step prints as a copy-paste command, and the run ends with "try it
  yourself" commands against the still-scaffolded workdir. `--paced` adds
  human pacing for watching/recording; `--dir`/`--force` control the workdir
  (wiped only when it carries the demo's marker file). The screencast in
  `basil.demo/` is now simply a recording of `basil demo --paced`.

### CLI additions

- `basil completions bash|zsh|fish` prints a shell completion script;
  the deb, Arch, and Nix packages now install completions for all three
  shells (deb also keeps shipping man pages; Nix gzips pages as before).
- `basil status --json` emits the stable one-line JSON object pattern that
  `health`/`ready`/`explain`/`doctor` already support.
- `basil init --from-sops <secrets.yaml>` imports the key NAMES from an
  existing sops secrets file (YAML or JSON) and generates one `value`/kv2
  catalog stub per secret (`missing: warn`) plus a scoped `sops-migrator`
  get+set grant, then prints the per-secret `sops -d`-to-`basil set`
  migration commands. Values are never decrypted or parsed. Adds the
  `serde_yaml` dependency to basil-core.

### New examples

- `examples/web-service-axum/`: a minimal axum service that mints JWTs via
  the broker and holds no key material, with the 5-line policy that grants
  exactly that (plus the denied raw-key read).
- `clients/go/examples/web-service/`: the same story over Go `net/http`.
- `examples/python-grpc/`: plain `grpcio` against `basil-proto`, proving the
  socket speaks standard gRPC from any language (no Python client library;
  that remains roadmap).
- `examples/nixos-vm/`: the sops-nix migration companion: build the same
  NixOS service twice, secret-on-disk vs. brokered by Basil, and diff.

### Packaging and docs

- New `nix build .#basil-playground-oci` image: `docker run -it` lands in a
  shell right after `basil demo`, with the demo broker restarted and
  `BASIL_SOCKET` set: the zero-install trial path.
- README front door rewritten around `basil demo` with a one-line install
  matrix (nix / brew / deb / arch / cargo / source).
- New and updated docs.openbasil.org pages: the five-minute demo, homelab
  TLS issuance, NATS credential minting without `nsc`, web-service
  integration (Rust + Go), `--from-sops` in the sops-nix migration guide.

### Example fixes

- Go examples now all run without being nested as a submodule under the basil repo.

- examples/*/run.sh and clients/go/examples/*/run.sh: consistent binary resolution:
  check BASIL_BIN/BASIL_NATS_BRIDGE_BIN, then check path. Example scripts
  now all use consistent failure handling: print FAIL to stderr and exit non-zero.

- example run.sh scripts work with either `bao` or `vault`: they use `bao`
  from `PATH` when present, else `vault`.

- examples/nix: `basil-example.nix` no longer sets `policy.schemaVersion` on the
  attrset it feeds into `services.basil.policy` (the option set declares no such
  option, so importing the example `module` failed NixOS evaluation);
  `schemaVersion = 2` is now stamped only in the direct-run JSON projection,
  matching what `nix/basil-agent.nix` does.

### Packaging fixes

- packaging/arch: include both binaries
- packaging/nix: add man pages

## 0.7.0

### Breaking api changes

- **Breaking: basil-proto, basil (rust client), basil-go (go client)**
  generic `MintJwt` extra claims now use raw UTF-8 JSON bytes
  (`extra_claims_json`) instead of `google.protobuf.Struct`, matching the
  NATS `claims_json` pattern and preserving large integer claim values.

- **Breaking: basil (rust client)** sealed-invocation mint request variants are
  removed; `prepare_sealed_invocation` now takes the broker-executable
  `SignInvocationRequest` body.

- **Breaking: basil-proto and broker wire behavior**
  `AEAD_ALGORITHM_UNSPECIFIED` is rejected on decrypt as well as encrypt.

- **Breaking: wire-format validation** deterministic-CBOR decoders now reject
  non-minimal integer and length encodings.

- **Breaking: signature validation** ES256 verification now rejects high-S
  signatures.

- **Breaking: basil-go client behavior** `Encrypt` and `WrapEnvelope` now return
  an error when a successful response omits its envelope instead of returning
  `(nil, nil)`.

### CI and release-workflow fixes

- Added homebrew-tap release workflow

- Added `--experimental_allow_proto3_optional` to `protoc`, so `broker.proto`'s proto3
  `optional` fields compile against the older `protoc` (3.12.4) shipped by the
  `ubuntu-22.04-arm` CI runner as well as newer toolchains and the Nix flake
  (the flag is a no-op on `protoc` >= 3.15, where proto3 optional is stable).
- The gRPC-server unit tests bind their Unix sockets under `/tmp` instead of
  `std::env::temp_dir()`, keeping the full path within the macOS `sun_path`
  limit (104 bytes; macOS's `/var/folders/...` temp dir overflowed it) so the
  darwin `cargo test` and Nix-build jobs no longer fail with `path must be
  shorter than SUN_LEN`.
- All crates now declares `repository`,`homepage`,`documentation`,`keywords`,`categories`.
  cargo-dist requires `repository` to plan the GitHub Release and Homebrew formula.

### Security review fixes (medium & low severity)

- Go client hardening: the sealed-invocation decoder now enforces COSE `crit`
  (present, integer labels, exactly the understood profile set) instead of
  ignoring it; user gRPC/workload-API dial options are applied before the fixed
  ones so the transport credentials, pinned `:authority`, Unix dialer, and
  Workload API address can no longer be overridden (making the documented
  contract true);
- sealed-invocation and AEAD wire-contract tightening: `CarrierSigner` message
  ids carry a fresh 64-bit random nonce instead of a per-process counter, so a
  restart inside the same second can no longer reuse a `cti`; the unusable
  `SealedInvocationBody` mint variants are removed from the Rust client
  (`prepare_sealed_invocation` now takes the `SignInvocationRequest` the broker
  actually executes, and the mint body schemas are documented as reserved
  fixture-pinned contracts); the invocation body CBOR decoders reject
  non-minimal integer and length encodings per the deterministic-CBOR contract;
  and `AEAD_ALGORITHM_UNSPECIFIED` is rejected on decrypt as well as encrypt
  (proto and Go client docs now match the broker's fail-closed behavior).
- vendoring and example hygiene: the vendored SPIFFE Workload API proto is
  restored to verbatim upstream bytes with its licensing declared in
  `REUSE.toml` (upstream copyright, no more OpenBasil misattribution), the Go
  client's vendored `broker.proto` is re-synced from the Rust copy (SPDX header
  and comment drift) with stubs regenerated; the COSE-over-NATS demo drops the
  dead can-never-succeed NATS binary probe in favor of the log wait and its
  generated agent config and sealed bundle now carry explicit `vault-addr` /
  `addr=` so they no longer depend on `VAULT_ADDR` leaking into the agent
  environment; and the 1Password backend fails on malformed `op item list`
  output instead of treating it as an empty vault (which created duplicates on
  `set` and misreported `get` as not-found).
- authentic empty-payload NATS xkey boxes now open (off-by-one bound fixed,
  with nkeys interop tests); the NATS box shared-secret key copy is zeroized
  and `format_user_creds` returns its seed-bearing document as
  `Zeroizing<String>`; the NATS bridge logs and survives reply-publish
  failures and treats subscription-stream end as an error so supervisors
  restart it; the keystore AEAD documents the ~2^32-message random-nonce bound
  per key version; and `aes-gcm`/`aes` build with their `zeroize` features so
  GHASH keys and AES round-key schedules are scrubbed on drop
  (`chacha20poly1305` already zeroizes unconditionally).
- additional security-review cleanup: SPIFFE Vault login now scrubs the login
  response body and caches tokens in zeroizing storage, SPIFFE bundle streams
  refresh after broadcast lag instead of waiting indefinitely, NATS credential
  input arguments move into zeroizing storage immediately, stale Go client docs
  now reference `basil explain --json`, reload guidance correctly treats
  `class` as restart-only, and revoke requests cap `trust_domain` and `jti`.
- low-priority security-review nits: reload rejects observed catalog/policy
  races, policy load rejects duplicate subjects/roles/rule ids, `import_set`
  authorizes against one pinned generation, YubiKey availability no longer
  parses plugin recipients, BIP39 phrase files are wiped after read, doctor uses
  random exclusive writable-dir probes, SDS and sealed invocation move authz
  before issuer/response-key disclosures, transit URLs percent-encode path
  components, ES256 verification rejects high-S signatures, keystore AEAD binds
  algorithm/key-version into AAD, public enum evolution contracts are explicit,
  and the COSE-over-NATS/Nix examples avoid sensitive env inheritance.

## 0.6.1 2026-07-07

### Renamed basil-client to basil

- crate name 'basil-client' renamed to 'basil'

### Security review fixes (1 high-sev found)

- 1Password updates now avoid secret argv exposure, redact token-bearing
  debug output, and keep 1Password secret material in zeroizing owners.

### Security review fixes (medium & low severity)

- reloads are serialized, catalog/policy parsing fails
  closed on unknown fields, raw issuer-key signing is denied, audit text values
  are escaped, JWKS responses are cached with conditional `304` support, and
  JWT-SVID requests are limited to the caller identity by default.
- the NATS JWT validation API only exposes
  `matched_signer` for valid tokens, the NATS bridge processes requests with a
  bounded concurrency limit, BYOK `KeyMaterial` redacts and zeroizes private
  bytes, the COSE-over-NATS demo uses subscription readiness instead of a sleep,
  and the streaming encryption format now has a normative spec.
- zeroization gaps closed on four secondary paths,
  deposit credential fingerprinting no longer parses the full secret JSON and
  hashes through a zeroizing buffer, value-class `get_secret` reads flow through
  the same zeroizing chain as the seed path, X.509 leaf private keys are moved
  (not copied) into wire messages that now zeroize on drop (also `get_secret`
  and `issue_certificate` responses), and the Vault `AppRole` login response is
  parsed through typed zeroizing storage instead of a JSON value tree.
- `sign`/`verify` messages and signatures are bounded by
  `max_payload_size` and the NATS curve `encrypt`/`decrypt` payloads by
  `max_encrypt_size`; `validate_nats_jwt` now requires a peer that resolves to a
  policy subject and caps the presented token length; Argon2 slot parameters
  from the on-disk bundle are rejected outside a sane band before any memory is
  allocated; an oversized deposit log invalidates only its excess tail instead
  of every deposit; and a JWT-SVID without a `jti` fails validation so
  revocation always holds.
- readiness classifies absent keys against the currently
  serving generation, so a hot reload flipping a key's `missing` policy takes
  effect without a restart; the admin `Watch` stream closes with `DATA_LOSS`
  when a slow watcher overflows the event buffer instead of silently skipping
  events; `Watch` subscriptions are gated by a new dedicated `op:watch` admin
  grant over `broker.watch` and audited per subscription; `status` requires a
  peer that resolves to a policy subject (it names the backend kind); and the
  ungated SDS `ValidationContext` trust bundle is documented as intentionally
  public (the same bytes the SPIFFE `FetchX509Bundles` serves ungated).
- the gRPC Unix socket is bound with the umask tightened
  to `0177` so the socket node is owner-only from creation; generated
  self-signed TLS keys are written by `step` only inside a freshly created
  `0700` temp dir (existing keys via `0600` secret-file writes); the plaintext
  `http://` Vault warning now parses the URL and is suppressed only for literal
  loopback IPs; catalog `schemaVersion` is validated as strictly as the policy
  schema; the seal epoch sidecar is checked before the bundle is opened and
  documented as accidental-rollback protection only; and local-software custody
  cross-checks the record-declared `wrapping_key` against the catalog-declared
  storage key, rejecting mismatches.
- Nix example hardening: the example package now defaults to the local flake
  instead of a remote repository.

## 0.6.0 2026-07-06

### basil-nats can build no_std

- basil-nats can now build `no_std` + `alloc` compatible: the crate source is `#![no_std]` (`extern crate alloc`) and gains `std` (default) / `alloc` cargo features; build the minimal target with `cargo build -p basil-nats --no-default-features --features alloc`
- **Breaking**: `basil_nats::seal_nats_curve` now takes an explicit `rng: &mut impl RngCore` parameter instead of calling `rand::thread_rng()` internally; pass `rand::thread_rng()` under `std`

### basil-bin (cli & basil-agent) and basil-nats-bridge new allocator

- basil and basil-nats-bridge use mimalloc as the global allocator.
  A feature flat "secure-alloc" enables mimalloc's secure mode, which enables guard pages,
  randomized allocation, and encrypted free lists; and is estimated to cause about 10% performance decrease
  (mimalloc's estimate). We'll leave the feature flag off by default uniil we do more benchmarking and testing.

### Updated Nix options & service definition

- nix/basil-options.nix
  - policyOpType - added the 5 ops the binary accepts but the enum omitted: sign_nats_jwt, validate_nats_jwt, encrypt_nats_curve, decrypt_nats_curve, use_software_custody (+ updated the rule-action doc).
  - keyEntryType.publicPath - added (required for sealing X25519 / KV-backed Ed25519).
  - policy.unauthenticatedSubject + documented the { kind = "unauthenticated"; } principal.
  - backendKindType - added the real aws-kms / gcp-kms in-place transit kinds (+ kind description).
  - settings.uid / settings.gid - nullable, for stable ownership of persistent broker state (edge's uids.basil
    lesson, upstream-friendly).
  - keystore.* - now null-defaulted (was "aegis256" / ""), so they're omitted on a stock build.
  - unlock - dropped dead insecureTestUnlock; added real unlockTpm and unlockPassphraseNoWipe.

- nix/basil-agent.nix
  - Bug fix: passphrase-file → unlock-passphrase-file (with deny_unknown_fields, the old key made any disk-passphrase config fail at startup).
  - Wired unlock-tpm / unlock-passphrase-no-wipe; keystore keys now strip to nothing when null (fixes startup failure of the default keystore-less package).
  - uid/gid pinning in users.users/users.groups; StateDirectoryMode = "0700".

- nix/backend-capabilities.nix - added accurate AWS_KMS / GCP_KMS presets (algorithms cross-checked against aws_kms.rs/gcp_kms.rs).

#### github workflows

- CI: Go unit tests and the Rust<->Go stream interop suite over the clients/go submodule (basil-ubd)
- Nix: per-architecture build targets `basil-x86_64-linux`, `basil-aarch64-linux`, `basil-aarch64-darwin`
- workflow `build.yml`: reproducible per-arch Nix builds, manual dispatch (choose architecture + branch) and automatic on `basil-v*` tags (all three platforms, tags must be on main)
- Arch Linux aarch64 package alongside x86_64 (basil-60f)
- `scripts/pin-github-actions.sh` and `just pin-actions`: pin GitHub Actions to commit SHAs, run automatically from `gen-release-workflow` (basil-yko)

### File logging

- New: option in basil-agent.toml: file logging using non-blocking, rolling file appender. Documented in basil-doc
- logging.stdout is enabled by default, unless file logging is enabled.
- Fix: If journald logger fails to connect to journald, it prints an error to stderr and stops logging.
  Previously, if journald failed to connect, it redirected the entire stream to stderr, which would be redundant with stdout logging.

### Cli simplifications

- breaking: CLI flattening: the `basil config` namespace is removed; its subcommands are promoted to top-level verbs (`basil doctor`, `basil init`, `basil explain`). There is no `basil config` command any more
- breaking: `basil config check` → `basil doctor`. Its offline capability enforcement and invocation broker-identity/key-binding validation become offline `doctor` checks; per-key present/missing detail moves under `basil doctor --keys` (per-key `key_material:<key>` rows); flag `--check-keys` → `--keys` and the `--require` gate → `--strict`. `doctor` adopts a fatal-vs-warning exit model: non-zero exit only for FATAL conditions (those that would stop the broker from starting: catalog won't load, backend unreachable, bundle won't unlock/is stale, a `missing=error` key reconcile cannot satisfy); everything else (a `missing=generate` key, an optional key absent, `bao` not on PATH, loose bundle perms) is a report-only WARNING, and `--strict` additionally fails on warnings. `DOCTOR_SCHEMA_VERSION` bumps to 2 (`status` token `fail` → `fatal`; summary gains a `fatal` count)
- breaking: `basil config init` → `basil init` (idiomatic, like `git init` / `cargo init`). `basil init` now honors the socket path (basil-u00): the generated `basil-agent.toml` `socket = ...` line follows precedence explicit `--socket <path>` > `BASIL_SOCKET` env var > `<dir>/basil.sock`, instead of always writing `<dir>/basil.sock`
- breaking: `basil config explain` → `basil explain`. `basil explain` now runs an offline policy dry-run against catalog+policy files by DEFAULT and `--live` queries the running broker; the separate over-socket `explain` verb is folded into this and removed

### Other

- bumped getrandom to 0.4.3, rand_core 0.10.1. Some crypto deps still transitively pull in getrandom 0.2.17
- Added SPDX headers
- added SECURITY.md, CODE_OF_CONDUCT.md
- added cargo aliases: 'cargo install-basil','cargo install-bridge' installs basil binary & basil-nats-bridge
- fix: add SSL_CERT_FILE in flake.nix, needed by reqwest's rustls-no-provider

---

## 2026-07-04 (0.5.4) Moved to github

- renamed crate basil to basil-client to avoid crates.io name collision
- first published on crates.io
- docs published on docs.openbasil.org
