<!--
SPDX-FileCopyrightText: 2026 OpenBasil Contributors

SPDX-License-Identifier: Apache-2.0
-->

# db-keystore Backend Example

> **Basil is a host-local secrets broker: your app never touches the key.** The kernel attests who's
> calling, a default-deny policy decides, the key is used where it lives (OpenBao/Vault, KMS, or a
> sealed local store), and every operation is audited.

This example runs the unified `basil` binary against the optional `db-keystore`
backend and uses the same CLI to mint a JWT, encrypt/decrypt, and sign/verify.

The static files are:

- `catalog.template.json` - small catalog with one `kind: "keystore"` backend.
- `policy.template` - policy template rendered for your current uid (not valid `JSON` until rendered: the `uid` placeholder is a bare token, so the `.json` extension is withheld to keep formatters from rewriting it).
- `db-keystore.env` - paths and key names used by the runner.
- agent config TOML - generated under the workdir by `run.sh`.
- `run.sh` - end-to-end driver.

Run it from the repository root or this directory:

```bash
examples/db-keystore/run.sh
```

The runner builds `basil` from `basil-bin` with the `db-keystore` feature (or
uses a prebuilt binary when `BASIL_BIN` is exported), creates a sealed bundle
containing a generated `DbKeystoreDek` with `basil bundle create`, writes a TOML
agent config, starts `basil agent` on a Unix socket, waits for startup reconcile
to generate the demo signing and AEAD keys, then exercises the broker through
the CLI (`mint-jwt`, `sign`/`verify`, `encrypt`/`decrypt`).

Runtime files are written under `/tmp/basil-db-keystore-example` by default. Set
`BASIL_EXAMPLE_WORKDIR` before running to use another directory.

To rotate this example's DEK, stop the agent and run `basil keystore rekey`.
To recover an interrupted rotation, run `basil keystore rekey --resume`. See
the operator runbook in
[`crates/basil-keystore-backend/README.md`](../../crates/basil-keystore-backend/README.md#operating-rekeyrecover-runbook).
It covers backup hygiene, the window between the bundle commit and the
database rename, stale staging and tmpfs DEK files.
