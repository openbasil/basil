<!--
SPDX-FileCopyrightText: 2026 OpenBasil Contributors

SPDX-License-Identifier: Apache-2.0
-->

# basil-keystore-backend

Optional **materialize-to-use** key-store support for [Basil](https://github.com/openbasil/basil). Basil prefers in-place backends
(transit engines, cloud KMS) where a private key is never released. When you do not have one, this
crate lets Basil be backed by a key/value store instead: secret bytes come out of storage into a
[`Zeroizing`] owner, local crypto in `basil-core` uses the key for exactly one operation, and the
material is wiped.

That is a weaker custody story than in-place, and it is deliberately isolated as an optional
dependency so it can be compiled out if not needed.

## Stores

Both providers implement the crate's unified byte-oriented `SecretStore` interface (`store`
module).

- **`db-keystore`** (feature `db-keystore`): Basil's built-in encrypted keystore, an encrypted
  SQLite file (turso) accessed through the `keyring-core` credential-store interface. This is
  what the repository's self-contained example uses; it needs no external service.
- **1Password** (feature `onepassword`): secrets stored as Secure Note items through the `op`
  CLI, addressed by a `secretspec`-style item title. 1Password items are string-valued, so this
  backend is **string-only**: writing non-UTF-8 bytes fails closed with `StoreError::NonUtf8Value`.
  That is a limitation of the 1Password backend, not of `SecretStore`. Ported from
  `cachix/secretspec` (Apache-2.0) and adapted to Basil's byte interface.

## Guarantees

- Secret values are returned in [`Zeroizing`] owners; nothing in this crate logs, clones into
  plain `Vec`s, or holds material past the operation.
- Errors are reduced to stable, leak-safe summaries before they leave the crate: no secret bytes
  ride in any error.
- The db-keystore open path runs under panic containment: a database-layer panic (for example a
  turso panic on a database/DEK mismatch) is converted into a fail-closed `StoreError` carrying a
  stable summary — the untrusted panic payload is discarded, and the broker never unwinds.
- The crate holds storage adapters only. Policy, attestation, and auditing stay in `basil-core`;
  a store cannot be reached except through the broker's decision path.

## Rekey boundary (`rekey` module, feature `db-keystore`, Linux)

The `rekey` module is the adapter boundary for rotating the db-keystore DEK
offline, built on db-keystore's descriptor-relative `rekey_at`/`verify_at`
(the path-based `DbKeyStore::rekey` is forbidden in basil code). It provides:

- **Zeroizing DEK pass-through**: DEKs travel as `SensitiveDek` (a
  `Zeroizing` owner); `rekey_to_staging` consumes the old-key owner and
  drops it before returning, so no old-key-bearing state survives staging.
- **Verified staging**: the candidate is written into a fresh private `0700`
  staging directory, verified record-exact by `rekey_at`, then re-verified
  against the live source with `verify_at` before any marker exists.
- **Intent-marker fence**: Basil writes and syncs the complete marker through
  an anonymous `O_TMPFILE`, then atomically links that exact open inode
  through Linux `/proc/self/fd` at `<db>.rekey-intent` with mode `0600`. A
  write or marker-sync failure leaves no visible partial fence; a
  directory-sync failure leaves a complete marker that recovery can parse.
  The version-2 marker records the candidate and pre-rekey database ciphertext
  BLAKE3 hashes, authenticated bundle ID, catalog backend ID, exact pre/post
  bundle BLAKE3 hashes, checked epoch pair, and verified copy count. Recovery
  requires an exact authenticated bundle-state match and reads the marker back
  through a validated descriptor; epoch equality alone grants no authority.
  While the marker of an interrupted rekey exists (and no rekey holds the
  lock), `SecretStore::open` refuses with the typed
  `StoreError::RekeyInProgress`, naming the marker and the recovery command
  (`basil keystore rekey --resume`) verbatim. The marker is a fence, not the
  commit point — the bundle reseal/epoch advance (owned by `basil-core`) is.
- **Advisory lock**: `SecretStore::open` holds `<db>.rekey-lock` shared for
  the store's lifetime; a rekey run holds it exclusive (`RekeyLock`), and
  every destructive primitive requires that witness value. While a rekey
  holds the lock, `SecretStore::open` refuses with the typed
  `StoreError::RekeyRunning`, naming the lock file and telling the operator
  to wait for the running rekey to finish (never `--resume`). The lock is
  checked before the marker, so a live rekey that has already written its
  marker still reports `RekeyRunning`. The database
  directory must remain owner-only and same-EUID processes must honor the
  advisory lock: Linux cannot atomically unlink a name only if it still names
  a previously checked inode, and an uncooperative same-EUID process can
  already rewrite the database and recovery files directly.
- **Crash recovery primitives**: pre-epoch `roll_back` (verifies the live
  database against the recorded hash first; needs no DEK) and post-epoch
  `roll_forward` (hash-checked swap resume, or swap-completed detection).
  Cleanup syncs and removes staging before revalidating and removing the
  marker fence last.
- **Typed, fail-closed errors** (`KeystoreRekeyError`): wrong-DEK by side,
  verification, unsafe-destination, marker/staging/lock states, and
  contained database-layer panics whose payload is withheld from `Display`
  and `Debug` (audit sink only via `AuditPayload`).

`basil keystore rekey` composes this boundary with the real sealed-bundle
writer. A fresh run requires an owner-only raw 32-byte replacement DEK file;
explicit `--resume` accepts no DEK and selects rollback or roll-forward from the
marker-bound authenticated bundle. The command acquires the database lock
before the bundle writer lock and holds both through marker-last cleanup.

## Operating rekey/recover (runbook)

This runbook is for operators who rotate the db-keystore DEK with
`basil keystore rekey`. It also covers recovering an interrupted run with
`basil keystore rekey --resume`. The command runs offline, so stop the agent
first: while the agent holds the store's shared lock, the command refuses with
"keystore is in use (advisory lock `<db>.rekey-lock` is held); stop the agent
first". An agent started while the command is running refuses with "keystore
rekey is running ... wait for `basil keystore rekey` to finish, then retry";
wait, do not run `--resume` and do not remove the lock file.

### 1. Before the run: prepare the replacement DEK on tmpfs

The replacement DEK file is the plaintext key of the rekeyed database. Basil
does not delete operator-owned key files, so the file outlives the run.

- Create the file on a memory-backed tmpfs and not on a disk filesystem. On a
  journaling filesystem or an SSD, deleting a file does not reliably erase its
  blocks. Use a per-user runtime directory such as `/run/user/$UID` or a
  dedicated tmpfs mount. tmpfs pages can be written to swap: use encrypted swap,
  or no swap, on the host.
- The command accepts only a regular file (it does not follow symlinks), owned
  by the user who runs the command, with no group or world access bits (mode
  `0600` or stricter), holding exactly 32 raw bytes. For example:

  ```bash
  umask 077
  head -c 32 /dev/urandom > /run/user/$UID/keystore-new.dek
  ```

- Keep the pre-rekey sealed bundle backup and any old DEK copy until the run
  prints its completion message (or `--resume` reports `resumed_swap` or
  `swap_already_complete`, section 3). Destroy them only after that.

Run the rotation:

```bash
basil keystore rekey --config agent.toml --backend <backend-id> \
  --new-dek-file /run/user/$UID/keystore-new.dek --open <METHOD>
```

On success the command prints:

```text
rekeyed backend `<backend-id>`: verified and copied <N> records; bundle epoch <pre> -> <post>
destroy any pre-rekey sealed-bundle backups and operator-held old DEK copies; Basil does not delete the replacement DEK file
```

### 2. After the run: backup hygiene is the erasure

The old database and its `-wal`/`-tshm` sidecars are unlinked, not overwritten.
Their residual ciphertext stays confidential only because the retired DEK
exists nowhere: once the bundle epoch advances, the new bundle holds only the
new DEK. Any surviving copy of the old DEK makes the residual ciphertext
readable again. That includes a pre-rekey sealed-bundle backup, an old DEK
file, and a backup or snapshot of either.

- **Destroy every pre-rekey sealed-bundle backup and every old DEK copy** as
  soon as the completion message is printed. A restored pre-rekey bundle backup
  resurrects the old DEK.
- **Do not rely on the epoch sidecar** (`<bundle>.epoch`, checked by
  `verify_epoch_sidecar`). It refuses a bundle older than the last epoch it saw,
  but it only catches accidental rollback, such as a restored backup or a
  partial deploy. It is **not a security boundary against a local writer**:
  anyone who can replace the bundle can usually delete the sidecar too, and a
  missing sidecar is re-initialized rather than refused.
- Remove the replacement DEK file from tmpfs once the new DEK is sealed in the
  bundle and you no longer need a separate copy. If you keep a copy as a
  recovery escrow, treat it as the live key.

### 3. The single-readable-copy window

A run commits by resealing the bundle, which advances its epoch. It then
renames the staged candidate over the live database. Between those two steps,
the bundle holds only the new DEK, and the live database is still encrypted
with the old DEK. The staged candidate `.rekey-staging/candidate.db` is then
the **only copy readable with the bundle's DEK**. The intent marker
`<db>.rekey-intent` fences this window. While the marker exists, the agent
refuses to open the store and names the recovery command.

- **Never delete, move or edit `.rekey-staging` or `<db>.rekey-intent` while
  the marker exists.** Losing the candidate in this window loses the keystore,
  unless the pre-rekey bundle backup and old DEK still exist. That is why
  section 1 keeps them until completion.
- To recover from a crash, a kill or a failed run, run the resume command with
  the same configuration, backend and unlock methods, and without a DEK file:

  ```bash
  basil keystore rekey --config agent.toml --backend <backend-id> --resume --open <METHOD>
  ```

  `--resume` never reads a DEK file. It authenticates the bundle and compares it
  with the marker. A crash before the bundle commit is rolled back: the old DEK
  stays in force, and you can rerun the fresh rotation. A crash after the commit
  is rolled forward, by finishing the hash-checked rename or by detecting that
  the rename already happened. The command prints:

  ```text
  recovered backend `<backend-id>` at authenticated bundle epoch <E>: <outcome>
  ```

  The outcome is `rolled_back`, `resumed_swap` or `swap_already_complete`.
  After `resumed_swap` or `swap_already_complete`, apply section 2. After
  `rolled_back`, the unlinked candidate is a full copy of the keystore
  encrypted with the replacement DEK, and that DEK file can still read its
  residual blocks. Delete that first replacement DEK file unless you rerun
  with it; a DEK you rerun with becomes the live key (section 4, step 3).
- A hash mismatch or an "unrecoverable … manual intervention required" error
  means that the files are not in a state the protocol produces. The command
  deletes nothing. Keep everything as it is and restore from a consistent
  bundle-and-database pair.

### 4. Stale staging directory

A run killed after it created `.rekey-staging` but before it wrote the intent
marker leaves a staging directory with no marker. A later fresh run refuses
with:

```text
stale rekey staging directory `.rekey-staging` exists without an intent marker: inspect its contents, then remove it manually before rerunning `basil keystore rekey`
```

Basil never deletes the directory itself. To fix it:

1. Confirm that `<db>.rekey-intent` does **not** exist. If it exists, do not
   remove anything: run `--resume` (section 3).
2. Inspect `.rekey-staging`. It should hold at most `candidate.db` and its
   `-wal`/`-tshm` sidecars. These files are an uncommitted copy of the keystore
   encrypted with the replacement DEK: the bundle was never resealed, so the
   live database and the old DEK are still in force. Anything else in the
   directory points to tampering. Investigate before you go on.
3. Remove the directory, for example with `rm -r -- <db-dir>/.rekey-staging`.
   Rerun the fresh rotation. If the replacement DEK file from the killed run
   still exists, it can read that removed candidate: delete it unless you
   rerun with it; a DEK you rerun with becomes the live key.

## Using it

Enable through `basil-core`/`basil-bin` features of the same names (`db-keystore`,
`onepassword`); both are on by default in the shipped binary. Depend on this crate directly only
if you are implementing another store for Basil.
