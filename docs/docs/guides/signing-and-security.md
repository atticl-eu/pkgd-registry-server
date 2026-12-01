---
title: Signing & Security
---

# Signing & Security

`pkgd` supports cryptographic **Ed25519** signatures and SHA-256 checksums to verify package integrity and authorship.

## Generating a Keypair

Run:

```bash
pkgd keygen
```

This creates a 32-byte Ed25519 keypair in your `pkgd` config directory (`~/.config/pkgd/` by default):

- `id_ed25519` — Hex-encoded private signing key (keep secret).
- `id_ed25519.pub` — Hex-encoded public verification key.

## Registering Your Public Key

After running `pkgd keygen`, copy the printed public key and add it to your account in **Profile Settings → Public Keys** on [pkgd.cc](https://pkgd.cc).

When you run `pkgd publish`, the CLI automatically signs the `.tar.gz` archive using `id_ed25519` and uploads the signature alongside the package.

:::warning
If no `id_ed25519` key is found locally, `pkgd publish` prints a warning and publishes the package **unsigned**.
:::

## Verification on Install

When `pkgd install` or `pkgd update` downloads a package from the registry:

1. It computes the SHA-256 checksum of the downloaded archive and checks it against the manifest's checksum.
2. If the package includes a signature, it fetches the author's registered public keys from `/api/authors/{author}/keys` and verifies the Ed25519 signature.
3. Extraction sanitizes archive entry paths to prevent path traversal outside the target `--root`.

## Local Database Locking

Package state operations (`install`, `update`, `remove`, `autoremove`) acquire an exclusive `flock` on `.pkgd.lock` inside the local package database directory so concurrent `pkgd` processes cannot corrupt installed state.
