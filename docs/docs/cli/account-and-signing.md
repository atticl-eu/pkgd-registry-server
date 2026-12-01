---
title: Account & Signing
---

# Account & Signing Commands

## `pkgd login`

Authenticate with the `pkgd` registry interactively (username/password) or non-interactively with an API token.

```bash
pkgd login [--token <TOKEN>]
```

### Options

| Option | Description |
| :--- | :--- |
| `--token <TOKEN>` | Authenticate directly using an API or CI/CD token without prompting. |

### Behavior

- Must **not** be run with `sudo`.
- Saves the token to `~/.config/pkgd/credentials` (or `~/.pkgd/credentials` fallback).
- Targets `PKGD_REGISTRY_URL` (default: `https://pkgd.cc`).

### Examples

```bash
pkgd login
pkgd login --token "$PKGD_TOKEN"
```

---

## `pkgd logout`

Clear saved local credentials from `~/.config/pkgd/credentials`.

```bash
pkgd logout
```

:::note
Must **not** be run with `sudo`.
:::

---

## `pkgd whoami`

Display the currently authenticated user (or organization token identity), role, and badges.

```bash
pkgd whoami
```

:::note
Must **not** be run with `sudo`. Works with both saved credentials and the `PKGD_API_KEY` environment variable.
:::

---

## `pkgd keygen`

Generate a 32-byte Ed25519 keypair for signing published packages.

```bash
pkgd keygen
```

### Behavior

- Must **not** be run with `sudo`.
- Writes `id_ed25519` (private key) and `id_ed25519.pub` (public key) to `~/.config/pkgd/`.
- Prints the public key so you can register it in your registry profile settings.
