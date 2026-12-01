---
id: intro
title: Introduction
slug: /
---

# pkgd

**pkgd** is a fast, signed Linux package manager and registry ecosystem written in Rust.

It pairs a lightweight CLI client (`pkgd`) with the [pkgd.cc](https://pkgd.cc) registry server—supporting cryptographic Ed25519 package signing, staged release channels, organizations, scoped CI/CD tokens, and webhooks.

## Key Features

- **User-local & system-wide installs**: Installs to `$HOME/.local` by default without `sudo`, or system-wide to `/` with `--root /` and `sudo`.
- **Cryptographic signing**: Sign packages locally with an Ed25519 keypair (`pkgd keygen`) and verify signatures automatically on install.
- **Scoped namespaces**: Publish under personal (`@username/pkg`), organization (`@org/pkg`), or global (`pkg`) namespaces.
- **Release channels & staged rollouts**: Ship `stable`, `beta`, or custom channels with `public`/`private` visibility, `open`/`request_required`/`invite_only` enrollment, and percentage rollouts (`0–100%`).
- **Organizations & CI/CD tokens**: Manage teams with role-based permissions (`owner`, `admin`, `maintainer`, `member`) and generate scoped org tokens for automated publishing.
- **Webhooks**: Receive Discord or signed HTTP JSON notifications on `publish`, `yank`, `transfer`, and `deprecate` events.

## Quick Install

```bash
curl -fsSL https://pkgd.cc/install.sh | bash
```

Verify the installation:

```bash
pkgd -V
```

## Where to Go Next

- **[Installation](getting-started/installation)** — Install via script or build from source.
- **[Quickstart](getting-started/quickstart)** — Install a package, create a `manifest.json`, and publish your first release.
- **[CLI Reference](cli/overview)** — Complete reference for every `pkgd` command, subcommand, flag, and environment variable.
