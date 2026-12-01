---
title: Quickstart
---

# Quickstart

This guide walks through installing packages from `pkgd.cc`, authenticating your account, and publishing your own signed package.

## 1. Search and Install a Package

Search the registry:

```bash
pkgd search hello
```

Inspect a package's metadata, dependencies, and release channels:

```bash
pkgd info @pkgd/pkgd
```

Install a package into `$HOME/.local`:

```bash
pkgd install @pkgd/pkgd
```

List installed packages:

```bash
pkgd list
```

## 2. Authenticate with the Registry

Register an account at [pkgd.cc/register](https://pkgd.cc/register), then log in from the CLI:

```bash
pkgd login
```

You can also authenticate non-interactively with an API token:

```bash
pkgd login --token <YOUR_TOKEN>
```

Check your active session:

```bash
pkgd whoami
```

## 3. Generate a Signing Keypair

Create a local Ed25519 keypair for signing published packages:

```bash
pkgd keygen
```

This writes `id_ed25519` (private) and `id_ed25519.pub` (public) into `~/.config/pkgd/`. Add the printed public key to your profile on `pkgd.cc` so users can cryptographically verify your packages on install.

## 4. Create a Package Directory

Every package directory passed to `pkgd publish` must contain a `manifest.json` file alongside the files to install (for example, `bin/my-tool`).

```text
my-tool/
├── bin/
│   └── my-tool
└── manifest.json
```

Example `manifest.json`:

```json
{
  "name": "@alice/my-tool",
  "version": "1.0.0",
  "description": "A fast CLI utility",
  "author": "alice",
  "dependencies": []
}
```

## 5. Publish to the Registry

Publish the directory to the default `stable` channel:

```bash
pkgd publish ./my-tool
```

Or publish to a pre-release channel such as `beta`:

```bash
pkgd publish ./my-tool --channel beta
```
