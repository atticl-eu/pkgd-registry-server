---
title: CLI Overview
---

# CLI Reference Overview

```text
Usage: pkgd [OPTIONS] <COMMAND>
```

## Global Options

| Option | Default | Description |
| :--- | :--- | :--- |
| `--root <ROOT>` | `$HOME/.local` | Target root directory for installation, updates, and removal. Passing `--root /` modifies the system root and requires `sudo`. |
| `-h`, `--help` | — | Print help information for `pkgd` or any subcommand. |
| `-V`, `--version` | — | Print the installed `pkgd` CLI version. |

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PKGD_REGISTRY_URL` | `https://pkgd.cc` | Base URL of the `pkgd` registry server. |
| `PKGD_API_KEY` | — | API token used for authentication instead of reading the saved credentials file. |

## File & Directory Paths

| Path | Purpose |
| :--- | :--- |
| `~/.config/pkgd/credentials` | Saved registry authentication token created by `pkgd login`. (Falls back to `~/.pkgd/credentials` if XDG config is unavailable.) |
| `~/.config/pkgd/id_ed25519` | Local Ed25519 private signing key created by `pkgd keygen`. |
| `~/.config/pkgd/id_ed25519.pub` | Local Ed25519 public verification key created by `pkgd keygen`. |
| `$HOME/.local/share/pkgd/installed` | Local installed-package database when using the default `--root`. |
| `/var/lib/pkgd/installed` | System-wide installed-package database when using `--root /`. |

## Command Groups

- **[Package Management](package-management)**: `install`, `update`, `remove`, `list`, `autoremove`
- **[Discovery](discovery)**: `search`, `info`
- **[Publishing & Lifecycle](publishing-and-lifecycle)**: `publish`, `yank`, `unyank`, `deprecate`, `undeprecate`, `transfer`
- **[Release Channels](channels)**: `channel`
- **[Organizations](organizations)**: `org`
- **[Webhooks](webhooks)**: `webhook`
- **[Account & Signing](account-and-signing)**: `login`, `logout`, `whoami`, `keygen`
