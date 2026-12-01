---
title: Package Management
---

# Package Management Commands

## `pkgd install`

Install a package from the registry or from a local `.tar.gz` archive.

```bash
pkgd install <PACKAGE_PATH> [--channel <CHANNEL>]
```

### Arguments & Options

| Name | Default | Description |
| :--- | :--- | :--- |
| `<PACKAGE_PATH>` | Required | Package identifier (e.g. `@acme/tool` or `@acme/tool@1.2.0`) or path to an existing local `.tar.gz` archive. |
| `--channel <CHANNEL>` | `stable` | Release channel to install from when fetching from the registry. |

### Behavior

- Acquires an exclusive lock on the package database before installing.
- Automatically resolves and installs package dependencies.
- Verifies SHA-256 checksums and Ed25519 signatures (when signed).
- Installing with `--root /` requires `sudo` privileges.

### Examples

```bash
pkgd install @pkgd/pkgd
pkgd install @acme/my-tool@1.2.0
pkgd install @acme/my-tool --channel beta
pkgd install ./my-tool-1.0.0-x86_64-linux-gnu.tar.gz
sudo pkgd --root / install @acme/my-tool
```

---

## `pkgd update`

Update one or all installed packages to the latest version available on their channel.

```bash
pkgd update [PACKAGE_NAME] [--channel <CHANNEL>]
```

### Arguments & Options

| Name | Default | Description |
| :--- | :--- | :--- |
| `[PACKAGE_NAME]` | All installed | Optional package name to update. If omitted, checks all installed packages. |
| `--channel <CHANNEL>` | Current channel | Override or switch the release channel for the update. |

### Examples

```bash
pkgd update
pkgd update @acme/my-tool
pkgd update @acme/my-tool --channel beta
```

---

## `pkgd remove`

Uninstall a locally installed package and remove its tracked files.

```bash
pkgd remove <PACKAGE_NAME>
```

### Arguments

| Name | Description |
| :--- | :--- |
| `<PACKAGE_NAME>` | Name of the installed package to uninstall. |

### Examples

```bash
pkgd remove @acme/my-tool
sudo pkgd --root / remove @acme/my-tool
```

---

## `pkgd list`

List all locally installed packages in the target `--root`.

```bash
pkgd list
```

### Examples

```bash
pkgd list
pkgd --root / list
```

---

## `pkgd autoremove`

Remove orphaned packages that were installed automatically as dependencies and are no longer required by any remaining installed package.

```bash
pkgd autoremove
```

### Examples

```bash
pkgd autoremove
sudo pkgd --root / autoremove
```
