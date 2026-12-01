---
title: Publishing & Lifecycle
---

# Publishing & Lifecycle Commands

## `pkgd publish`

Package, sign, and upload a directory containing `manifest.json` to the registry.

```bash
pkgd publish <SOURCE_DIR> [--channel <CHANNEL>]
```

### Arguments & Options

| Name | Default | Description |
| :--- | :--- | :--- |
| `<SOURCE_DIR>` | Required | Path to the package directory containing `manifest.json`. |
| `--channel <CHANNEL>` | `stable` | Target release channel for the uploaded version. |

### Behavior

- Must **not** be run with `sudo`.
- Archives `<SOURCE_DIR>` into a `.tar.gz` tagged with the host target (e.g. `x86_64-linux-gnu` or `x86_64-linux-musl`).
- Signs the archive with `~/.config/pkgd/id_ed25519` if present (otherwise publishes unsigned with a warning).
- Requires authentication via `pkgd login` or `PKGD_API_KEY`.

### Examples

```bash
pkgd publish ./dist
pkgd publish ./dist --channel beta
```

---

## `pkgd yank`

Yank a published package version so it is no longer selected for new installs.

```bash
pkgd yank <PKG> <VERSION> [--reason <REASON>]
```

### Arguments & Options

| Name | Default | Description |
| :--- | :--- | :--- |
| `<PKG>` | Required | Package name (e.g. `@acme/my-tool`). |
| `<VERSION>` | Required | Exact version string to yank (e.g. `1.0.1`). |
| `--reason <REASON>` | — | Optional explanation shown to users. |

### Examples

```bash
pkgd yank @acme/my-tool 1.0.1 --reason "Critical regression in config parser"
```

---

## `pkgd unyank`

Restore a previously yanked package version.

```bash
pkgd unyank <PKG> <VERSION>
```

### Examples

```bash
pkgd unyank @acme/my-tool 1.0.1
```

---

## `pkgd deprecate`

Mark a package as deprecated with an optional notice shown to users.

```bash
pkgd deprecate <PKG> [--message <MESSAGE>]
```

### Arguments & Options

| Name | Default | Description |
| :--- | :--- | :--- |
| `<PKG>` | Required | Package name. |
| `--message <MESSAGE>` | — | Optional deprecation message (e.g. replacement package). |

### Examples

```bash
pkgd deprecate @acme/old-tool --message "Use @acme/new-tool instead"
```

---

## `pkgd undeprecate`

Remove the deprecation notice from a package.

```bash
pkgd undeprecate <PKG>
```

### Examples

```bash
pkgd undeprecate @acme/old-tool
```

---

## `pkgd transfer`

Transfer ownership of a package to an organization.

```bash
pkgd transfer <PKG> <TARGET_ORG>
```

### Arguments

| Name | Description |
| :--- | :--- |
| `<PKG>` | Package name to transfer (e.g. `@alice/my-tool`). |
| `<TARGET_ORG>` | Target organization name (e.g. `acme`). |

### Examples

```bash
pkgd transfer @alice/my-tool acme
```
