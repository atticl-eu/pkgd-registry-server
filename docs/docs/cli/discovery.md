---
title: Discovery
---

# Discovery Commands

## `pkgd search`

Search packages in the registry by name or description.

```bash
pkgd search <QUERY>
```

### Arguments

| Name | Description |
| :--- | :--- |
| `<QUERY>` | Search query string. |

### Examples

```bash
pkgd search cli
pkgd search @acme
```

---

## `pkgd info`

Show detailed metadata for a package, including description, author, dependencies, release channels, and yanked versions.

```bash
pkgd info <PKG> [--channel <CHANNEL>]
```

### Arguments & Options

| Name | Default | Description |
| :--- | :--- | :--- |
| `<PKG>` | Required | Package identifier (e.g. `@acme/my-tool`). |
| `--channel <CHANNEL>` | — | Inspect metadata for a specific release channel. |

### Examples

```bash
pkgd info @pkgd/pkgd
pkgd info @acme/my-tool --channel beta
```
