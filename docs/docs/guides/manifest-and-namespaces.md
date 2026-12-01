---
title: Manifest & Namespaces
---

# Manifest & Namespaces

## Package Namespaces

Packages in `pkgd` use scoped names of the form `@namespace/name` (or an unscoped `name` for `@global` packages):

| Format | Scope | Who Can Publish |
| :--- | :--- | :--- |
| `@username/pkg` | Personal | Only the user `username`. |
| `@org/pkg` | Organization | Org members with `owner`, `admin`, or `maintainer` role, or an org token with `publish` scope. |
| `pkg` | Global (`@global`) | Restricted to `verified` or `staff` accounts. |

### Pinning a Specific Version

When installing a package from the registry, you can pin a version using `@version`:

```bash
pkgd install @acme/my-tool@1.2.0
```

## `manifest.json` Schema

Every package directory passed to `pkgd publish` must contain a `manifest.json` at its root.

```json
{
  "name": "@acme/my-tool",
  "version": "1.0.0",
  "description": "A helpful CLI tool",
  "author": "alice",
  "dependencies": ["@acme/libfoo"]
}
```

### Fields

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `name` | `string` | Yes | Package identifier (e.g. `@alice/my-tool`, `@acme/my-tool`, or `my-tool`). |
| `version` | `string` | Yes | Semantic version string (e.g. `1.0.0`). |
| `description` | `string` | Yes | Short summary of the package shown in `search`, `info`, and on the web UI. |
| `author` | `string` | Yes | Author username. |
| `dependencies` | `string[]` | No | List of package dependencies installed automatically before this package. |

:::note
Fields such as `checksum`, `signature`, `targets`, `is_deprecated`, and `deprecation_message` are populated or managed by the CLI and registry during publishing and lifecycle operations.
:::

## Package Archive Layout

When you run `pkgd publish <SOURCE_DIR>`, `pkgd` packages all files in `<SOURCE_DIR>` into a `.tar.gz` archive tagged with your host target triple (for example `x86_64-linux-gnu` or `x86_64-linux-musl`).

Files inside `<SOURCE_DIR>` are extracted relative to the target `--root` (default `$HOME/.local`):

- `<SOURCE_DIR>/bin/my-tool` → `$HOME/.local/bin/my-tool`
- `<SOURCE_DIR>/share/man/man1/my-tool.1` → `$HOME/.local/share/man/man1/my-tool.1`
