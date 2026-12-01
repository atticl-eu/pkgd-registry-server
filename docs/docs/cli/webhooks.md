---
title: Webhooks
---

# `pkgd webhook`

Manage Discord and HTTP JSON webhooks for a package (e.g. `@acme/my-tool`) or an organization (`@acme`).

## `pkgd webhook list`

List configured webhooks for a package or `@org`.

```bash
pkgd webhook list <TARGET>
```

### Examples

```bash
pkgd webhook list @acme/my-tool
pkgd webhook list @acme
```

---

## `pkgd webhook add`

Add a webhook URL (supports Discord webhooks and generic HTTP JSON endpoints).

```bash
pkgd webhook add <TARGET> <URL> [--events <EVENTS>] [--secret <SECRET>]
```

### Arguments & Options

| Name | Default | Description |
| :--- | :--- | :--- |
| `<TARGET>` | Required | Package name (`@acme/my-tool`) or organization (`@acme`). |
| `<URL>` | Required | Destination webhook URL. |
| `--events <EVENTS>` | `publish,yank,transfer,deprecate` | Comma-separated list of subscribed events. |
| `--secret <SECRET>` | — | Optional signing secret for verifying HTTP JSON webhook payloads. |

### Examples

```bash
pkgd webhook add @acme/my-tool https://discord.com/api/webhooks/...
pkgd webhook add @acme https://example.com/hooks/pkgd \
  --events publish,yank \
  --secret my-webhook-secret
```

---

## `pkgd webhook remove`

Remove a configured webhook by its numeric ID.

```bash
pkgd webhook remove <TARGET> <ID>
```

### Example

```bash
pkgd webhook remove @acme/my-tool 42
```
