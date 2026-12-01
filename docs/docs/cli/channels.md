---
title: Release Channels
---

# `pkgd channel`

Manage release channels, staged rollouts, and gated beta tester access for a package.

## `pkgd channel list`

List all visible channels for a package.

```bash
pkgd channel list <PKG>
```

---

## `pkgd channel create`

Create a new release channel for a package.

```bash
pkgd channel create <PKG> <CHANNEL> \
  --visibility <VISIBILITY> \
  --enrollment <ENROLLMENT> \
  [--rollout <ROLLOUT>]
```

### Arguments & Options

| Name | Default | Description |
| :--- | :--- | :--- |
| `<PKG>` | Required | Package name. |
| `<CHANNEL>` | Required | New channel name (e.g. `beta`, `canary`). |
| `--visibility <VISIBILITY>` | Required | `public` or `private`. |
| `--enrollment <ENROLLMENT>` | Required | `open`, `request_required` (or `request-required`), or `invite_only` (or `invite-only`). |
| `--rollout <ROLLOUT>` | `100` | Rollout percentage (`0`–`100`). |

### Example

```bash
pkgd channel create @acme/my-tool beta \
  --visibility public \
  --enrollment request_required \
  --rollout 50
```

---

## `pkgd channel config`

Update the configuration of an existing release channel.

```bash
pkgd channel config <PKG> <CHANNEL> \
  [--visibility <VISIBILITY>] \
  [--enrollment <ENROLLMENT>] \
  [--rollout <ROLLOUT>]
```

### Example

```bash
pkgd channel config @acme/my-tool beta --rollout 100
```

---

## `pkgd channel request`

Request access to a gated (`request_required`) beta channel.

```bash
pkgd channel request <PKG> <CHANNEL> [--note <NOTE>]
```

### Example

```bash
pkgd channel request @acme/my-tool beta --note "Testing on Ubuntu 24.04"
```

---

## `pkgd channel requests`

List tester requests and memberships for a channel.

```bash
pkgd channel requests <PKG> <CHANNEL>
```

---

## `pkgd channel approve`

Approve a user's request for channel access.

```bash
pkgd channel approve <PKG> <CHANNEL> <USERNAME>
```

---

## `pkgd channel deny`

Deny a user's channel access request.

```bash
pkgd channel deny <PKG> <CHANNEL> <USERNAME>
```

---

## `pkgd channel revoke`

Revoke a user's existing channel access.

```bash
pkgd channel revoke <PKG> <CHANNEL> <USERNAME>
```

---

## `pkgd channel promote`

Promote the target version from one channel to another, optionally with a staged rollout percentage.

```bash
pkgd channel promote <PKG> <FROM_CHANNEL> <TO_CHANNEL> [--rollout <ROLLOUT>]
```

### Example

```bash
pkgd channel promote @acme/my-tool beta stable --rollout 25
```
