---
title: Release Channels
---

# Release Channels

Release channels let maintainers distribute multiple tracks of a package (such as `stable`, `beta`, or `canary`), control who can access pre-release builds, and gradually roll out updates.

## Channel Settings

Each channel has three main settings:

| Setting | Values | Description |
| :--- | :--- | :--- |
| `--visibility` | `public`, `private` | Whether the channel is visible to everyone or restricted. |
| `--enrollment` | `open`, `request_required`, `invite_only` | How users join the channel. |
| `--rollout` | `0` – `100` | Percentage of eligible users receiving the channel's target version. |

## Typical Workflow

### 1. Create a Beta Channel

```bash
pkgd channel create @acme/my-tool beta \
  --visibility public \
  --enrollment request_required \
  --rollout 100
```

### 2. Publish to the Channel

```bash
pkgd publish ./my-tool --channel beta
```

### 3. Manage Beta Tester Access

Users can request access to a gated channel:

```bash
pkgd channel request @acme/my-tool beta --note "Testing on Arch Linux"
```

Maintainers review and manage requests:

```bash
pkgd channel requests @acme/my-tool beta
pkgd channel approve @acme/my-tool beta alice
pkgd channel deny @acme/my-tool beta bob
pkgd channel revoke @acme/my-tool beta charlie
```

### 4. Promote to Stable with a Staged Rollout

Promote the version currently on `beta` to `stable` with a 25% rollout:

```bash
pkgd channel promote @acme/my-tool beta stable --rollout 25
```

When ready for 100% of users, update the channel config:

```bash
pkgd channel config @acme/my-tool stable --rollout 100
```
