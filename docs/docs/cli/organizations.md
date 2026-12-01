---
title: Organizations
---

# `pkgd org`

Manage organizations, team members, and scoped CI/CD tokens.

## `pkgd org list`

List all organizations you belong to.

```bash
pkgd org list
```

---

## `pkgd org view`

View organization details, members, and owned packages.

```bash
pkgd org view <NAME>
```

---

## `pkgd org create`

Create a new organization.

```bash
pkgd org create <NAME> [--display-name <DISPLAY_NAME>] [--bio <BIO>]
```

### Example

```bash
pkgd org create acme \
  --display-name "Acme Corp" \
  --bio "Open source Linux tooling"
```

---

## `pkgd org members`

List members and their roles in an organization.

```bash
pkgd org members <NAME>
```

---

## `pkgd org add-member`

Add a user to an organization or update their role.

```bash
pkgd org add-member <NAME> <USERNAME> [--role <ROLE>]
```

| Option | Default | Description |
| :--- | :--- | :--- |
| `--role <ROLE>` | `member` | Organization role (`owner`, `admin`, `maintainer`, `member`). |

### Example

```bash
pkgd org add-member acme bob --role maintainer
```

---

## `pkgd org remove-member`

Remove a member from an organization.

```bash
pkgd org remove-member <NAME> <USERNAME>
```

---

## `pkgd org create-token`

Create an organization CI/CD token.

```bash
pkgd org create-token <NAME> \
  [--name-label <NAME_LABEL>] \
  [--scopes <SCOPES>] \
  [--expires-in-days <EXPIRES_IN_DAYS>]
```

### Options

| Option | Default | Description |
| :--- | :--- | :--- |
| `--name-label <NAME_LABEL>` | `"CI Token"` | Human-readable label for the token. |
| `--scopes <SCOPES>` | `publish` | Comma-separated list of token scopes. |
| `--expires-in-days <EXPIRES_IN_DAYS>` | — | Optional token expiration in days. |

### Example

```bash
pkgd org create-token acme \
  --name-label "GitHub Release" \
  --scopes publish \
  --expires-in-days 90
```

---

## `pkgd org tokens`

List active CI/CD tokens for an organization.

```bash
pkgd org tokens <NAME>
```

---

## `pkgd org revoke-token`

Revoke an organization CI/CD token by ID.

```bash
pkgd org revoke-token <NAME> <TOKEN_ID>
```
