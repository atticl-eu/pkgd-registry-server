---
title: CI/CD & Organizations
---

# CI/CD & Organizations

Organizations allow teams to own `@org/pkg` packages collaboratively and publish automated releases using scoped CI/CD tokens.

## Organization Roles

| Role | Capabilities |
| :--- | :--- |
| `owner` | Full control over org settings, members, tokens, webhooks, and packages. |
| `admin` | Manage members, tokens, webhooks, and publish/manage org packages. |
| `maintainer` | Publish, yank, deprecate, and manage channels for org packages. |
| `member` | Read-only membership in the organization. |

## Creating a CI/CD Token

An `owner` or `admin` can generate a scoped organization token from the CLI:

```bash
pkgd org create-token acme \
  --name-label "GitHub Actions" \
  --scopes publish \
  --expires-in-days 90
```

Make sure the package is owned by the organization (either published as `@acme/my-tool` or transferred using `pkgd transfer @alice/my-tool acme`) and the token includes the `publish` scope.

## GitHub Actions Example

Store the generated token as a repository secret (e.g. `PKGD_TOKEN`) and authenticate using `PKGD_API_KEY` or `pkgd login --token`:

```yaml
name: Publish to pkgd.cc

on:
  release:
    types: [published]

jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install pkgd
        run: |
          curl -fsSL https://pkgd.cc/install.sh | bash
          echo "$HOME/.local/bin" >> $GITHUB_PATH

      - name: Publish package
        env:
          PKGD_API_KEY: ${{ secrets.PKGD_TOKEN }}
        run: |
          pkgd whoami
          pkgd publish ./dist --channel stable
```

:::tip
Setting `PKGD_API_KEY` in the environment authenticates `pkgd` directly without writing a credentials file to disk. Alternatively, you can run `pkgd login --token "$PKGD_TOKEN"`.
:::

## Webhooks

Notify Discord or an HTTP endpoint whenever a package or organization event occurs (`publish`, `yank`, `transfer`, `deprecate`):

```bash
pkgd webhook add @acme https://discord.com/api/webhooks/... \
  --events publish,yank,deprecate
```
