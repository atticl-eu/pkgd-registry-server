---
title: Installation
---

# Installation

`pkgd` currently supports **Linux (`x86_64`)** on both `glibc` and `musl` systems.

## Install Script (Recommended)

Run the official install script from `pkgd.cc`:

```bash
curl -fsSL https://pkgd.cc/install.sh | bash
```

The script:
1. Detects your architecture (`x86_64`) and C library (`glibc` or `musl`).
2. Fetches the latest release binary from GitHub Releases.
3. Installs `pkgd` to `$HOME/.local/bin/pkgd`.

### Add `~/.local/bin` to `PATH`

If `pkgd` is not found after installation, add `$HOME/.local/bin` to your shell profile:

```bash
# Bash (~/.bashrc) or Zsh (~/.zshrc)
export PATH="$HOME/.local/bin:$PATH"
```

Reload your shell or run `source ~/.bashrc` (or `source ~/.zshrc`), then verify:

```bash
pkgd -V
```

## Build from Source

If you have Rust and Cargo installed:

```bash
git clone https://github.com/cv-rf/pkgd.git
cd pkgd/pkgd
cargo build --release
```

Copy the compiled binary into your `PATH`:

```bash
mkdir -p ~/.local/bin
cp target/release/pkgd ~/.local/bin/pkgd
```

## Self-Updating

Once `pkgd` is installed, you can also update it using `pkgd` itself:

```bash
pkgd update @pkgd/pkgd
```
