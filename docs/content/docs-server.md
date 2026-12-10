---
title: Running the Docs Server
---

Documentation lives in `docs/` (Docusaurus 3) with strict link checking (`onBrokenLinks: 'throw'`, `onBrokenAnchors: 'throw'`, `onBrokenMarkdownLinks: 'throw'`). Every `just check` and `nix flake check` builds the site hermetically.

## Commands

### Static Production Server (Hermetic via Nix)

Builds the static Docusaurus bundle via Nix and serves it on **`127.0.0.1:3000`**:

```bash
just docs-serve
```

Override the port with `PORT=3001 just docs-serve`. Press **`Ctrl-C`** to stop the server.

### Live-Reload Development Server

Runs `docusaurus start --host 127.0.0.1 --port 3000` for live editing:

```bash
just docs-dev
```

Press **`Ctrl-C`** to stop the live-reload server.

## Reaching the Server from a Laptop

Both commands bind strictly to **`127.0.0.1`** (port **`3000`** by default) and never expose public interfaces. To view the docs from a laptop when running on a remote GCE VM, forward port `3000` over SSH:

```bash
gcloud compute ssh <vm> -- -L 3000:localhost:3000
```

Then open **<http://localhost:3000>** in your browser. Close the SSH tunnel or press **`Ctrl-C`** in the server terminal to stop it.
