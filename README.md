> [!NOTE]
> **Founders Edition (Legacy) — Superseded by Sovereign 3**
>
> This repository is part of the original **HOMESERVER Founders Edition** stack and has been superseded by **Sovereign 3**.
>
> **Current Sovereign 3 replacements:** [Keyman](https://github.com/HOMESERVERSLTD/keyman) (encrypted credential vault) and [Caduceus](https://github.com/HOMESERVERSLTD/caduceus) (unified control plane).
> Learn more at **[arpaservers.com](https://arpaservers.com)**.

![Vault — Encrypted partition and RAM-disk key exchange](assets/hero.png)

# Vault

**Encrypted keys at rest, handed off to local scripts through a RAM disk.** Vault was the HOMESERVER Founders Edition take on a lightweight, zero-daemon secret store: two simple Linux primitives — an encrypted storage partition and a RAM-disk middleman — so scripts can fetch secrets when they need them without ever leaving plaintext keys sitting on disk or running a heavy external secret server.

## Why Vault existed

Running a full enterprise secret server on a small home box is overkill, while dropping plaintext passwords into config files defeats the point of owning your own machine.

Vault stripped the problem down to the two primitives you actually need: keep keys locked inside an encrypted partition at rest, play middleman through a RAM disk during key exchange, and wipe memory clean when the handoff is done.

## How it works

![How Vault exchanges a key: Store, Unlock, Hand off, Seal](assets/how-it-works.png)

1. **Store** — Keep sensitive keys and volumes on an encrypted storage partition.
2. **Unlock** — Open the encrypted partition only for the window of the key exchange or mount.
3. **Hand off** — Pass secrets to local scripts through an in-memory RAM disk instead of writing plaintext to disk.
4. **Seal** — Clear transient memory and lock the encrypted partition cleanly when finished.

## Part of the Sovereign 3 lineage

Vault is preserved for **Founders Edition** appliances. On **Sovereign 3**, credential custody and system orchestration moved to:

- **[Keyman](https://github.com/HOMESERVERSLTD/keyman)** — Local-only encrypted credential vault with zero cloud accounts
- **[Caduceus](https://github.com/HOMESERVERSLTD/caduceus)** — One verified control plane across web, CLI, and desktop
- **[Coronatio](https://github.com/HOMESERVERSLTD/coronatio)** — The Rust front-door portal for your house
- **[Harmonia](https://github.com/HOMESERVERSLTD/harmonia)** — Self-healing updates for appliances you own

Learn more at **[arpaservers.com](https://arpaservers.com)**.

## License

Vault is licensed under the **GNU General Public License v3.0**. See [LICENSE](LICENSE) for the full terms.
