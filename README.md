<div align="center">

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/brand/logo-light.svg" />
  <img src="docs/brand/logo-light.svg" width="389" alt="SuperDex" />
</picture>

<br />
<br />

**Self-hosted 27-chain decentralized exchange on Evernode — 39 native & regulated assets, zero pre-funded vaults, zero smart contracts.**

<p>
  <a href="#quickstart">Quickstart</a> &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#capabilities">Capabilities</a> &nbsp;·&nbsp;
  <a href="#supported-chains">Chains</a> &nbsp;·&nbsp;
  <a href="#packages">Packages</a> &nbsp;·&nbsp;
  <a href="#documentation">Documentation</a> &nbsp;·&nbsp;
  <a href="docs/proof.md">Mainnet Proof</a>
</p>

</div>

---

**SuperDex** is a self-hosted cross-chain DEX running as a `7-of-10` [HotPocket](https://docs.evernode.org/) BFT cluster on [Evernode](https://evernode.org/). Built on the lineage of [Everlink](https://github.com/XRPLNick/everlink) and [Sovereign Mesh](https://github.com/XRPLNick/evernode-sovereign-mesh), each deployment serves its own Web Trading Terminal (`/`) and Private Operator Dashboard (`/operator`) across **27 native L1 blockchains** and **39 assets** — uniting a hybrid `CLOB + Slip AMM`, `$0`-prefund liquidity aggregation, and threshold `FROST` / `FROST-CLSAG` / `MultiSig` custody with zero L1 smart contracts.

> [!NOTE]
> **Verified Across 5 Public Mainnets** — Live Evernode Mainnet clusters (`evrPanel` Safe Enclaves with permanently retired vault master keys, `lsfDisableMaster = true`) settled bidirectional `EVR ↔ XMR` swaps directly through the Evernode-hosted UI with `$0` vaults and atomic `XLS-55d Remit` wallet activation, a `3-of-4` **`FROST-CLSAG` + `Bulletproofs+`** RingCT v2 spend in Monero block `#3,830,414`, Bitcoin BIP-341 Taproot `schnorr_FROST`, Cardano `ed25519_FROST`, and Everlink `ILP/STREAM` sweeps. Full transaction hashes and JSON receipts: [docs/proof.md](docs/proof.md).

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/brand/architecture-light.svg" />
  <img src="docs/brand/architecture-light.svg" width="100%" alt="SuperDex atomic cross-chain hybrid CLOB and slip-based AMM architecture across native L1 blockchains on Evernode HotPocket BFT" />
</picture>

<br />

The exchange runs inside a single deterministic HotPocket round loop (`observe → processRound → save → submit → applyIntentResults`) using pure `BigInt` accounting and Safe Enclave `tmpfs` KEK sealing. External deposits enter consensus only after confirmation and NPL BFT voting, while outbound payouts are co-signed natively via threshold `FROST` or L1 `MultiSig`.

## Capabilities

| Capability | Design |
|---|---|
| **All-in-One on Evernode** | Deploys `7-of-10` BFT validators, Web Trading Terminal (`/`), and Private Operator Dashboard (`/operator` with live 14-day shutoff countdown, EVR fuel runway & webhook alerts) over Let's Encrypt HTTPS. |
| **Automatic Multi-Hop & `$0`-Prefund Routing** | Finds and executes optimal `1..4`-hop routes across 12 native DEXs & cross-chain protocols (Xahau/XRPL DEX, Stellar SDEX, Jupiter, KyberSwap/Velora/OpenOcean, Vestige v4, Minswap, NEAR 1Click, THORChain, LI.FI, Skip Go IBC, Chainflip) plus `FederatedSolverMesh` — supporting Direct 1-Hop, Single-Tx Destination-Chained Multi-Hop (`SendMax`, Stellar `PathPayment`, EVM receiver chaining), 4-Hop Solver RFQ, and Automated Non-Custodial Multi-Step Relay + Composite Passthrough+Solver bridging. |
| **Hybrid CLOB, Slip AMM & Streaming** | Interleaves a zero-gas limit order book with a slip-based AMM, atomic multi-hop routing, streaming sub-swaps, and RFC-27/39 Everlink `ILP/STREAM` clearing. |
| **Threshold FROST, CLSAG & Zero Custody** | RFC 9591 `schnorr_FROST` (`BTC`/`LTC` Taproot), `ed25519_FROST` (`SOL`, `ADA`, `ALGO`, `NEAR`), 2-round `FROST-CLSAG` + `Bulletproofs+` (`XMR`), and `MultiSig` (`XAH`, `XRP`, `XLM`) with retired vault master keys. |
| **Safe Enclave & `7-of-10` BFT** | Envelope-encrypts key shares (`AES-256-GCM` + `tmpfs` `/run/secrets/superdex_kek`) inside isolated volumes across 10 BGP-ASN-diverse `evrPanel` hosts (`f = 3` fault tolerance). |
| **Atomic `XLS-55d Remit` Onboarding** | Swaps into `EVR` while atomically activating a brand-new `0-XAH` Xahau wallet + `EVR` trustline in one transaction, paired with offline SVG QR checkout. |
| **Zero Oracles, Breakers & Succession** | Prices strictly from committed liquidity or Ed25519-signed executable quotes, with `maxVaultTvl` caps, `20%/hr` outflow circuit breakers, and 7-day `Heir` succession. |

## Supported Chains

27 native L1 blockchains and 39 native & regulated assets uniting dual-curve `FROST` DKG, native L1 `MultiSig`, and `$0`-vault direct L1 pass-through rails:

| Engine | Assets | Custody & Settlement |
|---|---|---|
| **Taproot & UTXO** | `BTC` · `LTC` · `ZEC` · `DASH` · `DOGE` · `KAS` | `t-of-n` `schnorr_FROST` BIP-341 Taproot (`bc1p…` / `ltc1p…` + `OP_CSV`) and `$0`-vault direct L1 / THORChain / NEAR 1Click |
| **Privacy & Institutional** | `XMR` · `NIGHT` · `CC` | 2-round `t-of-n` `FROST-CLSAG` + `Bulletproofs+` (`XMR`), Midnight (`NIGHT`) ZK partner, and Canton (`CC`) CIP-0056 `PartyId` |
| **Ed25519 FROST & Move** | `SOL` (`USDC`, `EURC`, `ZBCN`) · `ADA` · `ALGO` (`USDC`) · `NEAR` · `SUI` · `IOTA` | Zero-dep binary wire codecs (SPL/ATA, Conway CBOR, MsgPack, Borsh, Move Ed25519), Jupiter, Vestige v4, Minswap, LI.FI & NEAR 1Click |
| **Native MultiSig & Remit** | `XAH` (`EVR`) · `XRP` (`RLUSD`) · `XLM` (`USDC`, `SHX`) | Irreversible master-key retirement (`asfDisableMaster` / `masterWeight=0`), Xahau/XRPL DEX, Stellar SDEX `PathPayment`, `PayChannel`, and `XLS-55d Remit` |
| **EVM, Cosmos & ISO 20022** | `ETH` (`QNT`, `LINK`, `ONDO`, `WLFI`) · `AVAX` · `FLR` · `VET` · `XDC` · `HBAR` · `XPR` · `ATOM` · `DOT` | Pure-JS EIP-1559/EIP-155/Thor/Cosmos Protobuf signers, KyberSwap/Velora/OpenOcean, LI.FI, Skip Go IBC, THORChain, NEAR 1Click & federated solvers |

## Quickstart

### Deploy to Evernode Mainnet

```bash
git clone https://github.com/XRPLNick/superdex.git
cd superdex
npm install
npm run up -- --mode evernode
```

1. **First run**: Generates encrypted `0o600` operator wallets and prints one Xahau Mainnet funding address (`~22 XAH` recommended for the full **14-day / `336`-moment** default lease across `7-of-10` hosts, or `>= 3.25 XAH` for an adaptive start — `$0` vault pre-funding required).
2. **Second run**: Auto-buys `EVR` on Xahau DEX, leases 10 ASN-diverse Safe Enclave hosts, seals KEKs into `tmpfs`, publishes your Xahau solver beacon, and launches your live Trading Terminal (`/`) and Private Operator Dashboard (`/operator`).

### Operator, Local, Test & Docker

```bash
npm run lease:extend                          # Extend active Evernode leases in-place (+14 days default, or -- --days 30)
npm run solver                                # Join Federated Solver Mesh (auto-discovers clusters on Xahau)
npm run up -- --mode evernode --teardown      # Terminate leases & reclaim XAH reserves
npm run up                                    # Instant local sandbox terminal (< 2s)
npm run operator                              # Local Private Operator Dashboard (/operator)
npm run update                                # Fast-forward pull & rebuild contract + browser bundle
npm test                                      # Run full cryptographic, aggregator, enclave & red-team test suite
npm run verify:execution                      # Live end-to-end execution check across all 39 assets & 27 blockchains
docker run --rm -p 8420:8420 ghcr.io/xrplnick/superdex:latest
```

## Packages

| Directory | Contents |
|---|---|
| [`src/core/`](src/core/) | Pure `BigInt` math, slip AMM, price-time CLOB, multi-hop matcher, vault breakers, and deterministic state machine |
| [`src/chains/`](src/chains/) · [`src/crypto/`](src/crypto/) | Zero-dep 12-chain wire codecs, RFC 9591 `schnorr`/`ed25519` FROST, `FROST-CLSAG` + `Bulletproofs+`, `ILP/STREAM`, and Safe Enclave crypto |
| [`src/bridge/`](src/bridge/) | Multi-chain NPL DKG, ASN/subnet quorum guard, Sovereign Mesh loopback profile, and local-first L1 RPC adapters |
| [`sdk/`](sdk/) · [`web/`](web/) | Browser/Node Ed25519 Client SDK, JIT Liquidity Aggregator & `FederatedSolverMesh`, Web Terminal (`/`), and Operator Dashboard (`/operator`) |
| [`deploy/`](deploy/) | All-in-one Sashimono web daemon, Evernode Mainnet spin-up & lease extender, Safe Enclave discovery, and master-key retirement |
| [`sim/`](sim/) · [`test/`](test/) | 5-of-7 cluster simulator (`npm run demo`) and 100-test cryptographic, aggregator, enclave & red-team verification suite |

## Documentation

| Guide | Topics |
|---|---|
| [Mainnet Verification](docs/proof.md) | Validator rosters, retired vault proofs, and explorer links across Monero, Xahau, XRPL, Cardano, and Bitcoin |
| [Machine-Readable Receipts](proofs/) | Signed JSON proof archives for Clusters #2–#7 ([Cluster #7 UI + Remit](proofs/mainnet-cluster7-bidirectional-evr-xmr-proof.json), [Cluster #6 Safe Enclave](proofs/mainnet-cluster6-enclave-zero-prefund-evr-xmr-proof.json), [Cluster #5 Monero FROST-CLSAG](proofs/mainnet-cluster5-enclave-monero-frost-clsag-proof.json)) |
| [Brand Standards](docs/brand/README.md) | Atomic `S`-Nexus geometry, Sovereign Emerald palette, and trilogy brand system |
| [Cluster Configs](config/) | [Hardened HotPocket P2P lockdown](config/hp.cfg.override) and [Sovereign Mesh 10-daemon loopback profile](config/superdex.config.sovereign-mesh.json) |

> [!WARNING]
> **Experimental Research Software** — SuperDex has not undergone a formal third-party security audit; threshold custody (`7-of-10` default) relies on an honest validator supermajority, and protection against bare-metal/hypervisor root access requires Confidential Compute (`AMD SEV-SNP` / `Intel TDX` via `--require-tee`). Size `maxVaultTvl` conservatively and never deposit funds you cannot afford to lose.

## License

MIT — see [LICENSE](LICENSE).
