<div align="center">

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/brand/logo-light.svg" />
  <img src="docs/brand/logo-light.svg" width="389" alt="SuperDex" />
</picture>

<br />
<br />

**Autonomous cross-chain liquidity on Evernode — native L1 settlement, zero smart contracts.**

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

**SuperDex** is a native cross-chain decentralized exchange running as a deterministic [HotPocket](https://docs.evernode.org/) BFT cluster on [Evernode](https://evernode.org/). Built directly on the lineage of [Everlink](https://github.com/XRPLNick/everlink) and [Sovereign Mesh](https://github.com/XRPLNick/evernode-sovereign-mesh), independent validator hosts unite an interleaved `CLOB`, a slip-based `AMM`, streaming sub-swaps, and atomic multi-hop routing across **Bitcoin**, **Cardano**, **XRPL**, **Xahau**, and **Stellar** — settling directly from threshold `FROST` and `MultiSig` L1 vaults with zero L1 smart contracts, zero price oracles, and two runtime dependencies.

> [!NOTE]
> **Verified Across 4 Public Mainnets** — Deployed across **5 BGP-ASN-diverse Evernode Mainnet hosts** (`AS11878`, `AS8560`, `AS12322`, `AS12876`, `AS33915` across `US`, `FR`, `NL` — `5/5 synced`) with permanently retired vault master keys (`lsfDisableMaster = true`), SuperDex settled live atomic multi-hop swaps (`EVR → BTC → RLUSD`, `ADA → XRP → RLUSD`), a `4-of-5` Cardano Conway `ed25519_FROST` payout (`XRP → ADA`), a `4-of-5` Bitcoin BIP-341 Taproot `schnorr_FROST` key-path spend, and `EVR/XAH` hybrid CLOB+AMM fills. Inspect every transaction hash, host roster, and cryptographic receipt in [docs/proof.md](docs/proof.md).

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/brand/architecture-light.svg" />
  <img src="docs/brand/architecture-light.svg" width="100%" alt="SuperDex atomic cross-chain hybrid CLOB and slip-based AMM architecture across 5 native L1 blockchains on Evernode HotPocket BFT" />
</picture>

<br />

The entire exchange executes inside a single deterministic HotPocket round loop (`observe → processRound → save → submit → applyIntentResults`) with pure `BigInt` accounting, zero auxiliary HTTP signing servers, and only two runtime dependencies (`@noble/curves` and `hotpocket-nodejs-contract`). External L1 deposits enter consensus only after confirmation and NPL BFT voting, while outbound payouts are co-signed natively via threshold `FROST` or L1 `MultiSig`.

## Capabilities

| Capability | Design |
|---|---|
| **Hybrid CLOB + Slip AMM** | Interleaves a zero-gas price-time limit order book (`hpws`) with a THORChain-style slip-based constant-product AMM ($\text{fee}_{\text{slip}} = \lfloor \frac{\Delta x \cdot y_{\text{raw}}}{X + \Delta x} \rfloor$) so every swap automatically takes the superior marginal venue. |
| **Atomic Multi-Hop Router** | Routes memo-triggered L1 deposits and WebSocket swaps across up to `maxHops` pools (`EVR → BTC → RLUSD`, `ADA → XRP → RLUSD`, `XRP → ADA → XLM`) against cloned state — all hops satisfy `minAmountOut` or revert cleanly. |
| **Streaming Sub-Swaps** | Splits large trades across consecutive deterministic HotPocket rounds to cut slip fees and let arbitrageurs rebalance pools between sub-swaps. |
| **Threshold FROST & MultiSig** | RFC 9591 `schnorr_FROST` (Taproot `P2TR`) and `ed25519_FROST` (Cardano Conway) with per-share `FROST.verifyShare` blame, automatic quarantine, and deterministic `(lclSeqNo + attempt)` signer rotation. |
| **Zero Oracles, Zero HTTP** | Prices strictly from capital-committed CLOB orders and AMM reserves after L1 confirmation; zero `http.createServer` or `net.createServer` listeners anywhere in `src/`. |
| **UTXO & Partial-Pay Guards** | Rejects XRPL/Xahau `tfPartialPayment` (`0x00020000`) transactions lacking explicit `DeliveredAmount`, and marks `BTC`/`ADA` `isChange` outputs in `processedTxs` to block UTXO self-change re-observation. |
| **TVL & Velocity Breakers** | Enforces hard `maxVaultTvl` auto-refunds, a sliding `20%/hr` (`maxHourlyOutflowBps`) outbound circuit breaker, hardened `hp.cfg.override` P2P limits, and IPv4 `/16`, IPv6 `/48`, BGP ASN, and domain quorum guards. |
| **Zero-Admin 7-Day Succession** | Immutable sealed contract bundle; upgrades occur strictly via quorum-voted **7-day opt-out `Heir` succession** or active **`Last Will`** wind-down. |

## Supported Chains

| Chain | Assets | Custody & Settlement |
|---|---|---|
| **Bitcoin** | `BTC` | `t-of-n` RFC 9591 `schnorr_FROST` BIP-341 Taproot (`bc1p…` `P2TR`, `64 B` BIP-340 witness) with `2016`-block `OP_CHECKSEQUENCEVERIFY` MAST recovery and multi-shard anti-CPFP UTXO management |
| **Cardano** | `ADA` | Native Conway-era CBOR (`#6.258` set tagging), CIP-19 Bech32 enterprise vaults, Blake2b-224/256, CIP-20 metadata chunking, and `t-of-n` RFC 9591 `ed25519_FROST` signing |
| **XRPL** | `XRP` · `RLUSD` | Zero-dependency canonical binary serializer, 40-char hex IOU decoding (`524C555344…`), `SMT\0` `SignerListSet` + irreversible `asfDisableMaster`, and `CLM\0` PayChannel claim verification |
| **Xahau** | `XAH` · `EVR` | Native `SMT\0` `SignerListSet` + irreversible `asfDisableMaster`, `EVR` trust-line settlement, and self-funding Evernode lease management |
| **Stellar** | `XLM` | Zero-dependency StrKey & XDR `TransactionEnvelope` MultiSign codec (`SetOptions` `masterWeight=0`) |

## Live Mainnet Proofs

| Proof | Route / Mode | Inbound L1 Deposit | Outbound Threshold-Signed Payout |
|---|---|---|---|
| **Multi-Hop #1** | `EVR → BTC → RLUSD` | `0.25 EVR` — [`A00D0047…`](https://xahauexplorer.com/en/tx/A00D0047BD842C543F46CF7FC18F42E8534C621C36381762B7315A3DBB87A54B) (`#27903778`) | `0.175727 RLUSD` — [`026E9A4F…`](https://xrpscan.com/tx/026E9A4F3C8321844C2D1F227ECBBD2DB9E6B325C1E11B9F2281B70ACD9BD3D8) (`4-of-5` MultiSign) |
| **Multi-Hop #2** | `ADA → XRP → RLUSD` | `3.0 ADA` — [`d5fb9d7b…`](https://cardanoscan.io/transaction/d5fb9d7b5b24dffc363219aaa74dcac9ce2675f3110f3110294ee1e811e62616) (Conway CBOR) | `0.158091 RLUSD` — [`8FE26D0C…`](https://xrpscan.com/tx/8FE26D0CFB8E012B791D3DF54DB36E970BAD2DF5045AD229D3D65B105184069E) (`4-of-5` MultiSign) |
| **Cardano FROST** | `XRP → ADA` | `1.0 XRP` — [`EF24C0E0…`](https://xrpscan.com/tx/EF24C0E0C72E2ACE82B6E66036768F2F0AC237E668F2AA9E3325B86BFDB0B01C) (`#109048657`) | `3.058679 ADA` — [`e8d58687…`](https://cardanoscan.io/transaction/e8d5868732eedf80a7dc7431c238e281882a68f05f4699eb1a94fbb3fe651474) (`4-of-5` `ed25519_FROST`) |
| **Bitcoin Taproot** | `BTC` `P2TR` Vault | `11,500 sats` — [`1c202139…`](https://mempool.space/tx/1c202139a8aa0c44c4ed432abdc5d173d19e3a84f3e14d5770ac4143141b0f17) | `2,000 sats` — [`6556c7a5…`](https://mempool.space/tx/6556c7a534b60dcea032e83da5a62da5e39fb99242c9c5b43013fc1c98c839df) (`64 B` `schnorr_FROST`) |
| **Hybrid CLOB + AMM** | `EVR/XAH` (Cluster #2) | `100k` CLOB + `50.9k` AMM interleaved fill | `0.15 EVR` [`7A98A0E9…`](https://xahauexplorer.com/en/tx/7A98A0E92CF0CBD11180FF15746D67F68EB9E793584CD39C428133AFF3919390) · `0.20 XAH` [`1CFEEACD…`](https://xahauexplorer.com/en/tx/1CFEEACD605C601D28DD6BAAF4A92AD2C7A96BBDDAC82AD15AD56D867F0D0F46) |
| **Key Retirement** | `XAH` & `XRP` Vaults | `SignerListSet`: [`3824D289…`](https://xahauexplorer.com/en/tx/3824D289B4DB354C766FDBB326F944B9FD8770516D0FFCBA589F4152F3F74CF7) · [`8C1E70AF…`](https://xrpscan.com/tx/8C1E70AF974092D9AACAA59048AF5F4F6AE8AF824C2823D87DA7C45C2291D103) | `asfDisableMaster`: [`ABB3D7A1…`](https://xahauexplorer.com/en/tx/ABB3D7A147C52859A58D346C22DB4E7A79FCD9DD0822031514DC733D7B7512F0) · [`E0F35385…`](https://xrpscan.com/tx/E0F3538541160B6417126AD04A785584AFBBF5A2F6761C0F56A7E884DFAC7077) (`lsfDisableMaster = true`) |

Full verification walkthrough and secret-free JSON receipts: [docs/proof.md](docs/proof.md) · [`proofs/`](proofs/).

## Quickstart

### Install & Test

```bash
npm install
npm test                  # 30/30 unit, crypto, multi-hop, red-team & HotPocket runtime tests
npm run demo              # End-to-end 5-of-7 deterministic simulation
npm run build:sashimono   # Sealed Node-20 bundle + deterministic Sashimono bundle.zip
```

### Local & Testnet Cluster

```bash
npm run deploy:local                                    # Real 5-node C++ hpcore Podman cluster E2E
npm run deploy:testnet:verify                           # 5-node hpcore + bitcoind + XRPL/Xahau/Stellar Testnets
npm run evernode:hosts -- --network mainnet --count 7   # Xahau Registry discovery + BGP ASN/subnet audit
```

### Deploy to Evernode Mainnet

```bash
npm run mainnet:init       # Generate local wallets & ASN-diverse host plan (gitignored output)
npm run mainnet:preflight  # Verify balances, trust lines, host diversity & bundle SHA-256
npm run mainnet:deploy     # Lease Evernode Mainnet instances & lock BFT cluster
npm run mainnet:retire     # Apply SignerListSet & permanently disable vault master keys
npm run mainnet:teardown   # Cleanly terminate Evernode Mainnet leases & reclaim reserves
```

## Packages

| Directory | Contents |
|---|---|
| [`src/core/`](src/core/) | Pure `BigInt` math (`amounts.js`), slip-based `AMM`, price-time `CLOB`, atomic multi-hop `matcher.js`, `vaults.js` breakers, and deterministic `superdex.js` state machine |
| [`src/chains/`](src/chains/) · [`src/crypto/`](src/crypto/) | BIP-341 Taproot (`bitcoin-taproot.js`), Conway `#6.258` CBOR (`cardano.js`), zero-dep XRPL/Xahau/Stellar binary codecs (`tx-codecs.js`), and RFC 9591 `schnorr_FROST` + `ed25519_FROST` (`frost.js`) |
| [`src/bridge/`](src/bridge/) | Quorum FROST/MultiSign orchestration (`mesh-bridge.js`), HotPocket NPL transport & voting, IPv4 `/16` / IPv6 `/48` / ASN quorum guard, and L1 RPC adapters |
| [`config/`](config/) · [`scripts/`](scripts/) | Hardened `hp.cfg.override`, network config templates, and deterministic single-file contract bundler |
| [`deploy/`](deploy/) | Local Podman `hpcore`, Testnet compose stack, Sashimono bundler, master-key retirement, and Mainnet lifecycle runners |
| [`sim/`](sim/) · [`test/`](test/) | 5-of-7 in-process cluster simulator (`npm run demo`) and 30-test unit, crypto, multi-hop, and regression suite (`npm test`) |
| [`proofs/`](proofs/) · [`docs/`](docs/) | Machine-readable Mainnet receipts, verification guide ([docs/proof.md](docs/proof.md)), and Swiss-Modernist brand assets ([docs/brand/](docs/brand/)) |

## Documentation

| Guide | Topics |
|---|---|
| [Mainnet Verification](docs/proof.md) | Validator rosters, retired vault proofs, and explorer links across Xahau, XRPL, Cardano, and Bitcoin |
| [4-Chain Live Swaps Receipt](proofs/mainnet-4chain-live-swaps-proof.json) | Machine-readable Cluster #3 JSON receipt (`EVR → BTC → RLUSD`, `ADA → XRP → RLUSD`, `ed25519_FROST`, `schnorr_FROST`) |
| [Xahau Hybrid CLOB+AMM Receipt](proofs/mainnet-xahau-hybrid-clob-amm-proof.json) | Machine-readable Cluster #2 JSON receipt (`EVR/XAH` interleaved CLOB + AMM fills & 4-of-5 payouts) |
| [Brand Standards](docs/brand/README.md) | Atomic `S`-Nexus geometry, Sovereign Emerald palette, Geist logotype outlines, and trilogy brand system |
| [Hardened HotPocket Config](config/hp.cfg.override) | Private NPL & consensus P2P lockdown (`msg_forwarding: false`, `peer_discovery.enabled: false`, rate limits) |

> [!WARNING]
> **Experimental Research Software & Honest Security Bound** — SuperDex has **not** undergone a formal third-party security audit and was verified live using micro-TVL canary funds. Native L1 threshold custody (`4-of-5` / `5-of-7`) depends on an honest majority of independent Evernode validators: `maxVaultTvl`, `maxHourlyOutflowBps`, `OP_CSV` recovery leaves, and strict ASN/subnet diversity contain blast radius, but cannot prevent a colluding supermajority (`>= M` of `N` hosts). Size `maxVaultTvl` conservatively and never deposit funds you cannot afford to lose.

## License

MIT — see [LICENSE](LICENSE).
