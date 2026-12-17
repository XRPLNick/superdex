# SuperDex

**SuperDex** is a radical-simplicity, red-team hardened, **5-chain native cross-chain BFT decentralized exchange** built to run as a self-funding **Evernode HotPocket** cluster — uniting an interleaved **CLOB**, a **THORChain-style slip-based AMM**, **streaming sub-swaps**, and an **atomic multi-hop router** (`EVR → BTC → RLUSD`, `ADA → XRP → RLUSD`, `XRP → ADA → XLM`) with **zero L1 smart contracts, zero external price oracles, zero HTTP signing servers, and only 2 runtime dependencies** (`@noble/curves` and `hotpocket-nodejs-contract`).

Built directly on the lineage of [**EverLink**](https://github.com/XRPLNick/everlink) (native multi-chain settlement) and [**Evernode Sovereign Mesh**](https://github.com/XRPLNick/evernode-sovereign-mesh) (Evernode HotPocket BFT validator coordination), SuperDex turns Evernode's deterministic HotPocket consensus layer into an autonomous native cross-chain exchange.

> **Experimental Research Software — Micro-TVL Canary Warning**
> SuperDex is an experimental research and proof-of-concept implementation verified live with micro-TVL canary funds across four public Mainnets. It has **not** undergone a formal third-party security audit. Do **not** deposit funds you cannot afford to lose, and keep `maxVaultTvl` strictly bounded relative to validator set diversity and operator trust.

---

## Live Mainnet Cryptographic Proofs

SuperDex was deployed across **5 independent, BGP-ASN-diverse Evernode Mainnet hosts** (`AS11878`, `AS8560`, `AS12322`, `AS12876`, `AS33915` across `US`, `FR`, `NL` — 5/5 `voteStatus = synced`) with permanently retired vault master keys (`lsfDisableMaster = true` on both Xahau and XRPL) and executed live cross-chain swaps and threshold-signed payouts on **Xahau, XRPL (`RLUSD`), Cardano, and Bitcoin Mainnets**:

| Live Mainnet Proof | Route / Mode | Inbound L1 Deposit | Outbound Threshold-Signed L1 Payout | Cryptographic Verification |
| :--- | :--- | :--- | :--- | :--- |
| **Multi-Hop Swap #1** | `EVR → BTC → RLUSD` | `0.25 EVR` on Xahau — [`A00D0047…`](https://xahauexplorer.com/en/tx/A00D0047BD842C543F46CF7FC18F42E8534C621C36381762B7315A3DBB87A54B) (ledger `#27903778`) | `0.175727 RLUSD` on XRPL — [`026E9A4F…`](https://xrpscan.com/tx/026E9A4F3C8321844C2D1F227ECBBD2DB9E6B325C1E11B9F2281B70ACD9BD3D8) (ledger `#109049145`) | 4-of-5 XRPL MultiSign (`SigningPubKey=""`, `tesSUCCESS`) |
| **Multi-Hop Swap #2** | `ADA → XRP → RLUSD` | `3.0 ADA` on Cardano — [`d5fb9d7b…`](https://cardanoscan.io/transaction/d5fb9d7b5b24dffc363219aaa74dcac9ce2675f3110f3110294ee1e811e62616) (Conway CBOR) | `0.158091 RLUSD` on XRPL — [`8FE26D0C…`](https://xrpscan.com/tx/8FE26D0CFB8E012B791D3DF54DB36E970BAD2DF5045AD229D3D65B105184069E) (ledger `#109048655`) | 4-of-5 XRPL MultiSign (`SigningPubKey=""`, `tesSUCCESS`) |
| **Cardano `ed25519_FROST` Swap** | `XRP → ADA` | `1.0 XRP` on XRPL — [`EF24C0E0…`](https://xrpscan.com/tx/EF24C0E0C72E2ACE82B6E66036768F2F0AC237E668F2AA9E3325B86BFDB0B01C) (ledger `#109048657`) | `3.058679 ADA` on Cardano — [`e8d58687…`](https://cardanoscan.io/transaction/e8d5868732eedf80a7dc7431c238e281882a68f05f4699eb1a94fbb3fe651474) (block `#14340348`) | 4-of-5 RFC 9591 `ed25519_FROST` Conway `#6.258` CBOR |
| **Bitcoin Taproot `schnorr_FROST`** | `BTC` Taproot Vault | `11,500 sats` confirmed — [`1c202139…`](https://mempool.space/tx/1c202139a8aa0c44c4ed432abdc5d173d19e3a84f3e14d5770ac4143141b0f17) | `2,000 sats` P2TR key-path — [`6556c7a5…`](https://mempool.space/tx/6556c7a534b60dcea032e83da5a62da5e39fb99242c9c5b43013fc1c98c839df) | 4-of-5 BIP-341 `schnorr_FROST` (`64B` BIP-340 witness, accepted to Mainnet mempool) |
| **Hybrid CLOB + AMM** | `EVR/XAH` (Cluster #2) | Xahau LP + limit order + taker swap (`100k` CLOB + `50.9k` AMM fills) | `0.15 EVR` [`7A98A0E9…`](https://xahauexplorer.com/en/tx/7A98A0E92CF0CBD11180FF15746D67F68EB9E793584CD39C428133AFF3919390) & `0.20 XAH` [`1CFEEACD…`](https://xahauexplorer.com/en/tx/1CFEEACD605C601D28DD6BAAF4A92AD2C7A96BBDDAC82AD15AD56D867F0D0F46) | 4-of-5 Xahau MultiSign (ledgers `#27901905`, `#27901917`) |
| **Vault Master-Key Retirement** | `XAH` & `XRP` Vaults | Xahau `rav1Yoqi…` (`SignerListSet` [`3824D289…`](https://xahauexplorer.com/en/tx/3824D289B4DB354C766FDBB326F944B9FD8770516D0FFCBA589F4152F3F74CF7)) & XRPL `r6r7PHti…` (`SignerListSet` [`8C1E70AF…`](https://xrpscan.com/tx/8C1E70AF974092D9AACAA59048AF5F4F6AE8AF824C2823D87DA7C45C2291D103)) | `asfDisableMaster`: Xahau [`ABB3D7A1…`](https://xahauexplorer.com/en/tx/ABB3D7A147C52859A58D346C22DB4E7A79FCD9DD0822031514DC733D7B7512F0) & XRPL [`E0F35385…`](https://xrpscan.com/tx/E0F3538541160B6417126AD04A785584AFBBF5A2F6761C0F56A7E884DFAC7077) | `lsfDisableMaster = true` (`Flags = 1048576`), irreversible |

Full machine-readable, secret-free cryptographic receipts are archived in:
- [`proofs/mainnet-4chain-live-swaps-proof.json`](proofs/mainnet-4chain-live-swaps-proof.json) (Cluster #3 — 4-chain multi-hop & FROST live proofs; total Evernode lease cost `0.003956 EVR`)
- [`proofs/mainnet-xahau-hybrid-clob-amm-proof.json`](proofs/mainnet-xahau-hybrid-clob-amm-proof.json) (Cluster #2 — Xahau `EVR/XAH` hybrid CLOB+AMM canary; total lease cost `0.001644 EVR`)

*(After recording and verifying all Mainnet receipts, Cluster #2 and Cluster #3 LP pools were unwound back to origin wallets and all temporary Evernode Mainnet leases were terminated cleanly.)*

---

## Architecture

Instead of deploying bridge smart contracts, wrapping tokens, trusting spot-price oracles, or running auxiliary HTTP signing daemons, SuperDex keeps the entire state machine inside a single deterministic HotPocket round loop:

```text
observe (local L1 RPC/Koios/Mempool + NPL BFT vote)
  -> processRound (pure BigInt deterministic state transition)
  -> save (crash-safe persisted ledger state)
  -> submit (FROST Round-1/Round-2 or L1 MultiSign via NPL + broadcast)
  -> applyIntentResults -> save
```

### Native 5-Chain Custody (Zero L1 Smart Contracts)
- **Bitcoin (`BTC`):** `t-of-n` RFC 9591 `schnorr_FROST` BIP-341 Taproot (`bc1p...` `P2TR`) key-path signing (`64`-byte BIP-340 Schnorr witness) backed by a real `2016`-block `OP_CHECKSEQUENCEVERIFY` MAST recovery script-path and multi-shard UTXO management (anti-CPFP pinning).
- **Cardano (`ADA`):** Native Conway-era CBOR (`#6.258` set tagging), CIP-19 Bech32 enterprise addresses, Blake2b-224/256 hashing, CIP-20 metadata chunking, and `t-of-n` RFC 9591 `ed25519_FROST` threshold signing (`src/chains/cardano.js`).
- **Xahau (`XAH`, `EVR`) & XRPL (`XRP`, `RLUSD`):** Zero-dependency canonical binary serializer (`src/chains/tx-codecs.js`), 40-char hex IOU decoding (`RLUSD` = `524C555344...`), `SMT\0` MultiSign (`SignerListSet` + irreversible `asfDisableMaster`), and `CLM\0` PayChannel claim verification for instant gas-free market-maker funding.
- **Stellar (`XLM`):** Zero-dependency StrKey & XDR `TransactionEnvelope` MultiSign codec (`SetOptions` `masterWeight=0`).

### Execution & Multi-Hop Routing Engine
- **Hybrid CLOB + Slip-Based AMM:** Interleaves a price-time priority limit order book (zero L1 gas over HotPocket WebSockets `hpws`) with a THORChain-style slip-based constant-product AMM ($\text{fee}_{\text{slip}} = \lfloor \frac{\Delta x \cdot y_{\text{raw}}}{X + \Delta x} \rfloor$) so every swap automatically takes whichever venue gives better marginal execution.
- **Atomic All-or-Nothing Multi-Hop Router:** `findCandidateSwapPaths` & `executeMultiHopSwap` (`src/core/matcher.js`) route any memo-triggered L1 deposit or WebSocket swap across up to `maxHops` pools (e.g. `EVR → BTC → RLUSD`, `ADA → XRP → RLUSD`, `XRP → ADA → XLM`) atomically against an isolated cloned state — either every hop succeeds and meets `minAmountOut`, or the entire trade reverts with zero partial mutation.
- **Streaming Sub-Swaps:** Splits large swaps across multiple deterministic HotPocket rounds to minimize slip fees and allow arbitrageurs to rebalance pools between sub-swaps.

### Minimal Dependency Footprint
Runtime `dependencies` in [`package.json`](package.json):
- `@noble/curves` (`^2.4.0`) — audited secp256k1, Ed25519, BIP-340 Schnorr, and Blake2b primitives
- `hotpocket-nodejs-contract` (`0.7.4`) — Evernode HotPocket contract runtime

Zero `http.createServer` or `net.createServer` listeners anywhere in `src/`.

---

## Repository Layout

```text
src/
├── core/
│   ├── amounts.js         # Pure BigInt atomic unit math & formatting
│   ├── amm.js             # Slip-based constant-product AMM & LP accounting
│   ├── orderbook.js       # Price-time priority CLOB with balance locking
│   ├── matcher.js         # Interleaved CLOB+AMM matcher & atomic multi-hop router
│   ├── vaults.js          # Multi-chain deposit/withdrawal accounting, TVL caps, velocity breaker
│   └── superdex.js        # Deterministic BFT exchange state machine & self-change UTXO defense
├── chains/
│   ├── bitcoin-taproot.js # BIP-341 Taproot P2TR, 2016-block OP_CSV MAST, PSBT/witness builder
│   ├── cardano.js         # Conway CBOR (#6.258), CIP-19 Bech32, CIP-20 metadata, ed25519_FROST tx
│   └── tx-codecs.js       # Zero-dep XRPL/Xahau binary SMT\0/CLM\0 + Stellar XDR codecs
├── crypto/
│   └── frost.js           # RFC 9591 schnorr_FROST (secp256k1) & ed25519_FROST + blame verification
├── bridge/
│   ├── mesh-bridge.js     # Quorum FROST & MultiSign orchestration with anti-abort rotation
│   ├── npl-bus.js         # HotPocket Node Party Line (NPL) framed signing transport
│   ├── npl-vote.js        # Per-node L1 observation consensus voting
│   ├── quorum-guard.js    # IPv4 /16, IPv6 /48, BGP ASN, domain diversity & learner gating
│   └── rpc-adapters.js    # Bitcoin Core/Esplora, XRPL/Xahau JSON-RPC, Stellar Horizon, Cardano Koios
├── round.js               # Pure round execution harness
├── hp-runtime.js          # HotPocket contract lifecycle binding
└── index.js               # Sealed entrypoint
config/                    # Hardened hp.cfg.override & example/testnet/mainnet config templates
deploy/                    # Local Podman hpcore, Testnet, Sashimono bundler & Mainnet lifecycle scripts
proofs/                    # Public, secret-free Mainnet cryptographic receipts
sim/                       # Deterministic 5-of-7 simulation (npm run demo)
test/                      # 30 unit, crypto, multi-hop, red-team & runtime tests (npm test)
```

---

## Quickstart & Verification

### 1. Local Tests, Simulation & Deterministic Sashimono Build
```bash
npm install
npm test                  # 30/30 unit, crypto, multi-hop, red-team & HotPocket runtime tests
npm run demo              # End-to-end 5-of-7 deterministic simulation
npm run build             # Sealed single-file Node-20 CJS dist/index.js + SHA-256 stamp
npm run build:sashimono   # Deterministic Evernode Sashimono bundle.zip (verified via /usr/bin/unzip)
```

### 2. Local C++ `hpcore` & Live Public Testnet E2E
```bash
npm run deploy:local           # Real 5-node C++ hpcore Podman cluster E2E (local L1 mocks)
npm run deploy:testnet:verify  # Real 5-node hpcore + bitcoind (-prune=550) + XRPL, Xahau & Stellar Testnets
npm run evernode:hosts -- --network mainnet --count 7  # Pure-HTTPS Xahau Registry discovery + ASN/subnet check
```

Co-located validator L1 daemon stack (`127.0.0.1`-only RPC bindings):
```bash
SUPERDEX_BTC_RPC_PASSWORD=<strong-secret> podman compose -f deploy/testnet/daemons.compose.yml up -d
```

Master-key retirement (`SignerListSet` + irreversible `asfDisableMaster` on `XRP`/`XAH`, atomic `SetOptions` `masterWeight=0` on `XLM`):
```bash
SUPERDEX_MASTER_SECRET=<64-hex|sSeed> node deploy/local/retire-master.js <cluster.json> <XRP|XAH|XLM>
```

### 3. Evernode Mainnet Lifecycle Scripts
```bash
npm run mainnet:init       # Generate local wallets & ASN-diverse host plan (writes to gitignored deploy/mainnet/out/)
npm run mainnet:preflight  # Verify balances, trust lines, host diversity & bundle hash
npm run mainnet:deploy     # Lease Evernode Mainnet instances & lock BFT cluster
npm run mainnet:retire     # Set SignerList & permanently disable vault master keys
npm run mainnet:autofund   # Optional 4-chain canary liquidity bootstrap & live proof harness
npm run mainnet:teardown   # Cleanly terminate Evernode Mainnet leases & reclaim reserves
```

---

## Security Hardening & Honest Trust Model

SuperDex enforces **8 concrete security guarantees** — addressing all 7 red-team vectors identified during pre-build security audits plus an 8th UTXO self-change defense caught during live Cardano Mainnet execution:

1. **Zero External Price Oracles:** Swap pricing derives exclusively from capital-committed CLOB orders and slip-based AMM pool reserves — never `book_offers` `limit: 1` RPC reads.
2. **Anti-Abort FROST Quorum Rotation & Identifiable Blame:** Every Round-2 FROST share (`schnorr_FROST` and `ed25519_FROST`) is verified via `FROST.verifyShare(...)`; active signers rotate deterministically by `(lclSeqNo + attempt) % eligible.length`, and aborting or equivocating nodes are automatically quarantined in consensus state.
3. **Immutable Sealed Code (Zero HTTP Admin/Signing Servers):** Zero `http.createServer`, `net.createServer`, or hot-swap endpoints exist in `src/`. Contract upgrades happen strictly via a quorum-voted **7-day opt-out `Heir` succession** (sweeping Taproot UTXOs and account vaults only after users have 7 days to exit) or active **`Last Will`** wind-down.
4. **Pure `BigInt` Atomic Math & Post-Confirmation Pricing:** All Bitcoin satoshis, Cardano lovelace, XRPL/Xahau drops, IOU micro-units, and Stellar stroops parse directly into `BigInt`. Confirmation thresholds (`BTC` 3 standard / 6 whale; `ADA` finality depth; `XAH`/`XRP`/`XLM` validated ledger) are contract-enforced, and swaps price strictly after confirmation.
5. **Strict `DeliveredAmount` + `tfPartialPayment` Defense:** Rejects `tfPartialPayment` (`0x00020000`) XRPL/Xahau transactions lacking explicit `meta.delivered_amount ?? meta.DeliveredAmount` (or marked `'unavailable'`).
6. **TVL Caps & Hourly Velocity Circuit Breaker:** Enforces hard `maxVaultTvl` deposit auto-refunds and a sliding 1-hour `maxHourlyOutflowBps` (`20%`/hr) outbound circuit breaker queueing anomalous drain spikes.
7. **Hardened HotPocket P2P & Quorum Sybil Guard:** Ships hardened [`config/hp.cfg.override`](config/hp.cfg.override) (`npl.mode: "private"`, `consensus.mode: "private"`, `msg_forwarding: false`, `peer_discovery.enabled: false`, `max_known_connections <= max_connections`, rate limits enabled) and `assessQuorumTrust` enforcing IPv4 `/16` (including `::ffff:` IPv4-mapped IPv6 normalization), IPv6 `/48`, BGP ASN, domain diversity, and unsynced Nomad learner staging.
8. **UTXO Self-Change Re-Observation Defense:** Discovered live on Cardano Mainnet when an outbound `ed25519_FROST` payout returned change back to the vault address and Koios re-observed the change output as a new deposit. `applyIntentResults` marks every `isChange` output (`BTC:${txid}:${vout}` / `ADA:${txid}:${vout}`) in `processedTxs` and `handleConfirmedDeposit` short-circuits immediately on duplicate UTXO registration (covered by regression test #30 in [`test/multihop-cardano-rlusd.test.js`](test/multihop-cardano-rlusd.test.js)).

> **Honest Economic Security Bound:** Native L1 custody (`BTC`, `ADA`, `XAH`, `XRP`, `XLM`) relies on an honest-majority `M-of-N` (`4-of-5` / `5-of-7`) Evernode validator cluster. `maxVaultTvl`, `maxHourlyOutflowBps`, `OP_CSV` Taproot recovery leaves, and strict ASN/subnet diversity contain blast radius and eliminate single-point liveness/safety failures, but do not eliminate a colluding supermajority (`>= M` of `N` hosts). Always size `maxVaultTvl` conservatively relative to validator independence and reputation.

---

## License

Released under the [MIT License](LICENSE).
