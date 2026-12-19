<div align="center">

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/brand/logo-light.svg" />
  <img src="docs/brand/logo-light.svg" width="389" alt="SuperDex" />
</picture>

<br />
<br />

**Autonomous 10-chain liquidity on Evernode — 16 native assets (including native Monero `XMR` via `FROST-CLSAG` + `Bulletproofs+`), serverless terminal, zero smart contracts.**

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

**SuperDex** is a native cross-chain decentralized exchange running as a deterministic [HotPocket](https://docs.evernode.org/) BFT cluster on [Evernode](https://evernode.org/). Built directly on the lineage of [Everlink](https://github.com/XRPLNick/everlink) and [Sovereign Mesh](https://github.com/XRPLNick/evernode-sovereign-mesh), independent validator hosts unite an interleaved `CLOB`, a slip-based `AMM`, streaming sub-swaps, atomic multi-hop routing, a zero-backend Ed25519 Client SDK, and a static serverless web trading terminal across **10 native L1 blockchains** and **16 native & regulated assets** (`BTC`, `LTC`, `XMR`, `SOL`, `ALGO`, `NEAR`, `ADA`, `XRP`, `XAH`, `XLM`, `RLUSD`, `EVR`, `USDC_SOL`, `EURC_SOL`, `USDC_XLM`, `USDC_ALGO`) — settling directly from threshold `FROST` (`schnorr_FROST`, `ed25519_FROST`, `FROST-CLSAG`) and `MultiSig` L1 vaults with zero L1 smart contracts, zero price oracles, and two runtime dependencies.

> [!NOTE]
> **Verified Across 5 Public Mainnets — Including Native Monero `#XMR` (Clusters #2, #3, #4 & #5)** — Deployed across BGP-ASN-diverse Evernode Mainnet hosts including PKI-verified `evrPanel` Safe Enclaves (`verifiedEvrPanel=1`, `evrPanel v3.1` + `hpcore-0.6.6` canary) with permanently retired vault master keys (`lsfDisableMaster = true`), SuperDex settled live two-way native Monero `#XMR` swaps — including a live `3-of-4` **`FROST-CLSAG` + `Bulletproofs+`** 16-member RingCT v2 spend mined in Monero Mainnet block `#3,830,414` (`ADA → XMR`), `8…` stealth subaddress swaps into Cardano `ed25519_FROST` (`XMR → ADA`) and XRPL `3-of-4` MultiSign (`XMR → RLUSD`) — plus atomic multi-hop swaps (`EVR → BTC → RLUSD`, `ADA → XRP → RLUSD`), a `4-of-5` Bitcoin BIP-341 Taproot `schnorr_FROST` spend, live `PaymentChannel` → Everlink `ILP/STREAM` (`XRP → ADA` with RFC-39 STREAM receipts + threshold `PaymentChannelClaim` sweeps), and live `SuperDexKeeper` native-DEX cross-venue arbitrage. Inspect every transaction hash, host roster, and cryptographic receipt in [docs/proof.md](docs/proof.md).

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/brand/architecture-light.svg" />
  <img src="docs/brand/architecture-light.svg" width="100%" alt="SuperDex atomic cross-chain hybrid CLOB and slip-based AMM architecture across 9 native L1 blockchains on Evernode HotPocket BFT" />
</picture>

<br />

The entire exchange executes inside a single deterministic HotPocket round loop (`observe → processRound → save → submit → applyIntentResults`) with pure `BigInt` accounting, local-first Sovereign Mesh L1 verification, zero auxiliary HTTP signing servers, and only two runtime dependencies (`@noble/curves` and `hotpocket-nodejs-contract`). External L1 deposits enter consensus only after confirmation and NPL BFT voting, while outbound payouts are co-signed natively via threshold `FROST` or L1 `MultiSig`.

## Capabilities

| Capability | Design |
|---|---|
| **Hybrid CLOB + Slip AMM** | Interleaves a zero-gas price-time limit order book (`hpws`) with a THORChain-style slip-based constant-product AMM ($\text{fee}_{\text{slip}} = \lfloor \frac{\Delta x \cdot y_{\text{raw}}}{X + \Delta x} \rfloor$) so every swap automatically takes the superior marginal venue. |
| **Atomic Multi-Hop Router** | Routes memo-triggered L1 deposits, Monero `8…` subaddress swap intents, and WebSocket swaps across up to `maxHops` pools (`XMR → BTC → RLUSD`, `EVR → BTC → USDC_SOL`, `XRP → ADA → XLM`, `NEAR → USDC_SOL → RLUSD`) against cloned state — all hops satisfy `minAmountOut` or revert cleanly. |
| **Streaming Sub-Swaps** | Splits large trades across consecutive deterministic HotPocket rounds to cut slip fees and let arbitrageurs rebalance pools between sub-swaps. |
| **Zero-Backend SDK & Web Terminal** | Browser + Node ES2020 SDK ([`sdk/superdex-client.js`](sdk/superdex-client.js)) and static Swiss-Modernist terminal ([`web/index.html`](web/index.html)) with direct multi-validator `wss://` BFT quorum reads, client-side Ed25519 signing, and native wallet deep-link URIs for all 10 L1 chains (including `monero:` URIs & zero-polyfill CryptoNote Base58 validation). |
| **Threshold FROST, CLSAG & MultiSig** | RFC 9591 `schnorr_FROST` (`BTC`/`LTC` Taproot `P2TR`), `ed25519_FROST` (`SOL`, `ALGO`, `NEAR`, `ADA`), and 2-round threshold `FROST-CLSAG` + `Bulletproofs+` + Schnorr DLEQ key images (`XMR`) with per-share identifiable-abort blame, automatic quarantine, and deterministic `(lclSeqNo + attempt)` signer rotation. |
| **Everlink ILP/STREAM Clearing** | Zero-dependency RFC-27/29/31/39 `ILPv4/STREAM` OER clearing over `hpws` (`{"t":"claim"}`, `{"t":"ilp"}`, `{"t":"info"}`) with on-ledger `PaymentChannelCreate`/`PaymentChannelFund` BFT observation, dual-curve `EVLB` anti-front-running PayChannel binding, coalesced threshold `PayChannelClaim` sweeps, 58-byte RFC-39 STREAM receipts, and aggregated threshold-signed L1 payouts (`XRP → ADA`, `XAH → EVR → BTC → USDC_SOL`). |
| **Zero-Prefund Liquidity Aggregator** | Tier-2 JIT RFQ escrow (`state.rfqIntents`, `SDEX1:RFQ:...` & automatic overflow when internal pools are empty) across **all 10 chains & 16 assets**: permissionless Solvers aggregate external venues (`XrplNativeDexVenue`, `NearIntents1ClickVenue`, `ThorchainMayaVenue`, `SolanaJupiterVenue`, `PublicSpotOrderbookVenue` with 2-leg pivot routing), deliver `outputAsset` directly on L1 (`SDEX1:FILL:<id>` `<= 28B` or zero-footprint Monero intent-bound `tx_key` proofs), get verified by BFT validators (`verifyDirectDelivery`), pay `EVR` treasury fees, and slash griefing bonds on timeout. |
| **Native-DEX Arb & MM Keeper** | Permissionless pure-`BigInt` keeper ([`sdk/keeper.js`](sdk/keeper.js), [`scripts/run-keeper.js`](scripts/run-keeper.js)) reading live Xahau/XRPL L1 `book_offers`, posting two-sided `POST_ONLY` CLOB maker quotes anchored to L1 mid-price, and solving discrete optimal cross-venue arbitrage (`SuperDex` swap + zero-dep L1 `OfferCreate` / `OfferCancel`). |
| **Safe Enclave & `hpcore-0.6.6`** | Envelope-encrypts FROST & L1 key shares at rest (`AES-256-GCM` + `HKDF-SHA256`) using Docker Swarm `/run/secrets/superdex_kek` inside an isolated `--vol--keys` volume, verifies RSA-PSS `hostHardening` Integrity Checks (pinned AppArmor SHA-256 + `ptrace_scope=3` + optional SEV-SNP/TDX) via `--enclave-only` pre-lease host discovery & libsodium `crypto_box_seal_open` Swarm unlock (plus `--autonomous` `--seclevel--mid` zero-operator reboot auto-unlock), and handles `hpcore-0.6.6` `consensus_fallback` safely. |
| **Sovereign Mesh & Local-First Quorum** | First-class `Sovereign Mesh` 10-daemon loopback profile ([`config/superdex.config.sovereign-mesh.json`](config/superdex.config.sovereign-mesh.json), [`src/bridge/sovereign-mesh-profile.js`](src/bridge/sovereign-mesh-profile.js)) matching `127.0.0.1` / `*.local` (`bitcoind`, `litecoind`, `monerod :18081`, `xahaud`, `rippled`, `algod`, `stellar-core`, `cardano-node`, `solana-validator`, `neard`) and node-local `/run/secrets/superdex_rpc` credentials ahead of public RPC failovers, with multi-endpoint cross-verification (`crossVerifyEndpoints`). |
| **Deposit Intents & Token Guards** | Signed `register_deposit_intent` allocates dedicated Monero `8…` subaddresses (`refundAddr`-aware, 10-conf RingCT finality) and one-time intents for memo-less `BTC`/`LTC`/`NEAR` wallets; strict `mint`, `asaId`, `tokenContract`, and `issuer` verification defeats spoofed stablecoin deposits and XRPL `tfPartialPayment` attacks. |
| **Zero Oracles, Zero HTTP** | Prices strictly from capital-committed CLOB orders and AMM reserves after L1 confirmation; zero `http.createServer` or `net.createServer` listeners anywhere in `src/`. |
| **TVL, Velocity & 7-Day Succession** | Enforces hard `maxVaultTvl` auto-refunds, a sliding `20%/hr` (`maxHourlyOutflowBps`) outbound circuit breaker, UTXO/enote self-change replay defense (`BTC`/`LTC`/`ADA`/`XMR`), and immutable quorum-voted **7-day opt-out `Heir` succession**. |

## Supported Chains

10 native L1 blockchains and 16 native & regulated assets — all derived from a single dual-curve `FROST` DKG (`secp256k1` + `ed25519`), UNL-private Monero view-key sealing (`xmr-view.json`), and native L1 `MultiSign`:

| Chain | Assets | Custody & Settlement |
|---|---|---|
| **Bitcoin** | `BTC` | `t-of-n` RFC 9591 `schnorr_FROST` BIP-341 Taproot (`bc1p…` `P2TR`, `64 B` BIP-340 witness) with `2016`-block `OP_CSV` MAST recovery & multi-shard anti-CPFP UTXOs |
| **Litecoin** | `LTC` | `t-of-n` RFC 9591 `schnorr_FROST` Bech32m Taproot (`ltc1p…` / `tltc1p…` `P2TR`) with multi-shard UTXO management & self-change replay protection |
| **Monero** | `XMR` | Zero-dep RingCT v2 (`RCTTypeBulletproofPlus`, 16-member `CLSAG`, `view_tag`, 8B `ecdhInfo`), UNL-private sealed view key (`keyDir/xmr-view.json`), deterministic `8…` subaddress swap intents, Schnorr DLEQ distributed key images, 2-round `t-of-n` `FROST-CLSAG` with blame/rotation, 10-conf maturity, and multi-shard enote splitting (`monerod :18081`) |
| **Solana** | `SOL` · `USDC_SOL` · `EURC_SOL` | Zero-dep Legacy binary wire codec, off-curve ATA PDA derivation, `CreateIdempotent` + `TransferChecked` + `SPL Memo`, BFT-voted finalized blockhash, and `t-of-n` `ed25519_FROST` (live Devnet `sigVerify: true` verified) |
| **Algorand** | `ALGO` · `USDC_ALGO` | Zero-dep canonical key-sorted MsgPack codec, 58-char SHA-512/256 checksum addresses, `pay` + `axfer` (`ASA #31566704` + 0-amount ASA opt-in), and `t-of-n` `ed25519_FROST` |
| **NEAR Protocol** | `NEAR` (+ NEP-141) | Zero-dep 64-hex implicit Ed25519 account & Borsh wire codec (`Action::Transfer` with exact yoctoNEAR scaling & NEP-141 `ft_transfer`), BFT-voted nonce/blockhash, and `t-of-n` `ed25519_FROST` |
| **Cardano** | `ADA` | Native Conway-era CBOR (`#6.258` set tagging), CIP-19 Bech32 enterprise vaults, Blake2b-224/256, CIP-20 metadata chunking, and `t-of-n` `ed25519_FROST` signing |
| **XRPL** | `XRP` · `RLUSD` | Zero-dep canonical binary serializer, 40-char hex IOU decoding (`524C555344…` NYDFS-regulated RLUSD), `SMT\0` `SignerListSet` + irreversible `asfDisableMaster`, and `CLM\0` PayChannel claims |
| **Xahau** | `XAH` · `EVR` | Native `SMT\0` `SignerListSet` + irreversible `asfDisableMaster`, `EVR` trust-line settlement, and self-funding Evernode compute lease management |
| **Stellar** | `XLM` · `USDC_XLM` | Zero-dep StrKey & XDR `TransactionEnvelope` MultiSign codec (`ChangeTrust` op `6`, `Payment` for Circle `USDC`, and `SetOptions` `masterWeight=0`) |

## Live Mainnet Proofs

| Proof | Route / Mode | Inbound L1 Deposit | Outbound Threshold-Signed Payout |
|---|---|---|---|
| **All-in-One UI + `XLS-55d Remit`** | `EVR → XMR` & `XMR → EVR` (Cluster #7 Evernode-hosted UI, `$0` vaults, atomic `0 XAH` activation) | `0.004 EVR` [`D00E9A79…`](https://xahauexplorer.com/en/tx/D00E9A79361F614FD4256FAD935AE4EFD10420DEF8B80A0924407CA562277575) (`#27941461`) · `0.000158 XMR` [`fa975f54…`](https://xmrchain.net/tx/fa975f547a031b3b1e3730fa96c3f7ebf66b14afaa947132465bed570773eb63) (`#3831242`) | `0.000001533803 XMR` [`4150ed4f…`](https://xmrchain.net/tx/4150ed4f3238d47243c26512fa3a668ff3073110fa846ab80c25202bdac7200d) (`10/10` confs) · `Remit` [`8e0298a1…`](https://xahauexplorer.com/en/tx/8e0298a1a276acbae9f7fcb7158d46e7a7f29cae1472a8db809251843a992b03) (`1.70 XAH` + `0.018875 EVR` activating `rf5m7r…6r9f`) |
| **Zero-Prefund Aggregator + Safe Enclave** | `EVR → XMR` (Cluster #6 `evrPanel v3.1`, `vaultTotals.XMR = 0`, `100%` KEK-sealed) | `0.004 EVR` — [`9B7C6CA4…`](https://xahauexplorer.com/en/tx/9B7C6CA4D2400D61E381378A220F81A4A5A8DB046D252BC31CA6DEC28DBBBE23) (`#27921387`, `rfq-y-1`) | `0.000001475726 XMR` — [`baed5cc4…`](https://xmrchain.net/tx/baed5cc4521438adc9347a63dafb30eb0ad864459d2b8ca7136e1d44e407b6b1) (`#3830534`, `ringSize 16`, `10/10` confs BFT-settled, `10/10` & `15/15` KEK-encrypted keys) |
| **Monero FROST-CLSAG** | `ADA → XMR` (Cluster #5 `evrPanel`) | `1.5 ADA` — [`54777440…`](https://cardanoscan.io/transaction/547774402b894b9cd693f526ffee9a109dc298cdb96289aae2a7bb672078c99f) (Conway CBOR) | `0.00081834375 XMR` — [`a3bd24cc…`](https://xmrchain.net/tx/a3bd24cc0f9cf8f3b8f3004a086a2ea158505dfc639785e71b0dd818dd45a8d9) (`#3830414`, `3-of-4` `FROST-CLSAG` + `Bulletproofs+`, `ringSize 16`) |
| **Monero `8…` Subaddresses** | `XMR → ADA` & `XMR → RLUSD` | `0.001 XMR` [`b67a87e4…`](https://xmrchain.net/tx/b67a87e4e6d1dbf565243a9ef2754e552e80ba0b5e4509317b722b13a4543f65) (`#3830404`) · [`7f4b738d…`](https://xmrchain.net/tx/7f4b738d0a62b91bdabba945e7dd355bf58d5b3c321329acded346c1bad27ff1) (`#3830366`) | `1.5 ADA` [`914c619f…`](https://cardanoscan.io/transaction/914c619f8f234a0eab13c8f6797ce039326ba8276f0a089aef9cc40d7cd929dd) (`3-of-4` `ed25519_FROST`) · `0.05 RLUSD` [`99CC75C0…`](https://xrpscan.com/tx/99CC75C0EA7537D51F612189B37578E6AA2BB5D19F63A052C17631E98BE0B772) (`3-of-4` MultiSign) |
| **Everlink ILP/STREAM** | `XRP → ADA` (Cluster #4 `evrPanel`) | `PayChannelCreate` [`5017248E…`](https://xrpscan.com/tx/5017248EFBEB2C70E2DD599215CCEB67371825861DA97406FA53C6FDFA0BF05B) · `3/3` RFC-39 pkts | `PayChannelClaim` [`E68A6EAD…`](https://xrpscan.com/tx/E68A6EAD662F91C9CB56FFAFB2DE779ACCBF051DF67ADD810A8F06DA026D466C) · `1.757395 ADA` [`8a36e45c…`](https://cardanoscan.io/transaction/8a36e45c7884b8b968053971d4dcacee12a2e9a67eea22e72f799b8d1eacf555) (`ed25519_FROST`) |
| **Native-DEX Keeper** | `XRP/RLUSD` Arb + `POST_ONLY` MM | Live XRPL `book_offers` (`mid 0.7656`, `+11,139 bps`) | XRPL L1 `OfferCreate` [`FC7B9C0B…`](https://xrpscan.com/tx/FC7B9C0BB641F4FF44F04830CE2CCEBDC9E9C1F48F3B8FB6945E33FFDBB2D9D1) (`tesSUCCESS`, pool `3.00 → 1.75`) |
| **4-of-5 PayChannel Sweeps** | Xahau & XRPL `5-ASN` Canaries | Xahau [`8E6DD400…`](https://xahauexplorer.com/en/tx/8E6DD400172F7CE35D81E196E12F126931B0E757888DB02884E3F93DCC5981B0) · XRPL [`D4304E1B…`](https://xrpscan.com/tx/D4304E1BD7714459D0AD7DB25678C8E51A8EBB49A06D3D91964C38FCA057193C) | Xahau [`F3C49BC4…`](https://xahauexplorer.com/en/tx/F3C49BC424B7DB7F781B168DEA03127C93C82ECA79DAC2A534C96BAEF83D9C41) · XRPL [`AD2B966C…`](https://xrpscan.com/tx/AD2B966C7F6DBE4FA1B4AB43E38CD2794640CF29285793558EE18F6B30517C6D) (`4-of-5` MultiSign) |
| **Multi-Hop #1** | `EVR → BTC → RLUSD` | `0.25 EVR` — [`A00D0047…`](https://xahauexplorer.com/en/tx/A00D0047BD842C543F46CF7FC18F42E8534C621C36381762B7315A3DBB87A54B) (`#27903778`) | `0.175727 RLUSD` — [`026E9A4F…`](https://xrpscan.com/tx/026E9A4F3C8321844C2D1F227ECBBD2DB9E6B325C1E11B9F2281B70ACD9BD3D8) (`4-of-5` MultiSign) |
| **Multi-Hop #2** | `ADA → XRP → RLUSD` | `3.0 ADA` — [`d5fb9d7b…`](https://cardanoscan.io/transaction/d5fb9d7b5b24dffc363219aaa74dcac9ce2675f3110f3110294ee1e811e62616) (Conway CBOR) | `0.158091 RLUSD` — [`8FE26D0C…`](https://xrpscan.com/tx/8FE26D0CFB8E012B791D3DF54DB36E970BAD2DF5045AD229D3D65B105184069E) (`4-of-5` MultiSign) |
| **Cardano FROST** | `XRP → ADA` | `1.0 XRP` — [`EF24C0E0…`](https://xrpscan.com/tx/EF24C0E0C72E2ACE82B6E66036768F2F0AC237E668F2AA9E3325B86BFDB0B01C) (`#109048657`) | `3.058679 ADA` — [`e8d58687…`](https://cardanoscan.io/transaction/e8d5868732eedf80a7dc7431c238e281882a68f05f4699eb1a94fbb3fe651474) (`4-of-5` `ed25519_FROST`) |
| **Bitcoin Taproot** | `BTC` `P2TR` Vault | `11,500 sats` — [`1c202139…`](https://mempool.space/tx/1c202139a8aa0c44c4ed432abdc5d173d19e3a84f3e14d5770ac4143141b0f17) | `2,000 sats` — [`6556c7a5…`](https://mempool.space/tx/6556c7a534b60dcea032e83da5a62da5e39fb99242c9c5b43013fc1c98c839df) (`64 B` `schnorr_FROST`) |
| **Hybrid CLOB + AMM** | `EVR/XAH` (Cluster #2) | `100k` CLOB + `50.9k` AMM interleaved fill | `0.15 EVR` [`7A98A0E9…`](https://xahauexplorer.com/en/tx/7A98A0E92CF0CBD11180FF15746D67F68EB9E793584CD39C428133AFF3919390) · `0.20 XAH` [`1CFEEACD…`](https://xahauexplorer.com/en/tx/1CFEEACD605C601D28DD6BAAF4A92AD2C7A96BBDDAC82AD15AD56D867F0D0F46) |
| **Key Retirement** | `XAH` & `XRP` Vaults | `SignerListSet`: [`3824D289…`](https://xahauexplorer.com/en/tx/3824D289B4DB354C766FDBB326F944B9FD8770516D0FFCBA589F4152F3F74CF7) · [`8C1E70AF…`](https://xrpscan.com/tx/8C1E70AF974092D9AACAA59048AF5F4F6AE8AF824C2823D87DA7C45C2291D103) | `asfDisableMaster`: [`ABB3D7A1…`](https://xahauexplorer.com/en/tx/ABB3D7A147C52859A58D346C22DB4E7A79FCD9DD0822031514DC733D7B7512F0) · [`E0F35385…`](https://xrpscan.com/tx/E0F3538541160B6417126AD04A785584AFBBF5A2F6761C0F56A7E884DFAC7077) (`lsfDisableMaster = true`) |

Full verification walkthrough and secret-free JSON receipts: [docs/proof.md](docs/proof.md) · [`proofs/`](proofs/).

## Quickstart

### Spin Up Your Own All-in-One SuperDex on Evernode Mainnet (1 Command)

Anyone can clone this repository and launch a complete, sovereign cross-chain SuperDex on Evernode Mainnet — **including the Website Trading Terminal (`/`), Private Operator Dashboard (`/operator`), Safe Enclave encrypted custody, Shared Solver Federation (`/api/federation/*`), and the autonomous 12-chain Zero-Prefund JIT Liquidity Aggregator Solver** — hosted directly on your Evernode validators over Let's Encrypt HTTPS (no external web servers or third-party hosting required):

```bash
git clone https://github.com/XRPLNick/superdex.git
cd superdex
npm install
npm run up -- --mode evernode
```

1. **First run**: Automatically generates encrypted `0o600` operator wallets and prints **one single Xahau Mainnet funding address** (`~22 XAH` recommended upfront for the full **14-day / `336`-moment** default lease across `7-of-10` validators, or `>= 3.25 XAH` to launch immediately with adaptive lease runway and extend in-place anytime via `npm run lease:extend` — no separate `EVR`, `XMR`, `BTC`, or `SOL` vault pre-funding required).
2. **Second run (`npm run up -- --mode evernode`)**:
   - Auto-sets your `EVR` trustline, auto-activates your Xahau entry vault, and automatically buys required `EVR` on the Xahau Mainnet Native DEX.
   - Leases **10 BGP-ASN-diverse PKI-verified `evrPanel` Safe Enclave hosts (`7-of-10` production BFT quorum by default with `f = 3` fault tolerance, 14-day / `336`-moment default lease with automatic background lease renewal, `--days <N>` up to `180` days, `--quorum-profile sovereign` for `5-of-7`, `--quorum-profile compact` for `4-of-5`, `--quorum-profile standard` for `3-of-4`, or `--quorum-profile canary` for `2-of-2`)**, verifies CA-trusted TLS and `gp_tcp_port`, uploads the all-in-one bundle, seals per-validator 32-byte KEKs directly into kernel `tmpfs` (`/dev/shm`), and locks private BFT quorum.
   - Serves the full **Public Trading UI** (`https://<evernode-host>:<gp_tcp_port>/`) with out-of-the-box **Direct `$0`-Float Pass-Through Execution** (Xahau DEX, XRPL DEX, Solana Jupiter, Stellar SDEX, NEAR Intents 1Click & THORChain), offline SVG QR codes & atomic Xahau `Remit` (`XLS-55d`) wallet onboarding, plus your SHA-256 token-gated **Railway-style Private Operator Dashboard** (`https://<evernode-host>:<gp_tcp_port>/operator` — live **Lease Shutoff Countdown**, **EVR Fuel Runway**, automatic **Shutoff & Low-EVR Webhook / Browser Alerts**, Architecture topology canvas, Service Inspector drawer, Observability metrics, live Logs, and `⌘K` Command Palette).
   - Publishes a signed **Xahau On-Chain Cluster Discovery Beacon** so external solvers running `npm run solver` automatically discover and quote your cluster with zero manual peer setup, and runs the built-in **Zero-Prefund JIT Liquidity Aggregator & Shared Solver Federation Mesh** (`SuperDexJitSolver` / `FederatedSolverMesh`) exposing `/api/federation/rfqs` & Ed25519-verified `/api/federation/announce`.

```bash
# Optional flags & operator commands
npm run up -- --mode evernode                                     # Default 7-of-10 BFT quorum + 14-day (336-moment) lease
npm run up -- --mode evernode --days 30                           # Launch with 30-day (720-moment) validator leases
npm run up -- --mode evernode --quorum-profile sovereign          # 5-of-7 BFT quorum (f=2 fault tolerance)
npm run up -- --mode evernode --quorum-profile compact            # 4-of-5 BFT quorum (f=1 fault tolerance)
npm run up -- --mode evernode --quorum-profile canary             # 2-of-2 low-reserve dev canary
npm run up -- --mode evernode --federation-peers https://peer1:30333,https://peer2:34231
npm run up -- --mode evernode --teardown                          # Terminate leases & reclaim XAH reserves
npm run lease:extend                                              # Extend all active Evernode validator leases (+14 days default)
npm run solver                                                    # Join Federated Solver Mesh (auto-discovers clusters on Xahau)
npm run up                                                        # Instant local sandbox terminal (< 2s)
npm run operator                                                  # Local Private Operator Dashboard (/operator)
npm run check-update                                              # Check XRPLNick/superdex for GitHub updates
npm run update                                                    # Pull latest commit & rebuild sealed contract + web UI
```

### Install, Test & Build

```bash
npm install
npm test                  # Full unit, 12-chain crypto (incl. Monero FROST-CLSAG + Bulletproofs+, ZEC, DASH), Xahau Remit, QR SVG, Zero-Prefund JIT Aggregator, Safe Enclave & red-team suite
npm run demo              # End-to-end 5-of-7 deterministic simulation
npm run keeper -- --quote EVR/XMR --amount 100000000         # Multi-venue 18-asset aggregator quote dry-run
npm run keeper -- --solve-rfq --cluster deploy/mainnet/out/cluster.mainnet.json --wallets deploy/mainnet/out/wallets.mainnet.json --auto-source
npm run build:sashimono   # Sealed Node-20 bundle + deterministic Sashimono bundle.zip
npm run build:web         # Zero-Node-polyfill browser bundle -> web/superdex-browser.js
```

### Docker Image (GitHub Container Registry)

Every push to `main` and every `v*.*.*` tag builds, smoke-tests, and publishes a live `linux/amd64` Docker image to GitHub Packages at `ghcr.io/xrplnick/superdex`:

```bash
# Run the web terminal & operator dashboard daemon on port 8420
docker pull ghcr.io/xrplnick/superdex:latest
docker run --rm -p 8420:8420 ghcr.io/xrplnick/superdex:latest

# Or invoke the multi-cluster JIT solver CLI inside the same image
docker run --rm \
  -v "$(pwd)/solver-data:/data/solver-state" \
  -e SUPERDEX_KEEPER_SECRET_HEX="$SUPERDEX_KEEPER_SECRET_HEX" \
  ghcr.io/xrplnick/superdex:latest \
  node scripts/run-keeper.js --solve-rfq \
    --wallets /data/solver-state/wallets.json \
    --state-dir /data/solver-state \
    --federation-peers https://cluster-a.example:30333,https://cluster-b.example:30333
```

### Multi-Cluster `FederatedSolverMesh`, Persistent Reservations & Distributed Stores

Run **one** `FederatedSolverMesh` process against any number of SuperDex clusters rather than launching multiple uncoordinated solver processes against the same L1 wallet file:

- **Persistent `0600` Reservations & Fail-Closed Corruption Pause (`AtomicFileReservationStore`)**: `SolverQuoteResponder` saves active commitments atomically (`tmp` -> `0600` -> `rename`) into `<stateDir>/solver-reservations-<scopeKey>.json` keyed by wallet/solver scope, prunes expired entries on startup, and promotes quoted reservations to `locked` / `delivery_submitted` holds until BFT settlement completes or expires. If an existing reservation file cannot be read, parsed, or schema-validated, the store throws `RESERVATION_STORE_CORRUPTED`, refuses all overwrites, and `SolverQuoteResponder` **pauses quoting (`quotingPaused = true`)** so live inventory cannot be over-committed while in-flight locked swaps finish settling. Operators recover safely via `recoverCorruptedStore({ intentsByCluster })`, which archives the damaged file to `*.corrupt-<ts>.bak` (`0600`), re-adopts live `locked`/`delivery_submitted` BFT intents, and then resumes quoting.
- **Cross-Instance Wallet Lock (`WalletScopedLock`)**: Before quoting or solving, `--solve-rfq` and `npm run up -- --mode evernode` acquire an exclusive `0600` lockfile (`solver-wallet-<scopeKey>.lock`) backed by PID liveness and a heartbeat lease (`SOLVER_WALLET_LOCKED` on live contention; automatic reclamation after an abrupt crash).
- **Atomic Distributed Inventory Coordination (`tryReserve` & `createCasReservationStore`)**: Multi-server liquidity providers using a shared database (`shared: true`) **must** perform check-and-reserve atomically inside a database transaction (`tryReserve({ scopeKey, reservation, spendableByAsset, maxActiveReservations, nowMs })`) to prevent simultaneous cross-server double-reservation; `SolverQuoteResponder` fails closed (`non_transactional_shared_store`) if a `shared: true` store lacks `tryReserve`. Use either:
  - A direct SQL transaction (`BEGIN` -> `SELECT pg_advisory_xact_lock(...)` / `SELECT ... FOR UPDATE` -> `NUMERIC(78,0)` sum check -> `INSERT` -> `COMMIT`), or
  - `createCasReservationStore({ loadVersioned, saveVersioned })` over Redis `WATCH`/`MULTI`/`EXEC`, DynamoDB `ConditionExpression`, or versioned SQL rows — providing exact arbitrary-precision `BigInt` atomic `tryReserve` without 53-bit Lua float precision loss:

```js
const { FederatedSolverMesh, createCasReservationStore } = require('./sdk/keeper');

// Option A: Optimistic CAS store (Redis WATCH/MULTI/EXEC, Postgres version column, DynamoDB)
const sharedReservationStore = createCasReservationStore({
  async loadVersioned(scopeKey) { /* return { version, reservations } */ },
  async saveVersioned(scopeKey, expectedVersion, nextReservations) { /* atomic CAS -> boolean */ },
});

// Option B: Direct SQL transaction store implementing tryReserve(...)
// const pgStore = { shared: true, loadAll, tryReserve, upsert, remove, pruneExpired, close };

const mesh = new FederatedSolverMesh({
  secretKeyHex: process.env.SUPERDEX_KEEPER_SECRET_HEX,
  router,
  wallets,
  chainStateProvider,
  deliveryExecutor,
  peerUrls: [
    'https://cluster-us.example:30333',
    'https://cluster-eu.example:34231',
    'https://cluster-ap.example:31400',
  ],
  minRemoteQuorumThreshold: 7,
  reservationStore: sharedReservationStore, // or omit & pass stateDir for atomic 0600 JSON
});

await mesh.quoteResponder.init();
mesh.startQuoteResponder();
await mesh.runCycle();
```

### Local, Testnet & Advanced Staged Deployments

```bash
npm run deploy:local                                    # Real 5-node C++ hpcore Podman cluster E2E
npm run deploy:testnet:verify                           # 5-node hpcore + bitcoind + XRPL/Xahau/Stellar Testnets
npm run evernode:hosts -- --network mainnet --count 7           # Xahau Registry discovery + BGP ASN/subnet audit
npm run evernode:hosts:enclave -- --network mainnet --count 7   # Filter strictly to RSA-PSS attested Safe Enclave hosts
```

## Packages

| Directory | Contents |
|---|---|
| [`src/core/`](src/core/) | Pure `BigInt` math (`amounts.js`), slip-based `AMM`, price-time `CLOB`, atomic multi-hop `matcher.js`, `vaults.js` (`BTC`/`LTC`/`ADA`/`XMR` UTXO & enote shards, asset resolution, breakers), and deterministic `superdex.js` state machine |
| [`src/chains/`](src/chains/) · [`src/crypto/`](src/crypto/) | BIP-341 Taproot `BTC`/`LTC` (`bitcoin-taproot.js`), Monero RingCT v2 / `Bulletproofs+` / `FROST-CLSAG` (`monero.js`), Solana Legacy/SPL/ATA (`solana.js`), Algorand MsgPack/ASA (`algorand.js`), NEAR Borsh/NEP-141 (`near.js`), Conway `#6.258` CBOR (`cardano.js`), XRPL/Xahau/Stellar + dual-curve `EVLB`/`CLM\0` codecs (`tx-codecs.js`), zero-dep RFC-27/29/31/39 `ILP/STREAM` OER codec (`ilp-stream.js`), RFC 9591 `schnorr_FROST` + `ed25519_FROST` (`frost.js`), and Safe Enclave envelope crypto + attestation (`enclave.js`) |
| [`src/bridge/`](src/bridge/) | 10-chain NPL DKG, private XMR view-key sealing & `FROST`/`FROST-CLSAG` orchestration (`npl-bus.js`, `mesh-bridge.js`), IPv4 `/16` / IPv6 `/48` / ASN quorum guard, `Sovereign Mesh` 10-daemon loopback profile (`sovereign-mesh-profile.js`), and local-first multi-provider L1 RPC adapters (`rpc-adapters.js`) |
| [`sdk/`](sdk/) · [`web/`](web/) | Universal browser + Node Ed25519 Client SDK & BFT quorum reader ([`sdk/superdex-client.js`](sdk/superdex-client.js)), permissionless Xahau/XRPL Native-DEX Arbitrage & Market-Maker Keeper ([`sdk/keeper.js`](sdk/keeper.js)), and static Swiss-Modernist serverless trading terminal ([`web/index.html`](web/index.html), [`web/superdex-browser.js`](web/superdex-browser.js)) |
| [`config/`](config/) · [`scripts/`](scripts/) | Hardened `hp.cfg.override`, 10-chain / 16-asset & Sovereign Mesh loopback config templates (`superdex.config.sovereign-mesh.json`), deterministic contract bundler (`build-contract.js`), browser bundler (`build-web.js`), and keeper CLI (`run-keeper.js`) |
| [`deploy/`](deploy/) | Local Podman `hpcore`, Testnet compose stack, Sashimono bundler, `--enclave-only` host discovery, master-key retirement, and Mainnet lifecycle & Cluster #4–#6 proof runners |
| [`sim/`](sim/) · [`test/`](test/) | 5-of-7 in-process cluster simulator (`npm run demo`) and 60-test unit, 10-chain crypto (incl. live Monero Mainnet HF16 RingCT v2 + `FROST-CLSAG` + `Bulletproofs+`), Zero-Prefund JIT Aggregator, Everlink ILP/STREAM, Native-DEX Keeper, Sovereign Mesh, Safe Enclave, multi-hop, SDK, and red-team regression suite (`npm test`) |
| [`proofs/`](proofs/) · [`docs/`](docs/) | Machine-readable Mainnet receipts, verification guide ([docs/proof.md](docs/proof.md)), and Swiss-Modernist brand assets ([docs/brand/](docs/brand/)) |

## Documentation

| Guide | Topics |
|---|---|
| [Mainnet Verification](docs/proof.md) | Validator rosters, retired vault proofs, and explorer links across Monero, Xahau, XRPL, Cardano, and Bitcoin |
| [Cluster #7 Bidirectional Evernode-Hosted UI + `XLS-55d Remit` Receipt](proofs/mainnet-cluster7-bidirectional-evr-xmr-proof.json) | Machine-readable Cluster #7 JSON receipt (both `0.004 EVR → XMR` and `0.000158 XMR → EVR` initiated through the Evernode-hosted UI with `$0` vaults, `10/10` Monero confs, and atomic `XLS-55d Remit` activating `0 XAH` wallet `rf5m7rgeck5eEkbcAUb8us6Xe6iER46r9f`) |
| [Cluster #6 Safe Enclave + Zero-Prefund `EVR → XMR` Receipt](proofs/mainnet-cluster6-enclave-zero-prefund-evr-xmr-proof.json) | Machine-readable Cluster #6 JSON receipt (`100%` mandatory KEK + isolated Docker volumes + `AES-256-GCM-HKDF-SHA256` encrypted key files, `evrPanel v3.1` AppArmor/Yama verification, and live zero-prefund `EVR → XMR` Mainnet swap with `vaultTotals.XMR = 0`) |
| [Cluster #5 Monero FROST-CLSAG Receipt](proofs/mainnet-cluster5-enclave-monero-frost-clsag-proof.json) | Machine-readable Cluster #5 JSON receipt (`evrPanel` Safe Enclave, `ADA → XMR` `3-of-4` `FROST-CLSAG` + `Bulletproofs+`, `XMR → ADA` `ed25519_FROST`, and `XMR → RLUSD` `3-of-4` MultiSign) |
| [Cluster #4 Enclave + ILP + Keeper Receipt](proofs/mainnet-cluster4-enclave-everlink-keeper-proof.json) | Machine-readable Cluster #4 JSON receipt (`evrPanel` Safe Enclave, Everlink `ILP/STREAM` `XRP → ADA`, `PayChannelClaim` sweeps, and `SuperDexKeeper` `XRP/RLUSD` arbitrage) |
| [4-Chain Live Swaps Receipt](proofs/mainnet-4chain-live-swaps-proof.json) | Machine-readable Cluster #3 JSON receipt (`EVR → BTC → RLUSD`, `ADA → XRP → RLUSD`, `ed25519_FROST`, `schnorr_FROST`) |
| [Xahau Hybrid CLOB+AMM Receipt](proofs/mainnet-xahau-hybrid-clob-amm-proof.json) | Machine-readable Cluster #2 JSON receipt (`EVR/XAH` interleaved CLOB + AMM fills & 4-of-5 payouts) |
| [Brand Standards](docs/brand/README.md) | Atomic `S`-Nexus geometry, Sovereign Emerald palette, Geist logotype outlines, and trilogy brand system |
| [Hardened HotPocket Config](config/hp.cfg.override) | Private NPL & consensus P2P lockdown (`msg_forwarding: false`, `peer_discovery.enabled: false`, rate limits) |

> [!WARNING]
> **Experimental Research Software & Honest Security Bound** — SuperDex has **not** undergone a formal third-party security audit and was verified live using micro-TVL canary funds. Native L1 threshold custody (`7-of-10` default / `5-of-7` / `4-of-5`) depends on an honest supermajority of independent Evernode validators: `maxVaultTvl`, `maxHourlyOutflowBps`, `OP_CSV` recovery leaves, and strict ASN/subnet diversity contain blast radius, and evrPanel Safe Enclave (`authz.py`, AppArmor/Yama `ptrace_scope=3`, Swarm `--autolock`, and `/run/secrets/superdex_kek` envelope sealing) closes casual/remote host-admin snooping — while full protection against adversarial bare-metal/hypervisor root access additionally requires hardware Confidential Compute (`AMD SEV-SNP` / `Intel TDX`, enforceable via `--require-tee`). Size `maxVaultTvl` conservatively and never deposit funds you cannot afford to lose.

## License

MIT — see [LICENSE](LICENSE).
