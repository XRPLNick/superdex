# Mainnet Verification & Cryptographic Receipts

Every swap, vault master-key retirement, and threshold-signed L1 payout below was executed live on **Monero (`XMR`), Xahau, XRPL (`RLUSD`), Cardano, and Bitcoin Mainnets** by independent BGP-ASN-diverse Evernode HotPocket validator hosts. No private logs are required — every transaction hash below can be verified directly on public L1 block explorers.

Full machine-readable, secret-free JSON receipts:
- **Cluster #6 (`evrPanel` Safe Enclave 100% Encrypted Key Storage + Zero-Prefund `EVR → XMR` Aggregator Swap Proof):** [`proofs/mainnet-cluster6-enclave-zero-prefund-evr-xmr-proof.json`](../proofs/mainnet-cluster6-enclave-zero-prefund-evr-xmr-proof.json) (`completedAt: 2026-12-18T09:41:07.000Z`)
- **Cluster #5 (`evrPanel` Safe Enclave + Native Monero `#XMR` `3-of-4` `FROST-CLSAG` + `Bulletproofs+` Proof):** [`proofs/mainnet-cluster5-enclave-monero-frost-clsag-proof.json`](../proofs/mainnet-cluster5-enclave-monero-frost-clsag-proof.json) (`completedAt: 2026-12-18T05:36:28.760Z`)
- **Cluster #4 (`evrPanel` Safe Enclave + Everlink ILP/STREAM + Native-DEX Keeper Proof):** [`proofs/mainnet-cluster4-enclave-everlink-keeper-proof.json`](../proofs/mainnet-cluster4-enclave-everlink-keeper-proof.json) (`completedAt: 2026-12-18T02:19:13.896Z`)
- **Cluster #3 (4-Chain Multi-Hop & FROST Proof):** [`proofs/mainnet-4chain-live-swaps-proof.json`](../proofs/mainnet-4chain-live-swaps-proof.json) (`verifiedAt: 2026-12-17T11:42:30.860Z`, total Evernode lease cost `0.003956 EVR`)
- **Cluster #2 (Xahau Hybrid CLOB + AMM Proof):** [`proofs/mainnet-xahau-hybrid-clob-amm-proof.json`](../proofs/mainnet-xahau-hybrid-clob-amm-proof.json) (`verifiedAt: 2026-12-17T09:23:11.038Z`, total Evernode lease cost `0.001644 EVR`)

> [!NOTE]
> After recording and verifying all on-ledger receipts, micro-TVL canary liquidity pools and payment channels were unwound/closed cleanly and all temporary Evernode Mainnet leases were terminated.

---

## 1. Cluster #3 Validator Roster (5 Distinct BGP ASNs · 3 Countries)

Sealed contract bundle SHA-256 (`codeHash`): `661c0a10e205d9e2bfc2cb2e87136ee68b6fcec2c89c4508ecf1ca961972ccc8` · Quorum: **`4-of-5`** (`5/5` `voteStatus = synced`, `clusterLocked = true`, `lclSeqNo = 587`).

| # | Evernode Host Domain | BGP ASN | Country | Final Status |
|---|---|---|---|---|
| 1 | `brittec5.com` | `AS11878` | `US` | `synced` · `lclSeqNo 587` |
| 2 | `evernode6.cosecant.info` | `AS8560` | `US` | `synced` · `lclSeqNo 587` |
| 3 | `2h121.grosdarz.fr` | `AS12322` | `FR` | `synced` · `lclSeqNo 587` |
| 4 | `ipa.evirtuall.com` | `AS12876` | `FR` | `synced` · `lclSeqNo 587` |
| 5 | `dunroamin.carolex.nl` | `AS33915` | `NL` | `synced` · `lclSeqNo 587` |

---

## 2. Native L1 Vaults & Master-Key Retirement

| Chain | Vault Address | Threshold Custody | Master-Key Retirement Proof |
|---|---|---|---|
| **Bitcoin** | `bc1pp4efvjjmtq3rwgz5m8ne0h3dwvemkfjkuluc6vns769nttfvklwq5ecklk` | `4-of-5` BIP-341 Taproot `schnorr_FROST` + `2016`-block `OP_CSV` MAST | Native key-path threshold key (no single master key exists) |
| **Cardano** | `addr1vye8r7k08wdx3jx0xv60d8s25c744clcypwc5seqe3sfzccqltknp` | `4-of-5` RFC 9591 `ed25519_FROST` Conway CBOR (`#6.258`) | Aggregate pubkey `5d6e9525…e2184d` (no single master key exists) |
| **Xahau** | [`rav1YoqiMGQhhSKAKDEPoqbDHkNoFYNJPL`](https://xahauexplorer.com/en/account/rav1YoqiMGQhhSKAKDEPoqbDHkNoFYNJPL) | `4-of-5` Native `SignerListSet` | `SignerListSet` [`3824D289…`](https://xahauexplorer.com/en/tx/3824D289B4DB354C766FDBB326F944B9FD8770516D0FFCBA589F4152F3F74CF7) · `asfDisableMaster` [`ABB3D7A1…`](https://xahauexplorer.com/en/tx/ABB3D7A147C52859A58D346C22DB4E7A79FCD9DD0822031514DC733D7B7512F0) (`Flags = 1048576`, `lsfDisableMaster = true`) |
| **XRPL** | [`r6r7PHti3dYeFRZeTH4uDyMuDPEkWF41n`](https://xrpscan.com/account/r6r7PHti3dYeFRZeTH4uDyMuDPEkWF41n) | `4-of-5` Native `SignerListSet` | `SignerListSet` [`8C1E70AF…`](https://xrpscan.com/tx/8C1E70AF974092D9AACAA59048AF5F4F6AE8AF824C2823D87DA7C45C2291D103) · `asfDisableMaster` [`E0F35385…`](https://xrpscan.com/tx/E0F3538541160B6417126AD04A785584AFBBF5A2F6761C0F56A7E884DFAC7077) (`Flags = 1048576`, `lsfDisableMaster = true`) |
| **Stellar** | `GDDE4VJO5Y47LLBAOEL4ZMK2E3QRM3AMJ7XGPJIMF62GXUMVPFY6FUJB` | `4-of-5` XDR `SetOptions` (`masterWeight=0`) | Vault address derived & configured for 5 validator signers |

---

## 3. Verified Live Mainnet Swaps & Threshold Payouts

### Multi-Hop Swap #1 — `EVR → BTC → RLUSD`
- **Inbound Deposit (Xahau):** `0.25 EVR` — [`A00D0047BD842C543F46CF7FC18F42E8534C621C36381762B7315A3DBB87A54B`](https://xahauexplorer.com/en/tx/A00D0047BD842C543F46CF7FC18F42E8534C621C36381762B7315A3DBB87A54B) (ledger `#27903778`, `tesSUCCESS`)
- **Outbound Payout (XRPL):** `0.175727 RLUSD` (`524C555344...`) — [`026E9A4F3C8321844C2D1F227ECBBD2DB9E6B325C1E11B9F2281B70ACD9BD3D8`](https://xrpscan.com/tx/026E9A4F3C8321844C2D1F227ECBBD2DB9E6B325C1E11B9F2281B70ACD9BD3D8) (ledger `#109049145`, `4` signers, `SigningPubKey=""`, `tesSUCCESS`)

### Multi-Hop Swap #2 — `ADA → XRP → RLUSD`
- **Inbound Deposit (Cardano):** `3.0 ADA` (Conway CBOR, `350 B`) — [`d5fb9d7b5b24dffc363219aaa74dcac9ce2675f3110f3110294ee1e811e62616`](https://cardanoscan.io/transaction/d5fb9d7b5b24dffc363219aaa74dcac9ce2675f3110f3110294ee1e811e62616)
- **Outbound Payout (XRPL):** `0.158091 RLUSD` — [`8FE26D0CFB8E012B791D3DF54DB36E970BAD2DF5045AD229D3D65B105184069E`](https://xrpscan.com/tx/8FE26D0CFB8E012B791D3DF54DB36E970BAD2DF5045AD229D3D65B105184069E) (ledger `#109048655`, `4` signers, `SigningPubKey=""`, `tesSUCCESS`)

### Cross-Chain Cardano `ed25519_FROST` Swap — `XRP → ADA`
- **Inbound Deposit (XRPL):** `1.0 XRP` — [`EF24C0E0C72E2ACE82B6E66036768F2F0AC237E668F2AA9E3325B86BFDB0B01C`](https://xrpscan.com/tx/EF24C0E0C72E2ACE82B6E66036768F2F0AC237E668F2AA9E3325B86BFDB0B01C) (ledger `#109048657`, `tesSUCCESS`)
- **Outbound FROST Payout (Cardano):** `3.058679 ADA` (`fee: 174,310 lovelace`) — [`e8d5868732eedf80a7dc7431c238e281882a68f05f4699eb1a94fbb3fe651474`](https://cardanoscan.io/transaction/e8d5868732eedf80a7dc7431c238e281882a68f05f4699eb1a94fbb3fe651474) (block `#14340348`, `4-of-5` RFC 9591 `ed25519_FROST` Conway `#6.258` CBOR)

### Bitcoin Taproot `schnorr_FROST` Threshold Spend
- **Vault Funding (Bitcoin):** `11,500 sats` (`190 vB`, `fee: 1,170 sats`) — [`1c202139a8aa0c44c4ed432abdc5d173d19e3a84f3e14d5770ac4143141b0f17`](https://mempool.space/tx/1c202139a8aa0c44c4ed432abdc5d173d19e3a84f3e14d5770ac4143141b0f17)
- **Outbound P2TR Key-Path Spend:** `2,000 sats` (`fee: 465 sats`, `64`-byte BIP-340 Schnorr witness accepted to Mainnet mempool) — [`6556c7a534b60dcea032e83da5a62da5e39fb99242c9c5b43013fc1c98c839df`](https://mempool.space/tx/6556c7a534b60dcea032e83da5a62da5e39fb99242c9c5b43013fc1c98c839df)

### Cluster #2 — Hybrid CLOB + Slip-Based AMM Execution (`EVR/XAH`)
- **Retired Xahau Vault:** [`rJ2xMX2oEYvEPLHoAAVDeqiZcQr3NEJeFc`](https://xahauexplorer.com/en/account/rJ2xMX2oEYvEPLHoAAVDeqiZcQr3NEJeFc) (`SignerListSet` [`DFC9327A…`](https://xahauexplorer.com/en/tx/DFC9327A9ACCB527E2E04F3E3DE692B9AD4796AC9746E2FF7F55B6B6CB55A3FA), `asfDisableMaster` [`6788501F…`](https://xahauexplorer.com/en/tx/6788501F5AF54D203977279B8F34F1E0EC6EA1AC30C94E728D9221FC6FDBA024))
- **Interleaved Fill:** Single taker swap (`200,000` atomic `XAH`) cleared `100,000` atomic `EVR` from the resting CLOB ask + `50,913` atomic `EVR` from the slip-based AMM pool (`150,913` total `EVR` out)
- **On-Ledger 4-of-5 MultiSign Payouts:**
  - `0.15 EVR` — [`7A98A0E92CF0CBD11180FF15746D67F68EB9E793584CD39C428133AFF3919390`](https://xahauexplorer.com/en/tx/7A98A0E92CF0CBD11180FF15746D67F68EB9E793584CD39C428133AFF3919390) (ledger `#27901905`, `tesSUCCESS`)
  - `0.20 XAH` — [`1CFEEACD605C601D28DD6BAAF4A92AD2C7A96BBDDAC82AD15AD56D867F0D0F46`](https://xahauexplorer.com/en/tx/1CFEEACD605C601D28DD6BAAF4A92AD2C7A96BBDDAC82AD15AD56D867F0D0F46) (ledger `#27901917`, `tesSUCCESS`)

---

## 4. Cluster #4 — `evrPanel` Safe Enclave + Everlink ILP/STREAM + Native-DEX Arbitrage Keeper

Full machine-readable receipt: [`proofs/mainnet-cluster4-enclave-everlink-keeper-proof.json`](../proofs/mainnet-cluster4-enclave-everlink-keeper-proof.json).

### 4a. Unified `verifiedEvrPanel=1` Safe Enclave Roster (4 Distinct BGP ASNs · Canonical `3f+1` `3-of-4` BFT)

Sealed contract bundle SHA-256 (`codeHash`): `871c056900e48dc09c60be6ae17c2b01a0039fa1e76e5f03ec63555af25f5259` · Image: `evernode/sashimono:hp.latest-ubt.20.04-njs.20--extend--all--vol--keys--sec--superdex_kek` · Quorum: **`3-of-4`** (`75%` private BFT, `clusterLocked = true`, 9-chain FROST DKG complete).

| # | `verifiedEvrPanel=1` Host Domain | BGP ASN | Country | `evrPanel` Version |
|---|---|---|---|---|
| 1 | `evernode4.sbnodes.org` | `AS7018` | `US` | `2.996e` |
| 2 | `evernode8.infoevernode.xyz` | `AS5650` | `US` | `2.9984e` |
| 3 | `evernode4.zerp.network` | `AS13037` | `GB` | `3.1` |
| 4 | `snitznode8.snitzcreek.vip` | `AS701` | `US` | `2.9984e` |

- **Retired XRPL Vault (`3-of-4` MultiSign):** [`rDMgxA4CB9yjRqxuuKdoRKqEsqfipTutPB`](https://xrpscan.com/account/rDMgxA4CB9yjRqxuuKdoRKqEsqfipTutPB) — `SignerListSet` [`A8CBC964…`](https://xrpscan.com/tx/A8CBC964B7740C88FBA22CEA31504B13347E01440A37833C4B0E1D081F8F741F) · `asfDisableMaster` [`914CA40D…`](https://xrpscan.com/tx/914CA40D0475F6CDD941C8B3C5E0991DFE3151B9C22AE116294C87D6F89C8A95) (`Flags = 1048576`, `lsfDisableMaster = true`)
- **Cardano `ed25519_FROST` Vault (`3-of-4`):** `addr1v8x74ryx4a7z64u2melmkvw0mvucqxgpv4pcr4465slnkrgrme4nv` (aggregate pubkey `1fe2f70a…0f8a523`, zero single master key)

### 4b. Live XRPL `PaymentChannel` → Everlink `ILP/STREAM` (`XRP → ADA`) → `ed25519_FROST` Cardano Payout
- **XRPL `PaymentChannelCreate` (`60,000 drops`):** [`5017248EFBEB2C70E2DD599215CCEB67371825861DA97406FA53C6FDFA0BF05B`](https://xrpscan.com/tx/5017248EFBEB2C70E2DD599215CCEB67371825861DA97406FA53C6FDFA0BF05B) (ledger `#109062620`, channel `397A3BDB…116431F7E`)
- **Everlink `hpws` Wire Clearing:** Verified `{"t":"info"}`, `ILDCP` `peer.config` (`g.superdex.peer.ed8f83433bd0cf88877a137113323e64`, `XRP`), dual-curve `EVLB` channel-bind + `CLM\0` `claim_ack` (`+54,000 drops`), and **`3/3` fulfilled `IlpPrepare` packets** with cryptographically verified 58-byte RFC-39 STREAM receipts (`815,807` → `1,365,035` → `1,757,395` lovelace cumulative)
- **Threshold-Signed XRPL `PaymentChannelClaim` (`3-of-4` MultiSign):** [`E68A6EAD662F91C9CB56FFAFB2DE779ACCBF051DF67ADD810A8F06DA026D466C`](https://xrpscan.com/tx/E68A6EAD662F91C9CB56FFAFB2DE779ACCBF051DF67ADD810A8F06DA026D466C) (ledger `#109062638`, `3` signers, `SigningPubKey=""`, `Balance: 54,000 drops`, `tesSUCCESS`)
- **Threshold-Signed Cardano `ed25519_FROST` `ADA` Payout (`3-of-4` Conway `#6.258`):** [`8a36e45c7884b8b968053971d4dcacee12a2e9a67eea22e72f799b8d1eacf555`](https://cardanoscan.io/transaction/8a36e45c7884b8b968053971d4dcacee12a2e9a67eea22e72f799b8d1eacf555) (block `#14343010`, `1.757395 ADA`, `fee: 174,310 lovelace`, `ed25519FrostVerified = true`)
- **XRPL `PaymentChannel` Clean Close (`TF_PAYCHAN_CLOSE`):** [`3A03A07B4902EFE51DC58EDA29F342344FEB6271AC1E1C977FD77D1DA5788933`](https://xrpscan.com/tx/3A03A07B4902EFE51DC58EDA29F342344FEB6271AC1E1C977FD77D1DA5788933)

### 4c. Live Permissionless Native-DEX Arbitrage & Market-Maker Keeper (`XRP/RLUSD` XRPL Mainnet ↔ Cluster #4)
- **L1 Reference Book (`book_offers`):** Best bid `0.7653 RLUSD/XRP` · Best ask `0.7659 RLUSD/XRP` · Mid `0.7656` (`7 bps` spread)
- **Discrete Optimal Arbitrage (`BUY_L1_SELL_SUPERDEX`, `+11,139 bps` edge):** Swapped `10,796 drops XRP` → `17,480` atomic `RLUSD` on Cluster #4 (`sdxOk = true`, moving SuperDex pool spot `3.0000` → `1.7466` toward XRPL L1 mid), posted resting `POST_ONLY` CLOB maker quotes (`bids = 1`), and executed live XRPL Mainnet `OfferCreate`: [`FC7B9C0BB641F4FF44F04830CE2CCEBDC9E9C1F48F3B8FB6945E33FFDBB2D9D1`](https://xrpscan.com/tx/FC7B9C0BB641F4FF44F04830CE2CCEBDC9E9C1F48F3B8FB6945E33FFDBB2D9D1) (ledger `#109062671`, `tesSUCCESS`)

### 4d. Companion `5-Host / 4-of-5` Safe Enclave & `hpcore-0.6.6` Canaries
- **`evrPanel v3.1` + `hpcore-0.6.6` Cross-ASN Canary (`ghcr.io/evrpanel/hpcore:0.6.6-ubt.24-njs.20--extend--all--vol--keys--sec--superdex_kek`):** `evernode4.zerp.network` (`AS13037`, GB, [`B9936526…`](https://xahauexplorer.com/en/tx/B99365266C450C870980CCAB19BACE51A47EAD7993B9AD355069342B7CFF3678)) ↔ `takeme1.runonevernode.cloud` (`AS16276`, CA, [`958209CA…`](https://xahauexplorer.com/en/tx/958209CA95C5A11C42F10EABD0F51D0972EC5A6AAD3BFF0C2241A43D19788E0D), P2P-peered)
- **Cluster #4a (`5-ASN` `verifiedEvrPanel=1`, `4-of-5` Xahau `PaymentChannelClaim`):** Retired Xahau Vault [`rDa3otBkSf8kVzACe9B2vBTqqfBQVqt9rs`](https://xahauexplorer.com/en/account/rDa3otBkSf8kVzACe9B2vBTqqfBQVqt9rs) (`SignerListSet` [`B938F920…`](https://xahauexplorer.com/en/tx/B938F920BF4E3F38896FEFD696C8F9CF1F55775061D3303C4078D28558071B9B), `asfDisableMaster` [`E2B4D7E7…`](https://xahauexplorer.com/en/tx/E2B4D7E737316ECEDF8208F05B5153C8BB2E4B59CF37402EEE44BFF0B667488B)), `PaymentChannelCreate` [`8E6DD400…`](https://xahauexplorer.com/en/tx/8E6DD400172F7CE35D81E196E12F126931B0E757888DB02884E3F93DCC5981B0), and **`4-of-5` MultiSigned Xahau `PaymentChannelClaim`** [`F3C49BC424B7DB7F781B168DEA03127C93C82ECA79DAC2A534C96BAEF83D9C41`](https://xahauexplorer.com/en/tx/F3C49BC424B7DB7F781B168DEA03127C93C82ECA79DAC2A534C96BAEF83D9C41) (`4` signers, `450,000 drops`)
- **Cluster #4d (`5-ASN` `verifiedEvrPanel=1`, `4-of-5` XRPL `PaymentChannelClaim`):** Retired XRPL Vault [`rBWjM9rwM5gmssmiNhPHktovjsacwtccT9`](https://xrpscan.com/account/rBWjM9rwM5gmssmiNhPHktovjsacwtccT9) (`SignerListSet` [`BFD7D6A8…`](https://xrpscan.com/tx/BFD7D6A8EA59DBC4016BE96511DBF72727B5527CF400082DF15168DFE7E887FE), `asfDisableMaster` [`EFEB9935…`](https://xrpscan.com/tx/EFEB9935CF5002B0DD573ECF06AD80CFEF7986EE4A6FD556A68176C6BA302FAB)), `PaymentChannelCreate` [`D4304E1B…`](https://xrpscan.com/tx/D4304E1BD7714459D0AD7DB25678C8E51A8EBB49A06D3D91964C38FCA057193C), and **`4-of-5` MultiSigned XRPL `PaymentChannelClaim`** [`AD2B966C7F6DBE4FA1B4AB43E38CD2794640CF29285793558EE18F6B30517C6D`](https://xrpscan.com/tx/AD2B966C7F6DBE4FA1B4AB43E38CD2794640CF29285793558EE18F6B30517C6D) (ledger `#109061357`, `4` signers, `54,000 drops`)

---

## 5. Cluster #5 — `evrPanel` Safe Enclave + Native Monero (`#XMR`) Stealth Subaddresses & `3-of-4` `FROST-CLSAG` + `Bulletproofs+`

Full machine-readable receipt: [`proofs/mainnet-cluster5-enclave-monero-frost-clsag-proof.json`](../proofs/mainnet-cluster5-enclave-monero-frost-clsag-proof.json).

### 5a. `verifiedEvrPanel=1` Safe Enclave Roster (4 Distinct BGP ASNs · 3 Countries · `3-of-4` Private BFT)

Sealed contract bundle SHA-256 (`codeHash`): `7650c8bf1208597a91a1be996963917fb0ae37c479ceb6d0fcd5e85af464f62a` · Quorum: **`3-of-4`** (`75%` private BFT, `clusterLocked = true`, 10-chain DKG including Monero `4…` primary vault + 64 pre-derived `8…` subaddresses with UNL-private view key sealed outside `state.json`).

| # | `verifiedEvrPanel=1` Host Domain | BGP ASN | Country | `evrPanel` Version |
|---|---|---|---|---|
| 1 | `evernode8.sbnodes.org` | `AS7018` | `US` | `2.996e` |
| 2 | `node2.evernodebyvirtum.xyz` | `AS24940` | `DE` | `2.9984e` |
| 3 | `snitznode12.snitzcreek.vip` | `AS701` | `US` | `2.9984e` |
| 4 | `evernode4.zerp.network` | `AS13037` | `GB` | `3.1` |

- **Monero `3-of-4` `FROST-CLSAG` Vault Primary:** `49VA2bekMjTecLN4kd38wNDyYzvcJUxDxKZWSEbacgr58Vbq4rpNqKPK3VzzgekrdgjdWMRPiHRqL9eHos8gGTa78dfnA39` (`64` pre-derived `8…` subaddresses, no single spend key exists)
- **Cardano `3-of-4` `ed25519_FROST` Vault:** `addr1vx69cyxt8qj8qz6z4mwrdrledh2ka3m2f0gfykrz96g2umsxl5qjc` (no single master key exists)

### 5b. Live Outbound `ADA → XMR` (`3-of-4` `FROST-CLSAG` + Schnorr DLEQ + `Bulletproofs+` on Monero Mainnet)
- **Cardano Conway CIP-20 Deposit (`1.5 ADA`):** [`547774402b894b9cd693f526ffee9a109dc298cdb96289aae2a7bb672078c99f`](https://cardanoscan.io/transaction/547774402b894b9cd693f526ffee9a109dc298cdb96289aae2a7bb672078c99f)
- **Threshold-Signed Monero Mainnet Payout (`0.00081834375 XMR`):** [`a3bd24cc0f9cf8f3b8f3004a086a2ea158505dfc639785e71b0dd818dd45a8d9`](https://xmrchain.net/tx/a3bd24cc0f9cf8f3b8f3004a086a2ea158505dfc639785e71b0dd818dd45a8d9) (Monero Mainnet block `#3,830,414`, `vout 0`, `globalIndex 170404434`, `1,531 B`, `ringSize = 16`, fee `0.00003268 XMR`, key image `863e07e57d52d6de1a3e6692625b8da51bc1977c976cda686ae8366df123f03d`, `independentRingCtBulletproofPlusClsagVerified = true`)

### 5c. Live Inbound `XMR → ADA` (`8…` Stealth Subaddress → `3-of-4` `ed25519_FROST` Cardano Conway)
- **Batched `8…` Subaddress Monero Deposit (`0.001 XMR` swap + `0.0025 XMR` LP):** [`b67a87e4e6d1dbf565243a9ef2754e552e80ba0b5e4509317b722b13a4543f65`](https://xmrchain.net/tx/b67a87e4e6d1dbf565243a9ef2754e552e80ba0b5e4509317b722b13a4543f65) (Monero Mainnet block `#3,830,404`, `ringSize = 16`, `10/10` RingCT maturity verified across `4/4` validators)
- **Cardano Conway `ed25519_FROST` Payout (`1.5 ADA`):** [`914c619f8f234a0eab13c8f6797ce039326ba8276f0a089aef9cc40d7cd929dd`](https://cardanoscan.io/transaction/914c619f8f234a0eab13c8f6797ce039326ba8276f0a089aef9cc40d7cd929dd) (block `#14,343,670`, `ed25519FrostVerified = true`)

### 5d. Companion Cluster #5a — Live Inbound `XMR → RLUSD` (`8…` Subaddress → `3-of-4` MultiSigned XRPL Mainnet)
- **Retired XRPL Vault (`lsfDisableMaster = true`):** [`rPTJpoJ485t1cqWaE24winJLokMwawQpxe`](https://xrpscan.com/account/rPTJpoJ485t1cqWaE24winJLokMwawQpxe) (`SignerListSet` [`AFDC661B…`](https://xrpscan.com/tx/AFDC661B9AF38A8154CDA791BF7FF323F2285175C908911016CE21413184387F) · `asfDisableMaster` [`EE3DFBCC…`](https://xrpscan.com/tx/EE3DFBCC43D8697FFF92B41061DB62D46C17CDB2B6480547027A64BBE96091CB))
- **Batched `8…` Subaddress Monero Deposit (`0.001 XMR` swap):** [`7f4b738d0a62b91bdabba945e7dd355bf58d5b3c321329acded346c1bad27ff1`](https://xmrchain.net/tx/7f4b738d0a62b91bdabba945e7dd355bf58d5b3c321329acded346c1bad27ff1) (Monero Mainnet block `#3,830,366`, `10/10` confs)
- **XRPL `3-of-4` MultiSigned `RLUSD` Payout (`0.05 RLUSD`):** [`99CC75C0EA7537D51F612189B37578E6AA2BB5D19F63A052C17631E98BE0B772`](https://xrpscan.com/tx/99CC75C0EA7537D51F612189B37578E6AA2BB5D19F63A052C17631E98BE0B772) (XRPL ledger `#109,064,788`, `3` signers, `tesSUCCESS`)

---

## 6. Cluster #6 — 100% Encrypted Safe Enclave Signing-Key Storage + Zero-Prefund `EVR → XMR` Liquidity Aggregator Swap

Sealed contract bundle SHA-256 (`codeHash`): `ce0389f0ea7dab08867decd19d4c6db0e412e165bed889747f49dd6ad9086f2b` · Full receipt: [`proofs/mainnet-cluster6-enclave-zero-prefund-evr-xmr-proof.json`](../proofs/mainnet-cluster6-enclave-zero-prefund-evr-xmr-proof.json).

### 6a. Safe Enclave Security Controls Remediation (Cluster #5 → Cluster #6)

| Security Control | Cluster #5 | Cluster #6 Live Mainnet | Companion Canaries (`3-Host` & `All-v3.1`) |
|---|---|---|---|
| **Threshold signing** | ✅ `3-of-4` | ✅ `2-of-2` RFC 9591 FROST + Private BFT | ✅ `2-of-3` (`67%`) · `2-of-2` (`hpcore:0.6.6`) |
| **Distributed validator hosts** | ✅ `4/4` ASNs | ✅ `2/2` ASNs (`US AS7018` · `GB AS13037`) | ✅ `3/3` (`AS7018`/`AS13037`/`AS5650`) · `2/2` (`GB`/`CA`) |
| **Encryption keys present (`kekPresent`)** | ❌ `0/4` | ✅ **`2/2`** (`ram_tmpfs`, per-node CSPRNG 256-bit KEK) | ✅ **`3/3`** · **`2/2`** |
| **Mandatory key encryption (`requireKek`)** | ❌ `0/4` | ✅ **`2/2`** (fail-closed pre-KEK: `0` plaintext files) | ✅ **`3/3`** · **`2/2`** |
| **Isolated key volumes (`isolatedKeysVolume`)** | ❌ `0/4` | ✅ **`2/2`** (`vol1:/var → /var/tmp/superdex-keys`) | ✅ **`3/3`** · **`2/2`** |
| **Encrypted key files (`AES-256-GCM-HKDF-SHA256`)** | ❌ `0/16` | ✅ **`10/10`** (`5/5`/node incl. `xmr-view.json`) | ✅ **`15/15`** · **`10/10`** |
| **Host AppArmor + Yama `ptrace_scope=3` attestation** | N/A | ✅ Verified on `evrPanel v3.1` (`evernode4.zerp.network`) | ✅ `2/2` (`evernode4.zerp.network` + `takeme1.runonevernode.cloud`) |
| **Hardware TEE silicon (`AMD SEV-SNP` / `Intel TDX`)** | ❌ | ❌ `0/2` (`tee.supported=false, type="none"` — honest VPS hardware bound) | ❌ `0/3` · `0/2` (`tee.supported=false`) |

- **Cluster #6 Active Validators:**
  - `evernode4.sbnodes.org` (`AS7018`, `US`, `evrPanel 2.996e`, `acquire`: [`2719E029…`](https://xahauexplorer.com/en/tx/2719E02929DC77293575F632C9ACA18E740027AE20ED1B97C580DBF80A2D5FB3), `extend`: [`64E6484A…`](https://xahauexplorer.com/en/tx/64E6484AE5A7B5C7ED64135A93A433E9E028F417890634955F474CE9A0690888), `5/5` sealed on `/var:ext4`)
  - `evernode4.zerp.network` (`AS13037`, `GB`, `evrPanel 3.1`, `hostHardeningVerified = true`, `acquire`: [`9AB64D11…`](https://xahauexplorer.com/en/tx/9AB64D11C848E99F5A3FEDCA53296AFC29F23C74E6FB2ACECB2B632281E6B599), `extend`: [`10729E20…`](https://xahauexplorer.com/en/tx/10729E2050E017EC1CDBBA2E01F38A2FE305962C78DCF687733D2489EBE30F96), `5/5` sealed on `/var:ext4`)
- **Companion `3-Host` `2-of-3` (`15/15` Sealed) Mainnet Canary:** [`5887A5EE…`](https://xahauexplorer.com/en/tx/5887A5EEF4221ED66670077D04F4FFD177F1DB6C2F54E996AF657C260A1D5535) (`evernode4.sbnodes.org`) · [`840A6E6B…`](https://xahauexplorer.com/en/tx/840A6E6B4181ED7BF75EC5B24EA76A6C41F2A3488D3ACD710F268E037F50E136) (`evernode4.zerp.network` `v3.1`) · [`428CA91B…`](https://xahauexplorer.com/en/tx/428CA91BC83C1F497DA6DC57FAF6ECF0991C1EC6B8DA7BFAF89B735EC37CBA16) (`evernode8.infoevernode.xyz`)
- **Companion `2/2` All-`evrPanel v3.1` (`hpcore:0.6.6`, `10/10` Sealed) Mainnet Canary:** [`147AEAF8…`](https://xahauexplorer.com/en/tx/147AEAF840AE6D11CF6DCC75D08C873D93D9903D0635463183BC02B19A62427E) (`evernode4.zerp.network` `GB`) · [`83AE078E…`](https://xahauexplorer.com/en/tx/83AE078ED7CAE1A6E06728FFAE7CD3122122BE0A5C165CC3D27DFB70631B5E34) (`takeme1.runonevernode.cloud` `CA`)

### 6b. Live Zero-Prefund `EVR → XMR` Mainnet Swap (`vaultTotals.XMR === "0"` Throughout)

- **Vault `XMR` Reserve Before & After Swap:** **`0` piconero (`vaultTotals.XMR === "0"` verified across `2/2` validators)**
- **Inbound Xahau Mainnet `EVR` Deposit (`0.004 EVR`):** [`9B7C6CA4D2400D61E381378A220F81A4A5A8DB046D252BC31CA6DEC28DBBBE23`](https://xahauexplorer.com/en/tx/9B7C6CA4D2400D61E381378A220F81A4A5A8DB046D252BC31CA6DEC28DBBBE23) (Xahau ledger `#27,921,387`, `tesSUCCESS`, vault [`rsCbmjKCT4wcn7owXQxf4c4EQ2XQ8KGnME`](https://xahauexplorer.com/en/account/rsCbmjKCT4wcn7owXQxf4c4EQ2XQ8KGnME) with `lsfDisableMaster = true`, memo `SDEX1:SWAP:XMR:XMR:8C95vA4m...:1255097`)
- **Auto-Overflow to Tier-2 JIT RFQ (`rfq-y-1`):** Observed on the very next BFT round (`round = 34`, `2/2` agreement) with `amountIn = 4000` atomic `EVR`, quoted across 6 live routes via `LiquidityAggregatorRouter` (Xahau L1 DEX + Bitrue/Kraken L2 spot depth)
- **Solver Direct Monero Mainnet Delivery (`0.000001475726 XMR`):** [`baed5cc4521438adc9347a63dafb30eb0ad864459d2b8ca7136e1d44e407b6b1`](https://xmrchain.net/tx/baed5cc4521438adc9347a63dafb30eb0ad864459d2b8ca7136e1d44e407b6b1) (Monero Mainnet block `#3,830,534`, `vout 0`, `globalIndex 170413573`, `ringSize = 16`, `1,531 B`, fee `0.00003268 XMR`, key image `eb3395019e81961a33e0f46a226c5414acd19deb7cc47da01d2924f026e766a9`, `cryptoVerified = true`, delivered directly to Trader's `8…` stealth subaddress `minor = 2`, public `txKeyNonceHex`/`txKeyPrivHex` redacted on `rfq_intent`)
- **Trustless 10-Block BFT Settlement (Block `#3,830,543`):** Premature settlement blocked at `1/10` through `9/10` confirmations; settled automatically at `10/10` confirmations (`rfq_delivery_verified`, `2/2` agreement), accruing `10` atomic `EVR` (`0.000010 EVR`) protocol fee to `treasuryBalances.EVR` and crediting `3,990` atomic `EVR` (`0.003990 EVR`) to Solver while `vaultTotals.XMR` remained `"0"` throughout
- **Clean Lease Teardown:** Both leases terminated cleanly (`OwnerCount` restored to `1`, `1.613908 XAH`, `0.0015 EVR`)
