# Mainnet Verification & Cryptographic Receipts

Every swap, vault master-key retirement, and threshold-signed L1 payout below was executed live on **Xahau, XRPL (`RLUSD`), Cardano, and Bitcoin Mainnets** by 5 independent Evernode HotPocket validator hosts. No private logs are required — every transaction hash below can be verified directly on public L1 block explorers.

Full machine-readable, secret-free JSON receipts:
- **Cluster #3 (4-Chain Multi-Hop & FROST Proof):** [`proofs/mainnet-4chain-live-swaps-proof.json`](../proofs/mainnet-4chain-live-swaps-proof.json) (`verifiedAt: 2026-12-17T11:42:30.860Z`, total Evernode lease cost `0.003956 EVR`)
- **Cluster #2 (Xahau Hybrid CLOB + AMM Proof):** [`proofs/mainnet-xahau-hybrid-clob-amm-proof.json`](../proofs/mainnet-xahau-hybrid-clob-amm-proof.json) (`verifiedAt: 2026-12-17T09:23:11.038Z`, total Evernode lease cost `0.001644 EVR`)

> [!NOTE]
> After recording and verifying all on-ledger receipts, both Cluster #2 and Cluster #3 micro-TVL canary liquidity pools were unwound back to origin wallets and all temporary Evernode Mainnet leases were terminated cleanly.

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
