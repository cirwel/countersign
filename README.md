# Countersign

Countersign ties an AI agent's Concordium Agent Registry entry to the record of what that agent did.

The Verified by Concordium badge tells you an agent is registered, active, and serving the Agent Card that was committed on chain. It says nothing about the agent's history. Countersign adds that: it writes a hash-chained commitment of the agent's recorded check-ins to Concordium, points the registry entry at it, and gives anyone a command that checks a copy of the record against the chain.

Built for the Concordium Trusted Agents Hackathon. **Testnet only.** There is no mainnet configuration anywhere in this repository, and the tool refuses to talk to a node whose genesis block is not testnet's.

## The agent in this repository

I run [UNITARES](https://github.com/cirwel/unitares), an open-source (Apache-2.0) server that gives long-running agents a persistent identity and stores their check-ins. One of the agents on my deployment was Watcher, a review agent that scanned code changes and tracked its findings. It was retired on 24 November 2026. Its checkpoint record, which Countersign commits to, runs from 2 November to its last check-in on 24 November: records `1..2555`. The committed trail covers all of them, and so does the latest anchor below.

| | |
|---|---|
| Registry entry | CIS-8004 `<12802,0>` on testnet, token `1315` |
| Badge | `JyP9UYjHZ84JsGq5rAC2F` ([check it](https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9UYjHZ84JsGq5rAC2F)) |
| Agent Card | [`agent-card/watcher.json`](agent-card/watcher.json) |
| UNITARES agent | `907e3195-c649-49db-b753-1edc1a105f33` (also stored in the entry's on-chain metadata, key `unitares.agent_uuid`) |
| Record | [`trail/watcher.jsonl`](trail/watcher.jsonl) |
| Registration | [transaction](https://ccdexplorer.io/testnet/transaction/4ea50cb82986fbbf7ec12644d389f7e491328514cbbba60d6b4b2c716d702447) |

Anchors so far:

| Records | Anchor transaction |
|---|---|
| 1..1617 | [`b71c9294…`](https://ccdexplorer.io/testnet/transaction/b71c9294303b7bb59b5ec985c2717c89af5e8e47de42f0d7edf7d2d687e7483e) |
| 1..1619 | [`bc267531…`](https://ccdexplorer.io/testnet/transaction/bc267531b36609a919caa84234a8741cab31c658a28f258ebe211c5b9e69d281) |
| 1..1621 | [`08d82155…`](https://ccdexplorer.io/testnet/transaction/08d8215581c60910597b30313ca076333d1f06e92791ff12c661a1be41e93fb6) |
| 1..1808 | [`e1a8cae4…`](https://ccdexplorer.io/testnet/transaction/e1a8cae4c7eab23ce6f1836245eff38b319257972c77755aa54031b0bb45b9f8) |
| 1..2555 (full record, written 5 December after retirement) | [`7e85eab5…`](https://ccdexplorer.io/testnet/transaction/7e85eab53731392cbfea15755df5057281c5265c967ae20fd7ab60c151fee83c) |

The registry entry's `countersign.anchor` metadata always names the latest one, and each anchor names the one before it. Later anchors are not listed here; `verify` finds them.

### A second agent, anchored through a paid witness

Watcher's anchors were all written by the owner account. To run the witness path for real, I registered a second agent on 5 December 2026: Auditor, a small script ([`agents/auditor/auditor.py`](agents/auditor/auditor.py)) that runs `verify` on Watcher's trail, checks the result in to UNITARES as one line, and waits five minutes before the next run (`--interval 300`). Its own record is then anchored by `watch` through a witness, which charges 1 testnet CCD per anchor over x402 and pays the fee for the owner's pointer update.

| | |
|---|---|
| Registry entry | CIS-8004 `<12802,0>` on testnet, token `1796` |
| Badge | `JyP9TxorShMiXz3szFcsW` ([check it](https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9TxorShMiXz3szFcsW)) |
| Agent Card | [`agent-card/auditor.json`](agent-card/auditor.json) |
| UNITARES agent | `7fa580ba-6968-4baa-a9c0-79ec01970334` |
| Record | [`trail/auditor.jsonl`](trail/auditor.jsonl) |
| Witness account | `3N5B9S9XTcrEXehZcKGiU8KKdrYK9innyEwahRbTRe2DnCTBRS` |
| Registration | [`4152963e…`](https://ccdexplorer.io/testnet/transaction/4152963e619007a8ddb890d4c788c411f5cd21240f61f2ea4972fb4f91c68fc2) |
| Witness authorized (`set-witness`) | [`1b9bad07…`](https://ccdexplorer.io/testnet/transaction/1b9bad079ed239fec4a1bbd941e302b6b03565eb66fa1d71f6e1bde92002cd89) |

Each anchor took three transactions. The owner paid the witness with `transferWithMemo`, the memo binding the payment to the exact records being anchored. The witness then wrote the anchor from its own account. Last came the pointer update: the owner signed it as a Protocol 10 sponsored transaction, and the witness co-signed and paid its fee. The owner paid nothing for that last step.

| Records | x402 payment (owner → witness) | Anchor (sent by witness) | Pointer update (fee paid by witness) |
|---|---|---|---|
| 1..3 | [`71b50367…`](https://ccdexplorer.io/testnet/transaction/71b50367c66cc1a4c9894864186b6cc62b0227ccda0c16ca84d4f0cf9d209f8a) | [`38abaf0e…`](https://ccdexplorer.io/testnet/transaction/38abaf0e2cb9676dd322e7cc983793b0b08bbd0fefec7c7168d185ce9aae3cc3) | [`1c5caf95…`](https://ccdexplorer.io/testnet/transaction/1c5caf957aee70198224d069a8a71e8731bbf9e70e343e458f5f95ec30eeeed0) |
| 1..9 | [`552643df…`](https://ccdexplorer.io/testnet/transaction/552643df1d725f0dee59693db12510a7d81909c173b897076871e7a306696cff) | [`4761a76e…`](https://ccdexplorer.io/testnet/transaction/4761a76e0385f82f1a3bb2332a17a551941836fd8b65c1174aed7164af9483af) | [`66114793…`](https://ccdexplorer.io/testnet/transaction/661147934b4d2395dd154808e1f99978c0011e200326d3104cfa69112be1201e) |
| 1..15 | [`f85fb1a3…`](https://ccdexplorer.io/testnet/transaction/f85fb1a3e55e3338566cd79d5fe40d478a2e6c1c242e727f55a0173f13c694e4) | [`b108e26d…`](https://ccdexplorer.io/testnet/transaction/b108e26de3d6105d3279b31c336921e22d309ff6adf80b46124a58677f7c2a99) | [`4758a854…`](https://ccdexplorer.io/testnet/transaction/4758a8544b9c04b908c9afda3a045ef32ed530fdf387892515e8bb43f453c643) |
| 1..21 | [`bcfe06ff…`](https://ccdexplorer.io/testnet/transaction/bcfe06ff622bf75116acd1fd2527c6b80330a0a8a6fc6ac07cf186af418b1e41) | [`cba484d6…`](https://ccdexplorer.io/testnet/transaction/cba484d67d7f59772ebea3373565d4e3e16b18c9a752b4bff34894ec4fb3f27c) | [`3460372c…`](https://ccdexplorer.io/testnet/transaction/3460372c3330f2495adf355b9cc812577140d27dfa4869112b4152c935b3d91d) |
| 1..27 | [`57f01c55…`](https://ccdexplorer.io/testnet/transaction/57f01c553b97cd56778635f14bb42f4ce746bf656ad53bd86eb76ff35005c7eb) | [`036baf57…`](https://ccdexplorer.io/testnet/transaction/036baf57fb2390528a71a9ab6ad7da094e948e1694d77a60fea98e86bfa1c596) | [`792c0535…`](https://ccdexplorer.io/testnet/transaction/792c0535178098c755311270bcd73f75895c44efb6db2141fcda9a660d25ce19) |

On every pointer update the owner is the sender and pays nothing; the witness paid about 24.8 testnet CCD per update (2,358 energy; 2,348 for the first). For the three anchors `watch` completed without interruption (1..9, 1..15, 1..21), the time from the check-in that triggered the anchor (its `recorded_at`) to the witness recording the pointer update as finalized (its ledger timestamp) was 112, 155 and 156 seconds. The first anchor (1..3) was a manual `anchor` run. The last (1..27) took 52 minutes: the public node answered both `watch` and the witness with HTTP 429 for most of that time, and three times the owner's signed pointer update expired before the witness could check it. `watch` dropped each expired transaction and signed a new one, as its crash-recovery state is meant to. Record 28, written after the last anchor, is not covered.

Check it with the witness requirement on:

```sh
node src/cli.mjs verify --badge JyP9TxorShMiXz3szFcsW --trail trail/auditor.jsonl --require-witness
```

What this run does not show, plainly:

- **The witness is not independent.** I run it, on the same machine as the agent, listening on localhost. It has its own key and its own testnet account, so the chain shows two different signers, but one person controls both. A real deployment needs a witness run by someone else.
- **Auditor is new.** Its record starts on 5 December 2026, the day of this run. It is a demonstration agent, not one with a working history.
- **Some of Auditor's check-ins say NOT VERIFIED.** 11 of the first 28 report `5 pass, 1 fail, 0 anchors checked`. When I re-ran `verify` while the public testnet node was rate-limiting this machine, the same check failed the same way: the history scan, with `Received HTTP status code 429`. Auditor did not record why a check failed at the time, so those 11 lines cannot prove the cause on their own. It now records the first failing check. Ten of those lines fall within records 1..27, so their hashes are committed on chain and removing or editing them would fail `verify`; the eleventh is record 28, not yet anchored.
- **The first live run found a bug.** Countersign was recording the wrong transaction hash for crash recovery: the SDK helper it used leaves out the block-item kind byte that the node includes. The hashes printed for the first payment and the first pointer update were wrong; the transactions themselves were fine. The table above lists the real ones. The fix and a test against the SDK's independent serialization path are in this repository, and neither `watch` nor the witness logged a hash mismatch for any transaction sent after the fix.

## Verify it yourself

Needs Node 20 or later. No keys, no account.

```sh
git clone https://github.com/cirwel/countersign && cd countersign && npm install
node src/cli.mjs verify --badge JyP9UYjHZ84JsGq5rAC2F --trail trail/watcher.jsonl
```

Optional flags: `--node <host[:port]|url>` (or `COUNTERSIGN_NODE`, supporting `http://` / `grpc://` plaintext or `https://` / `grpcs://` TLS), `--node-insecure` (or `COUNTERSIGN_NODE_INSECURE=1`) for plaintext local gRPC nodes, `--card <path>` to verify a local Agent Card copy instead of fetching `agent_uri` over HTTPS, `--allow-private-card` to allow private/loopback card hosts during local testing (blocked by default against SSRF), `--require-witness` to require the latest anchor to be countersigned by an active witness, and `--witness <account>` to require a specific canonical witness account.

The command makes zero calls to Concordium's hosted Agent Registry MCP server. It:

1. decodes the badge locally as a CIS-2 Base58Check token address and refuses any registry other than `<12802,0>` on testnet;
2. connects directly to a Concordium testnet gRPC node, confirms its genesis block is testnet's, and pins a single finalized tip block;
3. calls `CIS-8004.agentOf` and `CIS-8004.getMetadata` directly on the node (`invokeContract`), fetches the Agent Card over HTTPS (no redirects, pre-connect public-IP SSRF guard, 1 MiB cap) or reads `--card`, verifies its SHA-256 against the on-chain hash, and checks the `concordium-badge/v1` extension (`tokenAddress`, `owner.account`, `contracts.cis8004`);
4. confirms the trail header and on-chain `unitares.agent_uuid` metadata agree (using BOM-preserving strict UTF-8 decoding);
5. reconstructs every `MetadataSet` event for the token directly from finalized blocks since registration: locates the `Mint` event, verifies `Mint.owner` equals the current owner, verifies the registry's `sourceModule.moduleRef` at both registration and tip equals the pinned `REGISTRY_MODULE_REF` (`0e57473715d1c2a364fa626b8783688db32b7fac9d0e2fc97043da91e1a7d3eb`), verifies via `CIS-8004.getAdmin` that the admin did not change and scans every block where either the owner's or admin's `accountNonce` increased (up to `maxOwnerTxs` / `maxAdminTxs = 2000`), verifies zero initial CIS-2 operators for the owner in contract state at the registration block, and fails closed on any `Upgraded` trace event, `AdminTransferred`, `Transfer`, `Burn`, `UpdateOperator(Add)`, non-owner `MetadataSet` sender, or unknown `<12802,0>` contract event tag;
6. replays `countersign.witness` transitions chronologically from those events, confirms the active witness matches on-chain `countersign.witness` metadata (rejecting initial-metadata injections, malformed addresses, and owner-equal witnesses), reads every `countersign.anchor` pointer and anchor transaction from the node, confirms each anchor was sent by the authorized signer at that point in the timeline (`authorizedWitness ?? owner`), forms one unbroken chain with none skipped or replaced, and strictly increases coverage;
7. recomputes the commitment chain from the trail file and compares it with every anchor.

Now change one character in any anchored line of `trail/watcher.jsonl` and run it again. It fails.

## How it works

Each record is serialized as canonical JSON. The commitment is a hash chain:

```
h_0 = SHA-256("countersign.trail.v1\n" || canonical(header))
h_i = SHA-256(h_{i-1} || SHA-256(canonical(record_i)))
```

The header names the registry contract, the token and the agent UUID, so a trail cannot be presented under a different registry entry. An anchor is an 85-byte register-data transaction carrying the token id, the last sequence number covered, `h_n`, and the hash of the previous anchor transaction. Because the chain always starts at record 1, every new anchor re-commits to everything the earlier anchors covered. The verifier checks every anchor the entry has ever pointed at, taken from the registry's event history rather than only from the current pointer, so the owner cannot make an anchored record disappear by pointing the entry at a fresh anchor. The full format is in [SPEC.md](SPEC.md).

Operator commands (these need a funded testnet account key in a file outside the repository):

```sh
node src/cli.mjs register --uuid <unitares agent uuid>      # mint the registry entry
node src/cli.mjs card --token <id> --name ... --url ... --out agent-card/<name>.json
node src/cli.mjs pin-card --token <id> --url ... --file agent-card/<name>.json
node src/cli.mjs export --uuid <uuid> --token <id> --out trail/<name>.jsonl
node src/cli.mjs set-witness --token <id> --trail trail/<name>.jsonl --witness <witnessAccount>   # or --clear / --state <path> / --force
node src/cli.mjs anchor --trail trail/<name>.jsonl [--witness-url https://... [--no-sponsor-pointer] [--payer-keyfile ...]]
node src/cli.mjs watch --uuid <uuid> --token <id> --trail trail/<name>.jsonl --every-records 10 --every-seconds 3600 [--witness-url https://...]
```

Standalone witness service (run by a separate witness operator with `COUNTERSIGN_WITNESS_KEYFILE` or `--witness-keyfile`, `chmod 600`; never falls back to the agent owner's keyfile):

```sh
node src/cli.mjs witness --witness-keyfile /path/to/witness-key.json --ledger /path/to/witness-ledger.json --host 127.0.0.1 --port 8787 --price-micro-ccd 1000000
```

### Witnessed anchoring & Protocol 10 fee-sponsored pointers

- **Authorization timeline (`set-witness`):** The token owner authorizes a distinct, non-owner witness account under `countersign.witness` (or clears it back to owner-only with `--clear`), holding the trail and token locks (`--trail <path>` or `--state <path>` required to check for pending anchor/payment state, or pass `--force` explicitly when rotating without local state) and using finalized-nonce CAS.
- **x402 v2 witness service (`witness`):** Exposes `GET /health`, `POST /v1/anchor`, and `POST /v1/sponsor-pointer` after verifying testnet genesis. Before inspecting or claiming payment, `POST /v1/anchor` verifies the token is `Active`, the witness is not the token owner, the Agent Card matches its on-chain hash, `countersign.witness` matches both `MetadataSet` history and the witness's own account, and `(prevAnchorTx, toSeq)` strictly extends the chain. It issues a `402` challenge (`PAYMENT-REQUIRED`) binding a deterministic SHA-256 memo to `(tokenId, toSeq, commitment, prevAnchorTx)`, verifies payment via either finalized Concordium `transferWithMemo` (`readAccountTransfer`) or an SSRF-hardened x402 facilitator (`--facilitator-url`), and persists payment state atomically (`mode 0600`) through `claimed -> broadcasted -> committed` (`PaymentLedger` never releases `broadcasted` or `committed` entries, preventing replay across crashes). Concurrent requests per `tokenId` are serialized via a per-token mutex, and request bodies are strictly capped at 64 KiB (`413` / `415`).
- **Zero-CCD owner pointer updates (`--sponsor-pointer`, default when supported):** Because `CIS-8004.setMetadata` checks `ctx.sender()` on chain, the agent owner signs a Protocol 10 fee-sponsored V1 transaction (`header.sponsor = witnessAccount`, zero CCD attached, `<12802,0>` `CIS-8004.setMetadata`, exact `anchorTxHash` payload, capped energy and bounded expiry) and posts it to `/v1/sponsor-pointer`. The witness fails closed on any tampered field, checks the owner's Ed25519 signature against on-chain credentials (`AccountInfo`) and dry-run `invokeContract`, co-signs as sponsor, submits the V1 transaction, and records crash-recovery state (`mode: 'sponsored'`). Owners pay zero CCD in transaction fees for `setMetadata`; pass `--no-sponsor-pointer` to submit `setMetadata` directly from the owner account instead, or `--payer-keyfile` / `--payment-signature` to pay x402 from a separate payer or facilitator. With `--witness-url`, `watch` consumes only 1 owner nonce per anchor (instead of 2) and refreshes the owner nonce before `setMetadata`.

`export` and `watch` read UNITARES `core.checkpoint_outbox` (`event_schema = 'checkpoint.recorded.v1'`) joined with `core.checkpoints` in read-only single-line JSON keyset batches (`LIMIT 5000` per page bounded by a single high-water `MAX(seq)` snapshot when multi-page, `--psql-timeout <ms>` defaulting to `30000`, `psql -X -q -v ON_ERROR_STOP=1 -At -c` with `PGOPTIONS='-c default_transaction_read_only=on'`, coercing nullable `report_excerpt` to `""`). By default they run `psql -d governance` unless `PGDATABASE` or `DATABASE_URL` is set (`DATABASE_URL` is mapped into `PG*` env vars supporting `host`/`port`/`user`/`password`/`dbname`/`sslmode`/`sslrootcert`/`sslcert`/`sslkey`/`connect_timeout`/`application_name`, defaulting empty dbname to `governance`, rejecting unsupported query parameters or multi-host authorities, and keeping passwords out of `argv`), or `--psql <cmd>`.

`watch` runs continuously (or once with `--once`, polling every `--poll-seconds 15` with capped jittered backoff up to `--max-backoff-seconds 300`), atomically creating (`mode 0600`, preserving symlinks and existing modes) or appending verified records to `--trail`, guarding single-writer access via `<canonical-trail>.lock` and a per-token lock (`$COUNTERSIGN_LOCK_DIR` or `~/.config/countersign/locks/token-12802-0-<token>.lock`), and persisting a crash-recovery state file (`<canonical-trail>.anchor-state.json`, `mode 0600`, override with `--state`) before broadcasting `registerData` and `CIS-8004.setMetadata` with finalized-nonce CAS (`allFinal`), finalized chain-slot expiry checks, and `maxOwnerTxs` budget reservation. `anchor` shares the trail/token locks, finalized-nonce CAS, and refuses new broadcasts while `pendingAnchor` exists unless `--tx` is given. Time thresholds (`--every-seconds`) seed from the latest on-chain anchor's block timestamp across restarts, and idle polls verify cached commitments before skipping history scans. Pass `--dry-run` to atomically sync/validate `--trail` and log the planned anchor without loading a signer or writing to chain or the anchor-state file.

`anchor`, `watch`, and `verify` make zero calls to the hosted Agent Registry MCP server: `anchor` and `watch` read history directly from the testnet node, re-check `countersign.anchor` immediately before submitting `registerData` and again before `setMetadata`, build `CIS-8004.setMetadata` locally with energy estimated via dry-run `invokeContract` (capped at 100,000 energy), and poll `getBlockItemStatus` for finalization. `register`, `card`, and `pin-card` use the hosted MCP server to construct unsigned payloads (`register` polls `agents_by_owner` and derives the printed badge locally; `register` and `pin-card` refuse any unsigned payload not targeting `<12802,0>` on testnet with the expected entrypoint; `pin-card` fetches the hosted card via the same SSRF-hardened `fetchAgentCard`).

## What this proves, and what it does not

- A passing check proves that the trail file is byte-for-byte the record that was committed at each anchor's block time, by the account that owns the registry entry or its active `countersign.witness` at that point in the entry's metadata timeline.
- It does not prove the record was true or complete before it was first anchored. I operate both the UNITARES server and the registry entry. The first anchor here was written after the fact, over records going back to 2 November, and records `1809..2555` were first anchored on 5 December, after Watcher's retirement.
- The badge check proves registration, active status and card integrity (`SHA-256` and `concordium-badge/v1` binding). It is not an endorsement of the agent and involves no review of its behaviour.
- The account that owns this entry was created with the testnet identity provider's placeholder identity. Nothing here links the agent to a real, identified owner.
- The canonical format is defined by this project, not by UNITARES. The exporter reads the server's `core.checkpoints` table; the server's own checkpoint digests are keyed and cannot be checked by outsiders, which is why Countersign defines its own.
- Records newer than the latest anchor are not covered until the next anchor.
- `verify` trusts zero hosted registry or indexer APIs: it reads contract views, contract state, block transaction events, and anchor transactions directly from a Concordium testnet gRPC node (`--node` / `COUNTERSIGN_NODE`, defaulting to `grpc.testnet.concordium.com:20000`). Point `--node` at your own synced testnet node to remove trust in the public endpoint as well.
- Ownership and history continuity rely on the verified invariants: `Mint.owner` equals the current owner (including Concordium account aliases), zero CIS-2 operators existed in `<12802,0>` state at registration, `CIS-8004.getAdmin` matches at registration and tip, no `Upgraded`, `AdminTransferred`, `Transfer`, `Burn`, `UpdateOperator(Add)`, non-owner `MetadataSet`, or unknown `<12802,0>` contract event occurred across any block where the owner's or admin's `accountNonce` increased (capped at 2000 owner/admin transactions since registration; accounts with more fail closed), and the contract's `sourceModule.moduleRef` at both registration and tip equals the pinned `REGISTRY_MODULE_REF` (`0e57473715d1c2a364fa626b8783688db32b7fac9d0e2fc97043da91e1a7d3eb`).
- This is a prototype. It has had no security audit, and it is not a compliance tool.

## Path to production

- **Anchoring on a schedule, from the server.** UNITARES already emits an immutable event for each recorded checkpoint. A subscriber on that stream can anchor every N records or every hour, which shrinks the window in which a record could be changed unseen.
- **Someone else holds the pen.** The weakness above is that the operator anchors their own agent's record. The fix is a witness: a separately owned service that checks the agent's badge and writes the anchor, paid per anchor over x402 with the transaction fee sponsored so the agent's account needs no CCD of its own. That service is built and has run on testnet for Auditor (above); what is missing is a witness operator who is not me.
- **A real owner.** On mainnet the registry entry's account comes from an identity provider that has verified a person or company, which is what gives the badge its meaning.
- **Portable records.** A trail file plus its anchors can be checked long after the server that produced it is gone.

## Licence

Apache-2.0.
