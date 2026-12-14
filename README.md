# pq-compact-module

> **Status.** Experimental, unaudited research implementation, **off by default**. None of the modules, verifiers, or suites in this repository have undergone a security audit, and none are included in the frozen `glaux v0.6.0` (`d7dfcb46`) reference build (unaudited) or deployed for real funds.

Optional Falcon-512 post-quantum everyday spending module and EVM verifiers built for `ANCHORED | MODE_PQ` Glaux accounts (native PQ-at-birth via `GlauxEntry`, post-migration via `glaux.migra` / `glaux.pqSetModule`, and preserved scheme dispatch via `glaux.upgrade` tag `0x01`).

Author: Samuele Martinalli (@bernalli)

## Why this repository is separate

`glaux` defaults to classical everyday authentication (P-256 / WebAuthn / secp256k1) backed by a dormant `SLH-DSA-SHA2-128s` emergency reserve (`glaux-eth/slh-dsa-verifier`). Post-quantum signatures are substantially larger and costlier on-chain, and padded Falcon-512 over Ethereum adds lattice and floating-point signing complexity absent from stateless hash-based reserves.

Keeping `pq-compact-module` separate keeps core Glaux and the `SLH-DSA-SHA2-128s` reserve minimal while allowing opt-in experimentation with compact everyday PQ signing for accounts in `MODE_PQ`.

### Trade-offs & cryptographic caveats

| Option | Principal advantage | Principal trade-off |
|---|---|---|
| Classical EOA (`secp256k1`) | Universal tooling and lowest gas (`~21k` base tx, `3k` `ecrecover`) | Classical security only |
| Passkeys / `P-256` (`EIP-7951`) | Hardware-backed keys (`~6.9k` precompile when active) | Classical security only |
| `SLH-DSA-SHA2-128s` reserve | Conservative hash-based security (FIPS 205) | Large calldata (`7,856 B` raw / `7,889 B` `PqSig`) and `~812k–900k` single-sig verification gas |
| Falcon-512 SHAKE (`SUITE_ID = 1`) | Compact two-seat calldata (`1,339 B` for `2 × 666 B + 7 B`), Round-3 padded transcript | `~2.79M` two-seat validation gas; Round-3 Falcon (not final NIST FIPS 206 / FN-DSA); constant-time floating-point Gaussian signing |
| Falcon-512 Keccak (`SUITE_ID = 2`) | Lower EVM validation cost (`~1.20M` two-seat gas) | **Non-standard** Glaux Keccak-256 counter PRNG (`keccak256(nonce40 \|\| digest32 \|\| uint32be(i))`) incompatible with Round-3 Falcon, NIST FN-DSA, and `ZKNoxHQ/ETHFALCON` (custom signer required) |

Neither experimental Falcon verifier has received independent cryptographic certification.

## Architecture & lifecycle

### Core components (`src/`)

| Contract | Role | Deployed Size (`solc 0.8.28`) |
|---|---|---:|
| [`CompactModuleV2`](src/CompactModuleV2.sol) | Active singleton `delegatecall` module for `ANCHORED \| MODE_PQ` accounts, content-addressed policy enrollment, direct/ERC-1271/ERC-4337 paths | `12,140 B` |
| [`CompactKeyRegistry`](src/CompactKeyRegistry.sol) | Content-addressed `CREATE2` (`CompactKeyBlob`) storage publishing validated `1,024 B` NTT Falcon-512 public keys | `2,154 B` |
| [`Falcon512PaddedShake`](src/verifiers/Falcon512PaddedShake.sol) | Round-3 padded Falcon-512 verifier over SHAKE-256 (`SUITE_ID = 1`, via [`Shake256`](src/verifiers/Shake256.sol) and [`Ntt512`](src/verifiers/Ntt512.sol)) | `8,112 B` |
| [`Falcon512PaddedKeccak`](src/verifiers/Falcon512PaddedKeccak.sol) | Custom Keccak counter-PRNG Falcon-512 verifier (`SUITE_ID = 2`) | `6,791 B` |
| [`CompactModule`](src/CompactModule.sol) | Legacy per-account immutable prototype for `glaux v0.5.0` historical comparison | `7,388 B` (template) |

### Account eligibility & routing

`CompactModuleV2` checks `ANCHORED | MODE_PQ` and routes according to `UPGRADED` (`src/CompactModuleV2.sol:103-118`, `:205`):

| Account state | Enrollment & dispatch path | Notes |
|---|---|---|
| Classical (`MODE_PQ == 0`) | Rejected | Module refuses activation |
| Native PQ birth (`MODE_PQ == 1`, `UPGRADED == 0`) | Initial policy committed at birth (`INIT_POLICY_SLOT`), optional atomic `SEL_ENROLL_AND_SPEND` | Full support via `MODULE_SLOT`: `enrollPolicy`, `SEL_COMPACT_SPEND`, ERC-1271, ERC-4337 |
| Migrated / rotated (`MODE_PQ == 1`, `UPGRADED == 0`) | `glaux.migra` or `glaux.pqSetModule`, then `enrollPolicy` | Full support via `MODULE_SLOT` |
| Upgraded (`MODE_PQ == 1`, `UPGRADED == 1`) | Preserved in `PQ_SCHEME_SLOT` on `glaux.upgrade`; `SEL_ENROLL_AND_SPEND` reverts | Compact spend via `glaux.upgrade` tag `0x01`; ERC-1271 and ERC-4337 routing belong to the replacement core (custom cores must enforce `LOCK`) |

## Operational constraints & ERC-4337 `v0.7` qualification

Implements the ERC-4337 `v0.7` account interface (`validateUserOp` / `SEL_COMPACT_EXEC4337`) against EntryPoint `0x0000000071727De22E5E9d8BAf0edAc6f37da032`, **tested only against local EntryPoint and fixture paymaster mocks**:

- **Exceeds standard public mempool limits**: Measured `validateUserOp` frame costs (`1,197,493–2,828,056` gas) exceed typical `500,000` public bundler validation caps, and the four-seat counterfactual fixture embeds `31,556 B` of SLH-DSA reserve birth proofs (`initCode`), exceeding `8,192 B` standard UserOperation size limits. Real deployment requires an alternative mempool or custom bundler configuration.
- **Mandatory counterfactual key-blob pre-publication**: `CompactKeyRegistry.publish(blob)` deploys a `CompactKeyBlob` via `CREATE2` using `TSTORE`/`TLOAD`. Before submitting an ERC-4337 `UserOperation` whose `initCode` calls `SEL_ENROLL_AND_SPEND`, callers **must** execute `CompactKeyRegistry.publish(blob)` in a prior transaction so `_enroll` hits the read-only `target.codehash == keysHash` fast path (avoiding ERC-7562 `TSTORE` and secondary `CREATE2` violations during validation).
- **Empty sentinel birth spend & nonce separation**: Counterfactual `initCode` pairing `SEL_ENROLL_AND_SPEND` in ERC-4337 requires `validUntil == type(uint40).max` and an empty `0x00` call batch (empty sentinel votes never expire across time, though nonces are single-use). ERC-4337 executions leave the direct-spend `STATE_SLOT` nonce unchanged, so pending signed direct spends remain valid unless superseded by a direct spend or epoch rotation. Direct `_spend` enforces `p.validAfter <= block.timestamp`, whereas EntryPoint `v0.7` enforces `validAfter < block.timestamp`.
- **Bundler gas estimation**: Malformed-length signatures exit early without running the NTT verifier (`validateUserOp` returns `1` at `src/CompactModuleV2.sol:358-359` without reverting; invalid per-seat headers short-circuit in `Falcon512Codec`); use a full `1,339 B` two-seat signature envelope (`5 B validUntil + 1 B seatA + 1 B seatB + 2 × 666 B`) with valid headers for worst-case validation gas estimation.
- **Policy expiry**: Once `block.timestamp > policy.validUntil`, spending and ERC-1271 validation stop until the Glaux PQ reserve installs a new epoch/policy.

## Evidence scope & measured local costs

### Test & mock boundaries

- **Standalone suites (`30` tests, `7` suites)**: Execute actual `Ntt512`, `Shake256`, verifier KATs/mutations (`Falcon512PaddedShake`/`Keccak`), `CompactModule` unit harness, runtime bytecode pin/size assertions (`PinAndSizeGuards.t.sol`), source path hygiene (`NoLocalPaths.t.sol`), and the EIP-7951 P-256 precompile fork check (`HardforkTest` at `test/CompactModuleV2.t.sol:771`, shared with the `53`-test integration count below); only `CompactModulePoCTest` uses `MockFalconVerifier`.
- **`glaux v0.6.0` integration suite (`53` tests, `11` suites in `test/CompactModuleV2.t.sol`)**: Executes real compiled `glaux v0.6.0` (`d7dfcb46`) core contracts, EntryPoint `v0.7`, real `CompactModuleV2`, `CompactKeyRegistry`, and real Falcon-512 verifiers with OpenSSL-generated SLH-DSA birth proofs, while mocking SLH reserve votes (`ReserveTransitions`), using a minimal local `ReplacementCore` mock for upgrade tests, local `TokenPaymasterFixture`/`GasTokenFixture` for sponsored `handleOps`, and stubbed verifiers in the dispatcher `SingletonOpcodeTests` trace (full verifier ERC-7562 profiling remains separate).

### Measured frame gas (`CompactModuleV2.t.sol`)

Measured on nested test frames against pre-warmed / pre-published fixtures (excluding top-level `21,000` tx intrinsic gas and EIP-7623 calldata floors; ERC-1271 records the second call frame). Indicative benchmark logs, not SLA bounds:

| Operation | Prague Keccak | Prague SHAKE-256 | Osaka Keccak | Osaka SHAKE-256 |
|---|---:|---:|---:|---:|
| `enrollPolicy` | `1,057,426` | `1,057,379` | `1,172,094` | `1,172,035` |
| ERC-4337 validation frame | `1,197,493` | `2,789,556` | `1,235,993` | `2,828,056` |
| ERC-4337 execution frame | `52,665` | `52,618` | `55,465` | `55,418` |
| Native `handleOps` | `1,349,536` | `2,941,552` | `1,413,624` | `3,005,700` |
| Direct spend | `1,201,085` | `2,794,133` | `1,284,825` | `2,877,825` |
| ERC-1271 static relay | `1,161,804` | `2,673,908` | `1,205,304` | `2,717,408` |
| 4-seat birth + 2 UserOps | `7,486,693` | `12,106,418` | `8,118,261` | `12,738,022` |

Both [`foundry.toml`](foundry.toml) (Prague) and [`foundry.osaka.toml`](foundry.osaka.toml) (Osaka, `isolate = true`, EIP-170 `code_size_limit = 24576`) compile bytecode with `evm_version = "prague"` so runtime code stays byte-identical while simulating Osaka execution isolation and precompile semantics.

## Build and test

Requires Foundry `v1.7.1` with Solidity `0.8.28` (`~/.svm/0.8.28/solc-0.8.28`).

### Standalone verifier, pin, NTT, and unit suites (zero external artifacts)

```bash
forge fmt --check
forge test --offline --no-match-contract 'Glaux|Singleton|GasReport'
FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --no-match-contract 'Glaux|Singleton|GasReport'
```

Expected: **30 tests across 7 suites pass** (`CompactModulePoCTest`, `CompactModulePolicyTest`, `VerifierVectorsTest`, `Ntt512Test`, `NoLocalPathsTest`, `PinAndSizeGuardsTest`, `HardforkTest`).

### `glaux v0.6.0` singleton integration suite

Populate gitignored `glaux-core-out/` from a compiled checkout of `glaux-eth/glaux` at `d7dfcb46`:

- `glaux-core-out/{EntryPoint,P256Verifier,GlauxSlhVerifier}.sol/*.json`
- `glaux-core-out/v060/{GlauxAccount,GlauxChecks,GlauxCold,GlauxEntry}.sol/*.json`

```bash
forge test --offline --match-path test/CompactModuleV2.t.sol
FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --match-path test/CompactModuleV2.t.sol
```

Expected: **53 tests across 11 suites pass**.

### Historical `glaux v0.5.0` prototype suites

Populate `glaux-core-out/{P256Verifier,GlauxSlhVerifier,GlauxAccount,GlauxChecks,GlauxCold}.sol/*.json` from `glaux` commit `75195e5d` (`v0.5.0`), then run `GlauxV050IntegrationTest`, `FalconGlaux.t.sol`, and `GasReport.t.sol` (also exercised by CI job `integration-v050`).

## Vector regeneration

| Script | Prerequisites | Output |
|---|---|---|
| [`scripts/gen_falcon_vectors.py`](scripts/gen_falcon_vectors.py) | Python 3.10+, C compiler, `scripts/reference/Falcon-impl-20211101.zip` | `round3_padded_kats.json`, `keccak_prng_kats.json`, `boundary_vectors.json` |
| [`scripts/gen_singleton_vectors.py`](scripts/gen_singleton_vectors.py) | Foundry, `glaux v0.6.0` artifacts in `glaux-core-out/`, C compiler, OpenSSL 3.5+ | `singleton_kats.json` |
| [`scripts/gen_glaux_vectors.py`](scripts/gen_glaux_vectors.py) | Foundry, `glaux v0.5.0` artifacts in `glaux-core-out/`, Python 3.10+, C compiler | `glaux_kats.json` |

## Related repositories

- [`glaux-eth/glaux`](https://github.com/glaux-eth/glaux) — Core `2-of-3` / `2-of-4` personal EVM smart account with dormant `SLH-DSA` PQ reserve
- [`glaux-eth/slh-dsa-verifier`](https://github.com/glaux-eth/slh-dsa-verifier) — Minimal `2,058 B` pure-Solidity NIST FIPS 205 `SLH-DSA-SHA2-128s` verifier
- [`glaux-eth/fips205-evm-bench`](https://github.com/glaux-eth/fips205-evm-bench) — Differential corpus and gas/calldata benchmark harness (`GlauxSlhVerifier`, Arc, `EIP-8538`)

## Attribution & license

Author: Samuele Martinalli ([@bernalli](https://github.com/bernalli))

Claude, Codex, and Gemini assisted with implementation and review.

MIT — see [`LICENSE`](LICENSE) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
