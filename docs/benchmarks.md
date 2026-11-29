# Verification results and exploratory performance

## Evidence provenance

The performance timings and end-to-end TFHE/MPC results below are from the **project owner's original native Apple M1 MacBook Air** Stage 06 execution, accepted for a bounded functional milestone in the **Stage 00 record dated 31 October 2026**. This GitHub-staging copy reorganises the same Rust/model source and adjusts only Python repository-relative paths. **The rearranged repository subsequently passed both locked Rust release builds, 148 MPC Rust tests (with one additional test intentionally ignored), and 21 Python integration tests on the owner's Mac.** The complete native end-to-end demonstration was **not** rerun from this rearranged repository. The timing measurements are historical results, not fresh-clone measurements; end-to-end reproducibility from a fresh clone remains unverified.

Host: Apple M1, 8 GiB RAM, macOS 15.1, arm64. TFHE Rust/Cargo version 1.91.1; MPC version 1.77.2. Separate locked release builds and release-profile tests were used. No tested Linux/x86 throughput or network measurement is established.

## Observed correctness and tests

| Evidence | Observed result | Meaning |
|---|---|---|
| Fresh TFHE inputs | 2 inputs, signed integer parity `-6,239,002` and `6,238,998` | Decrypted raw scores matched plaintext integer oracles exactly on **two different synthetic 433-feature vectors** |
| Real-OT sessions | 8 sessions: `00→0`, `01→1`, `10→1`, `11→1` twice | Six sessions intentionally reused the two TFHE results |
| Additional driver checks | 10 scenarios | Included expected `MissingShare`, `Expired`, `Unauthorized`, and `Replay` failures |
| MPC Rust native suite | 133 passed library tests; 1 ignored worker; 1 driver test passed; 14 doctests passed | Owner-executed release-profile test evidence |
| Python test suite | 21 passed | Interface/oracle/mock orchestration, **not** an FHE or real-OT execution |
| TFHE cargo test harnesses | 5 harnesses exited successfully, 0 Rust unit tests | Do not report these as five tested algorithms |

## Timings

| Metric | Samples | Range | Median | Interpretation |
|---|---:|---|---:|---|
| Combined post-key-generation wall | 2 | 24.29–29.94 min | **27.12 min** | Two *different* synthetic inputs, first MPC case per input; excludes initial keygen |
| TFHE server subprocess | 2 | 22.97–28.27 min | **25.62 min** | Includes key/model loading, proof verification, encrypted arithmetic and response serialization |
| Encrypt including CRS/proof/I/O | 2 | 78.48–100.03 s | **89.26 s** | Includes proof creation and I/O; not isolated encryption-only time |
| MPC internal session interval | 8 | 21.14–38.34 ms | **26.40 ms** | Includes admission/readiness, evidence, real OT, signed delivery and reconstruction; excludes provisioning and process startup |

The combined measurement starts **after** the synthetic fixture is generated and includes Parquet preparation, encryption and proof construction, server evaluation, decryption, the *first* MPC session, validation, local fusion and logging/fixture-hash work. Initial key generation and the remaining three peer-input cases for each TFHE score are excluded. Other MPC process invocations are therefore not separate fresh combined samples.

The internal MPC session interval is **not** OT-only online latency or total subprocess wall time. It excludes provisioning and process startup and mixes cold/new and reused on-disk local state. For those reasons the intervals cannot be added or compared as if they are identical benchmark scopes. The TFHE experiment had n=2 and MPC n=8; neither supports tail-latency, repeatability, scaling, throughput or production overhead claims.

No communication byte counts, isolated OT setup/online timings, remote latency, or controlled TFHE-only baseline comparison were recorded in this limited campaign. In particular, do not describe the integration as having a measured “less than 1% overhead.”

## Reproduction tiers

1. `python3 -m unittest discover -s tests -p 'test_*.py' -v` checks the Python oracle, checks and orchestration mock.
2. `cd mpc && cargo +1.77.2 test --release --locked --jobs 1 -- --test-threads=1` checks the native MPC crate on a supported system.
3. `cd tfhe && cargo +1.91.1 build --release --locked --jobs 1`, then `python3 integration/run_stage06.py --output run_local_01 --repetitions 1` from the repo root (after both Rust crates have release binaries). Allow tens of minutes and retain outputs locally.
4. The archived owner-native verification ZIP and Stage 00 acceptance record are historical evidence held separately from this public staging tree, **not** bundled here because the raw files include secrets and private runtime directories.

The prior independent Stage 06 LLM review inspected source and native evidence, but did not independently re-execute the Mac build or FHE workload. The outstanding Stage 04/05 security review remains separate from these functional measurements.
