# TFHE + OT-Backed MPC for Private Multi-Bank Corroboration

**Status:** Research / systems-engineering prototype; Stage 06 bounded functional integration accepted by project Stage 00 on 31 October 2026. Broader Stage 04/05 security assurance remains open. **Not a production fraud detection or banking system.**

This repository packages two **separate Rust crates** and a Python integration runner. It demonstrates that a simulated Bank A can evaluate an existing 433-feature quantized linear model over TFHE-encrypted inputs, decrypt its own integer score, and combine it *locally* with an OT-backed peer-corroboration Boolean predicate from simulated Banks B and C.

The output of the peer protocol is `z = e_B OR e_C`. In the intended interface, only A reconstructs the predicate; it does not request the two input bits individually. The three roles execute **on one trusted host** using local Unix transport and synthetic data. This is application-level orchestration, **not cryptographic TFHE/MPC cross-plane composition or remote deployment of three isolated banks**.

## Repository layout

```text
tfhe-mpc-multibank/
├── README.md
├── LICENSE
├── .gitignore
├── tfhe/                         # Original TFHE 0.8.7 Rust crate
│   ├── Cargo.toml
│   ├── Cargo.lock
│   └── src/bin/...
├── mpc/                          # Revision-pinned Swanky/Ocelot MPC crate
│   ├── Cargo.toml
│   ├── Cargo.lock
│   └── src/...
├── integration/
│   ├── run_stage06.py            # Trusted-host synthetic orchestration
│   └── model/LR_weights_quantized.json
├── tests/
│   └── test_integration.py      # Python interface and mocked-runner tests
└── docs/
    ├── architecture.md
    ├── benchmarks.md
    └── security-limitations.md
```

This public-staging layout omits native runtime keys, prior-stage source bundles, raw execution evidence, generated ciphertexts, private ledgers, and Cargo build output. It is **not** a verbatim archive of the original Stage 06 candidate. Rust `.rs`, `Cargo.toml`, `Cargo.lock` and the quantized model were copied without content changes. Two Python files were adjusted for relative paths as a packaging-only change.

## What it does — and does not — establish

- **TFHE:** preserved 433-feature signed `FheInt32` scalar-multiply/accumulate workload using public quantized weights; a recipient holding the client key decrypts the raw score and computes an uncalibrated sigmoid outside FHE.
- **MPC:** library-backed Chou–Orlandi OT computes a fixed two-contributor Boolean OR under the stated protocol/session assumptions, with signed manifests, authorisation controls and an A-only reconstruction interface.
- **Integration:** after the TFHE and MPC results are independently available, a trusted local runner combines them into an illustrative *human-review* category. Neither component cryptographically authenticates the other's output.
- **Limits:** no independently deployed banks, multi-user or WAN transport, malicious-party security, model calibration, predictive-accuracy validation, private entity resolution, regulatory certification, or production key management.

The synthetic fixture harness accepts B/C bits as command-line inputs. Its trusted operator can see them: **do not equate the local fixture driver with privacy against that operator**. See [architecture](docs/architecture.md) and [security limitations](docs/security-limitations.md).

## Prerequisites

- macOS / Apple Silicon is the **owner-native evidenced configuration**: MacBook Air, M1, 8 GiB, macOS 15.1, arm64.
- Python 3 with the standard library, compatible Rust/Cargo installations, sufficient RAM/disk and internet access to retrieve locked Rust dependencies on first build.
- The recorded owner builds used **TFHE Rust 1.91.1** and **MPC Rust 1.77.2** with independent locked release builds. The TFHE crate enables `aarch64-unix`; compatibility on other platforms has not been established by the provided evidence.
- This is resource-intensive: the recorded fresh combined runs took roughly **24–30 minutes each**, excluding initial key generation.

Do not merge the Rust packages into a workspace or update pinned dependencies merely to simplify the repository structure. The MPC crate intentionally retains the internal name `stage03_collaboration`.

## Quick verification (from repository root)

**Tier 1 — Python-only tests** (do not execute TFHE or real OT):

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

**Tier 2 — Build and test the native MPC crate** (requires compatible Rust installation and Unix sockets):

```bash
cd mpc
cargo +1.77.2 build --release --locked --jobs 1
cargo +1.77.2 test --release --locked --jobs 1 -- --test-threads=1
cd ..
```

**Tier 3 — Build the TFHE binaries** (high resource cost):

```bash
cd tfhe
cargo +1.91.1 build --release --locked --jobs 1
cd ..
```

Run the full synthetic demonstration **from repository root**, using a new output directory that is not tracked by Git:

```bash
python3 integration/run_stage06.py --output run_local_01 --repetitions 1
```

A repetition performs **two fresh TFHE inputs**, with four real OT truth-table sessions per input; six of the eight MPC cases reuse a prior TFHE result. The runner generates keys/state under `run_local_01/private-runtime/`; never add those files to Git. Repeating the command requires a **new** output directory, by design. Check `results.json` for `status: PASS`, exact integer parity, and the case-level `fhe_result_reused` indicator. A successful Python-only unit test does not establish native cryptographic execution.

The full native verification programme was run by the project owner on a Mac. **This rearranged repository has now passed both locked Rust release builds, 148 MPC Rust tests (with one additional test intentionally ignored), and 21 Python integration tests on the owner's Mac.** The complete native end-to-end demonstration was previously verified in the original Stage 06 implementation, but has not been rerun from this rearranged repository. End-to-end reproducibility from a fresh clone therefore remains unverified. See [benchmarks](docs/benchmarks.md).

## Model and dataset provenance

The repository's 433-feature quantized logistic-regression model was trained by the project author using the **IEEE-CIS Fraud Detection** dataset obtained from Kaggle. The repository includes the resulting coefficient/metadata JSON for research demonstration, **not the underlying competition transaction or identity records**. The identical coefficient file was previously published with the [original TFHE implementation](https://github.com/fhebe-dev/tfhe-rs-fraud-inference-refactor_V4/blob/main/data/LR_weights_quantized.json). Kaggle competition data access and permitted uses remain subject to the [IEEE-CIS competition rules](https://www.kaggle.com/c/ieee-fraud-detection/rules). This repository does not grant rights to redistribute the original Kaggle dataset or assert that the trained model is approved for commercial deployment.

## Research evidence and publication status

- Historical Stage 06 owner-native evidence: two synthetic encrypted/plaintext integer parity checks and eight real-OT MPC sessions; bounded functional acceptance issued 31 October 2026.
- Stage 06 independent **LLM source/evidence review**, dated 1 November 2026, was advisory, did **not** rerun native Mac binaries, and recorded three nonblocking Low integration findings.
- Earlier Stage 04/05 security-assurance findings remain unresolved, including one Medium test-oracle concern. The functional milestone is not a cryptographic security certification.
- A poster extended abstract titled *TFHE + OT-Backed MPC for Private Multi-Bank Corroboration* was submitted to FHE.org 2027 on 1 November 2026 (EasyChair #39). **Submission does not mean acceptance.**

## Publishing checklist

Before pushing to a **public** GitHub repository: (1) verify local builds and Python tests; (2) review *all* staged content for passwords, tokens, private keys, paths and identity information; (3) confirm rights to publish the 433-weight model and third-party attribution; (4) make a deliberate licensing choice—`LICENSE` currently reserves rights rather than granting an open-source licence; (5) inspect Git's staged file list and ensure there are no generated keys or runtime files. Do not copy the entire private stage/evidence tree into this repository.

**Licensing:** The `LICENSE` file is a conservative placeholder requiring the owner's decision. No open-source licence is implied.
