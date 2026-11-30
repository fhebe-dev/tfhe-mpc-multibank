# Private Multi-Bank Fraud Corroboration with TFHE and OT-Backed MPC

**An applied privacy-enhancing technology (PET) engineering prototype in Rust and Python.** It explores whether three banks could combine fraud signals without pooling their underlying transaction records or directly exchanging individual peer indicators.

The demonstration joins two distinct computations:

1. **TFHE encrypted inference:** simulated Bank A evaluates a 433-feature quantized linear fraud-scoring model on encrypted transaction features, then decrypts its own integer score.
2. **Oblivious-transfer-backed MPC:** simulated Banks B and C contribute Boolean indicators to a Chou–Orlandi OT protocol. Bank A reconstructs the permitted aggregate, **e_B OR e_C**, rather than requesting each indicator directly.

Bank A then combines its decrypted score and the peer corroboration result into an **illustrative human-review category**, not an automated fraud decision.

**Scope:** This is a **single-host, synthetic-data systems-engineering demonstration**, not three independently deployed banks, a production fraud detector, or a formally secure TFHE/MPC composition. The trusted test runner can see the synthetic B/C inputs. The intended protocol interface and the test harness have different privacy boundaries.

## Demonstrated results

The following results come from the author's original native Stage 06 implementation, tested on an Apple M1 MacBook Air (8 GiB RAM). They are **bounded functional evidence**, not a production performance or security assessment.

| Evidence | Observed result |
| --- | --- |
| Encrypted-score correctness | **2 distinct synthetic 433-feature inputs**; decrypted TFHE integer scores exactly matched plaintext oracles (−6,239,002 and 6,238,998) |
| Real oblivious transfer | **8 Chou–Orlandi OT sessions**: all four B/C Boolean combinations tested twice |
| Additional rejection/boundary checks | **10 scenarios**, including missing-share, expiry, unauthorized and replay outcomes |
| Recorded combined runtime | **27.12 min median**, 2 fresh TFHE inputs; excludes initial key generation |
| Recorded MPC session interval | **26.40 ms median**, 8 sessions; includes local session handling, real OT and reconstruction, but **excludes provisioning and process startup** |
| Checks on the GitHub-packaged version | Both locked Rust release builds, **148 MPC Rust tests passed** (1 more intentionally ignored), and **21 Python integration tests passed**, as reported from the author's Mac |

**Measurement caution:** The combined runtime and the MPC session interval measure different scopes and sample sizes; they are not directly comparable. The six additional MPC cases reused an existing TFHE score. No WAN latency, scaling, throughput, detection accuracy or cryptographic composition overhead was established.

See [verification details and benchmark definitions](docs/benchmarks.md).

## How the prototype works

~~~text
TFHE path (simulated Bank A)                Peer-corroboration path (B and C)

A's 433 transaction features                B's Boolean indicator e_B
        |                                   C's Boolean indicator e_C
        v                                           |
Encrypt + generate proof of                         v
ciphertext knowledge                       Chou–Orlandi 1-of-2 OT
        |                                   (Swanky/Ocelot backend)
        v                                           |
Verify proof, evaluate                              v
encrypted quantized linear model             Masked contributions
        |                                           |
        v                                           v
A decrypts integer score                  A reconstructs e_B OR e_C
        |                                           |
        +------------------+------------------------+
                           |
                           v
              Trusted local application fusion
                           |
                           v
              Illustrative human-review category
~~~

The MPC construction uses a fresh random bit **r**. Bank B offers **(r XOR e_B, r XOR 1)** as its two OT messages. Bank C selects using **e_C** and receives one masked value **m**. After signed, session-bound deliveries, Bank A computes **r XOR m = e_B OR e_C**. This is implemented with **real Chou–Orlandi OT** from a revision-pinned Swanky/Ocelot backend, not a mocked OT result in the native protocol path.

The aggregate itself leaks information inherent in Boolean OR: for example, a zero result reveals that both indicators are zero. Collusion, repeated queries and side information can disclose more. The protocol is analysed only under the documented assumptions; it does **not** establish privacy against the trusted host operator running this demo.

The TFHE path uses **tfhe-rs 0.8.7** with signed `FheInt32` encrypted arithmetic and public, quantized model weights. The server verifies a proof of ciphertext knowledge before evaluation. The sigmoid is calculated **after decryption**, not homomorphically, and is **uncalibrated**. The model is not validated for predictive fraud-detection quality.

**These are separate cryptographic planes:** their outputs meet in a trusted Python orchestration layer. There is **no cryptographic binding** between the TFHE score and the MPC execution, and no security proof for their combined deployment.

[Architecture and trust boundaries](docs/architecture.md) · [Security assumptions and limitations](docs/security-limitations.md)

## Engineering work illustrated

- **Encrypted application integration:** multi-binary TFHE pipeline with public-key encryption, proof generation/verification, encrypted linear inference and client-side decryption.
- **Actual OT-backed collaboration:** role-separated B/C contributions, OS-random masking, typed share handling and an A-only reconstruction interface.
- **Authenticated session handling:** signed requests and deliveries, pinned identities, scoped authorizations, execution-context checks, expiry controls and durable replay records.
- **Failure-path testing:** Boolean truth tables, malformed/duplicate/missing messages, authorization and expiry failures, replay scenarios, transport interruption and state-handling tests.
- **System-level orchestration:** two independent Rust crates connected by a Python runner that checks exact integer parity, peer-result correctness and local fusion.

These safeguards strengthen the research prototype but do not replace an independent security proof, malicious-party threat model or production assurance.

## Repository structure

| Path | Purpose |
| --- | --- |
| [tfhe/](tfhe/) | Original tfhe-rs 0.8.7 encrypted fraud-inference crate and Stage 06 I/O adapter |
| [mpc/](mpc/) | Rust MPC crate with revision-pinned Swanky/Ocelot OT, session controls and tests |
| [integration/run_stage06.py](integration/run_stage06.py) | Trusted-host synthetic integration runner |
| [integration/model/](integration/model/) | Quantized 433-feature model coefficients |
| [tests/](tests/) | Python unit/interface and mocked-orchestration tests |
| [docs/](docs/) | Architecture, measured results and security limitations |

The published tree is a **repackaging** of the original Stage 06 implementation, not a verbatim historical archive. Rust source, manifests, lockfiles and the quantized model were copied without content changes; two Python files received repository-relative path adjustments. Runtime keys, generated ciphertexts, private ledgers, raw native evidence and build outputs are intentionally excluded.

## Build, test and run

**Owner-tested environment:** macOS 15.1 on Apple Silicon (M1, 8 GiB RAM), Python 3, Rust toolchains **1.77.2** (MPC) and **1.91.1** (TFHE), and enough disk/RAM for resource-intensive locked release builds. The TFHE crate enables the `aarch64-unix` feature. Linux/x86 compatibility has not been established in the reported evidence.

From the repository root:

**1. Python checks** — these do **not** execute TFHE or real OT:

~~~bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
~~~

**2. MPC native build and tests:**

~~~bash
cd mpc
cargo +1.77.2 build --release --locked --jobs 1
cargo +1.77.2 test --release --locked --jobs 1 -- --test-threads=1
cd ..
~~~

**3. TFHE native build:**

~~~bash
cd tfhe
cargo +1.91.1 build --release --locked --jobs 1
cd ..
~~~

**4. Full synthetic demonstration** — run from the repository root, after both builds:

~~~bash
python3 integration/run_stage06.py --output run_local_01 --repetitions 1
~~~

Use a **new, previously nonexistent output directory** for each run. The runner creates private keys/state inside its local output directory; **never commit that directory**. A repetition evaluates two fresh TFHE inputs and four real OT truth-table sessions for each, reusing each decrypted TFHE result across its four peer cases. Examine `run_local_01/results.json` for `status: PASS`, the parity checks and `fhe_result_reused` markers. The recorded full runs took approximately **24–30 minutes after initial key generation**.

Keep the two Rust packages and pinned dependency versions separate; the MPC package retains its original internal name `stage03_collaboration`.

### Verification status of this published version

The **original Stage 06 implementation** completed native end-to-end testing and was accepted for a **bounded functional milestone on 31 October 2026**. The repackaged GitHub tree subsequently passed both locked Rust builds, the reported 148 MPC native tests and 21 Python tests.

**The complete native TFHE + real-OT end-to-end demonstration has not yet been rerun from this reorganized repository.** Therefore, fresh-clone end-to-end reproducibility has **not** been established for the published layout. The timings above are historical owner-native observations, not a new benchmark of this checkout. See [benchmarks](docs/benchmarks.md) for the distinction.

## Security boundaries and outstanding review findings

The system deliberately does **not** claim:

- independently hosted or mutually isolated banking institutions, networked interbank transport, or secrecy from the trusted fixture operator;
- malicious-party or collusion resistance, validated truthfulness of contributor inputs, or a formal FHE/MPC secure-composition proof;
- private entity resolution, production key management/PKI, threshold FHE decryption, regulatory approval or operational readiness;
- calibrated fraud probabilities or measured predictive fraud-detection effectiveness.

Earlier Stage 04/05 security assurance remains open, including a **Medium-severity test-oracle/crash-restart durability coverage concern**. A subsequent Stage 06 **LLM-assisted source/evidence review** provided an **advisory, qualified bounded integration PASS** and recorded three Low findings; it **did not independently rerun the native binaries**. These reviews are **not cryptographic security certification**, and the documented findings have not been represented as fixed by repackaging. Full details: [security limitations and unresolved assurance](docs/security-limitations.md).

## Data, publication and licensing

The quantized model was trained by the project author using the **IEEE-CIS Fraud Detection** Kaggle dataset. This repository publishes coefficient/metadata JSON, **not the underlying transaction or identity dataset**. The same model was published in the [earlier TFHE project](https://github.com/fhebe-dev/tfhe-rs-fraud-inference-refactor_V4/blob/main/data/LR_weights_quantized.json). The competition dataset remains subject to its [Kaggle rules](https://www.kaggle.com/c/ieee-fraud-detection/rules); this demonstration does not assert commercial model or data-use rights.

An extended-abstract poster, *TFHE + OT-Backed MPC for Private Multi-Bank Corroboration*, was **submitted** to FHE.org 2027 on 1 November 2026. Submission **does not imply acceptance**.

**Licence:** The repository is publicly readable but its original code is **all rights reserved**, as described in [LICENSE](LICENSE). It is **not offered under an open-source licence**. Third-party dependencies retain their own licences.
