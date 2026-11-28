# Architecture and trust boundaries

## Three bank roles, two cryptographic planes

The original TFHE workflow is independent of the new corroboration workflow:

```text
TFHE plane (existing)                   OT-backed MPC plane (added)
---------------------                   ---------------------------
Bank A transaction features              B private predicate e_B
    |                                         |
 encrypt 433 signed integers              B chooses fresh random r
    |                                         |  messages (r XOR e_B, r XOR 1)
 server uses public quantized weights   C selects e_C via real 1-out-of-2 OT
    |                                         |
 encrypted integer score                 C obtains m (masked OT output)
    |                                         |
 Bank A decrypts score                   B -> A sends r; C -> A sends m
    |                                         |
    +--------- trusted A-side local fusion <- A computes r XOR m = e_B OR e_C
                                   |
                    illustrative human-review category
```

For 1-out-of-2 oblivious transfer, B sends `M0 = r XOR e_B` and `M1 = r XOR 1`, and C selects `e_C`, obtaining only `m = M[e_C]` under the OT security assumptions. A gets `r` and `m` and reconstructs the allowed OR result. The Boolean OR leaks information inherent to the function (e.g., OR=0 reveals both inputs zero); collusion and side information can reveal more.

## Implementation boundaries

The independent Rust crates are `tfhe/` (TFHE-rs 0.8.7; a quantized signed-integer linear scorer) and `mpc/` (Stage03 collaboration crate with later Stage04 safeguards, Swanky/Ocelot OT pinned at revision `553ede0dc97fa6db06d87db395dad4501f0473b1`). The local `integration/run_stage06.py` process orchestrates the two separately built packages, checks integer parity against an integer oracle, and constructs a nonautomatic illustrative recommendation. It does not implement a cryptographic cross-plane binding of TFHE score to MPC session identity.

The TFHE model consists of 433 public integer weights, bias `-2`, `scale_factor=1000`, and a fixed feature/weight product divisor of 1,000,000 for the score display. Its sigmoid is calculated **after decryption**, not homomorphically. The fixed model is **not** validated for predictive quality, and its displayed sigmoid is uncalibrated; no claim of fraud-detection accuracy is made.

## Local security context

The prototype runs all parties on a single trusted host with role-specific Rust contexts and Unix stream pairs. The driver provisions local synthetic identities, scoped grants, a previous closed UTC-day evidence window, and durable local ledgers. Signed manifests, expiry and replay controls are implemented within the collaboration crate and constrained by the documented semi-honest/controlled-host threat model.

The trusted Python fixture runner passes synthetic B/C bits explicitly to the local MPC driver; the OS process invocation and logs/metadata of this research harness are **not secret from the host operator**. Peer privacy describes intended protocol data flow, not isolation of actual bank institutions or secrecy from the trusted test controller. The MPC output is not broadcast to contributors through the intended interface; nonetheless, parties may infer from their own inputs and other information.

The model weights are public. The TFHE cryptographic key material, per-bank signing keys, local ledgers and ciphertexts produced during runs are **not** repository source files and must not be published. No production PKI, independent bank networking, threshold FHE key management, or input-truthfulness protection is implemented.

## Why keep two independent implementations?

The project intentionally preserves the previously verified TFHE binary pipeline while adding a separate, revision-pinned OT-based corroboration protocol. Application-level fusion at Bank A is narrower and simpler than claiming a combined FHE/MPC cryptographic protocol. As a consequence, **functional integration does not itself prove secure composition**. The documented output and trust model, rather than technology labels alone, define what this demonstration establishes.
