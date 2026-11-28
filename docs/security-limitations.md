# Security assumptions, limitations and unresolved assurance

**Do not interpret Stage 06 functional acceptance as cryptographic security certification.** The completed integration was tested on a **single trusted host** with synthetic data and a semi-honest protocol model. Separate Stage 04/05 security assurance has **not** been accepted as closed.

## Intended protections and data flow

- Bank A receives one reconstructed Boolean peer-corroboration result `e_B OR e_C`, not individual B and C evidence bits through the intended protocol interface.
- B/C use revision-pinned Swanky/Ocelot Chou–Orlandi OT with a per-session random mask and signed, scoped messages/session data. The construction's privacy claims rely on appropriate randomness, the backend's OT assumptions, honest execution and the defined role/data boundaries.
- Replay/expiry/authorization checks and durable local ledgers exist in the implemented collaboration crate; tested successful and rejection paths do **not** replace a formal end-to-end security proof.

## Limits that must not be hidden

1. **One-host trust:** all roles are provisioned and run on one host. The local orchestration process supplies synthetic contributor bits as CLI arguments; an operator/process observer can see them. No isolation against a malicious host or deployed interbank communications is established.
2. **Function-output leakage:** OR=0 inherently reveals both peer bits are zero. OR=1 still permits inference from collusion, repeated sessions, side information or knowledge of one party's own bit. The implementation's gating cannot remove all such information leakage.
3. **Semi-honest protocol assumptions:** no proof of protection against malicious/lying input contributors, dishonest cryptographic participants, compromised endpoints, malformed hostile hosting environments or colluding institutions.
4. **Independent TFHE and OT:** TFHE scores and collaboration decisions are bound by *trusted local orchestration*, not by a cryptographic composition proof or a cross-plane attestation. The original TFHE path uses local key management suitable for a demo, not distributed threshold FHE or DKG/TKMS.
5. **Model validity:** the 433-feature quantized scoring model is not a calibrated, externally validated fraud model. The local sigmoid is not a validated fraud probability; sample synthetic fixtures do not demonstrate detection performance or compliance.
6. **Production gaps:** no private entity resolution, independent-bank network transport, production institutional PKI, validated input truthfulness, mature secure operations, threat-model-driven privacy accounting or regulatory approval.
7. **Testing gaps:** TFHE cargo tests contain zero unit tests; the Python 21-case suite is mostly unit/interface/mock coverage. Real cryptographic execution comes from the separately recorded owner-native session, not Python alone.

## Outstanding independent-review concerns

The **Astra Stage 04/05 combined review** of 28 October 2026 retained a **Medium-severity `ASTRA05-01` test-oracle / crash-restart durability coverage concern**, plus other Low observations. This is an *assurance/coverage finding* and is not proof of a confirmed key-extraction exploit; however, it also has **not** been remediated and independently reverified as closed. Follow-up Stage 04/05 reviews were deferred, so the project must not claim their completion.

The **Astra Stage 06 independent source/evidence review** dated 1 November 2026 recommended a **qualified bounded integration PASS** with three **Low** issues: `ASTRA06-01` (negative-test oracle accepting nonzero process exit without exact negative output guarantees in an all-in-one harness), `ASTRA06-02` (repackaging an extracted candidate can produce duplicate manifest records), and `ASTRA06-03` (native adapter/failure-path test coverage gaps). These are **not** asserted fixed by rearranging a repository folder, and the review did **not** rerun cryptographic code natively.

To avoid ambiguity: the script and original manifest/provenance verifier discussed in these findings are **not included** in this staging package. Source packaging with SHA checks is not a substitute for re-running the impacted negative or durability tests. Any later remediation should have its own documented tests and owner acceptance.

## Publication hygiene

- Never commit `client_key.bin`, private signing keys, generated ciphertexts, private ledgers, `*.parquet` runtime fixtures, other sensitive runtime materials, or raw native-run directories. Public/secret *file presence* is not enough to show a string or log is safe: examine content before publishing.
- Do not commit entire Stage 04 R3 and Stage 06 ZIP archives or historical LLM review/terminal evidence without separate review; they can contain private keys or identifiers and would obscure the authoritative source.
- Git ignore patterns prevent accidental normal adds but do **not** erase any secrets already tracked or present in Git history. Inspect staged content and commits.
- Verify rights/licensing for original files, learned weights and third-party dependencies before redistributing. The root `LICENSE` file currently reserves rights; it does not select a permissive or copyleft licence.

## Security reporting

No dedicated vulnerability-disclosure contact is published in this first staging package. If you publish publicly, add an appropriate secure contact route and do not disclose key material in public issues.
