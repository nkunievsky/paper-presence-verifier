# Generating a proof for one audited recording second

The experiment measures the author's cost of proving that a sampled second has the right marker and belongs to a checkpoint timestamped on time. The unit in the results is an **audited second**. A 1,000-second allocation with three selected seconds calls for three such checks. Generating an allocation proof for every marker, choosing the sample, final aggregation, activity scoring and PDF publication have separate costs.

## Sample size for a 1% error fraction

For one fixed edition with `N` newly credited seconds, draw distinct positions uniformly without replacement. Reject the claim if any required opening is missing or invalid. At least `K = ceil(N/100)` seconds are unsupported under the alternative. Choose the smallest `n` for which `C(N-K,n) / C(N,n) <= 1/20`. This bounds the probability of issuing a passing audit for that claim. At 100 hours the minimum is 298 seconds; at 1,000 hours it is 299. For a zero-second claim there is no time to audit.

Run `python3 sample_plan.py 360000` from this directory for the count. An optional 32-byte hexadecimal `--seed` reproduces the selected zero-based positions for experiments. The bound assumes the entire ordered claim and its checkpoint assignments are fixed before an unpredictable uniform draw, with one recognized attempt. A seed provided by the author cannot establish those conditions. The sampling unit is a credited second even when several draws use the same timestamp receipt. The statistic concerns failures of the audited cryptographic relation. A failure to publish an opening can prevent acceptance without publicly identifying an author who abandoned the attempt. Release 0.7.30 uses this per-draw rule for supported private editions.

## One costly draw per distinct allocation

The v2 policy targets **95% detection per candidate allocation** when at least 1% of newly credited seconds cannot be opened. The draw uses a deterministic verifiable delay function (VDF). The same allocation always gives the same sample. Generating a fresh draw for a changed allocation requires new work. The certificate carries one puzzle receipt for the whole edition.

| Newly credited time | Unsupported seconds at 1% | Distinct seconds audited |
|---|---:|---:|
| 100 seconds | 1 | 95 |
| 1,000 seconds | 10 | 258 |
| 100 hours | 3,600 | 298 |
| 1,000 hours | 36,000 | 299 |

These are sampling calculations. Existing publication size limits still apply. At large populations each draw has about a 1% chance of finding an unsupported second at the specified boundary. After 299 draws the approximate miss probability is `0.99^299 ≈ 0.0495`. At small populations use the exact without-replacement calculation above.

1. A reader reconstructs the puzzle input from the edition's signed allocation ID, issuer, credential, work ID, PDF digest, sorted unique second markers, allocation Merkle root and fixed policy. The leaf at each position binds its marker to a specific checkpoint digest. The commitment includes the count and SHA-256 of the concatenated binary markers. Candidate selection and tree assignments are fixed before the work.
2. The author evaluates 150,000,000 sequential class-group squarings and produces a Wesolowski proof using `chiavdf==1.2.4`. The challenge selects the 1,024-bit negative discriminant, and the generator is fixed. The receipt encodes the 100-byte output form and 100-byte proof together. The reader enforces the exact step count and verifies the proof against the allocation. Generation time depends on the hardware. [Chia proof of time](https://docs.chia.net/chia-blockchain/consensus/proof-of-time/)
3. The reader derives the sample seed by hashing a protocol label, the challenge and the unique reduced output form's integer coefficients. Each coefficient uses 128 bytes, with signed two's complement for the second coefficient. Neither proof serialization nor an author-supplied nonce influences the draw. A sparse Fisher–Yates shuffle with rejection sampling chooses distinct positions.
4. Every drawn position requires an allocation Merkle opening, a valid Open TSA signature and the fixed-key Noir proof linking the sampled marker and checkpoint to that signature. Missing, invalid or reordered evidence fails verification. The VDF is checked separately from Noir. Both checks bind to the same allocation. The puzzle discloses no clock time for its request or solution.
5. The audited certificate includes the existing signed edition, the allocation root, the v2 audit and an Ed25519 signature binding all three. The offline reader uses the independently supplied issuer key and verifies the original PDF, edition and any other applicable proofs. The puzzle is only reported as verified after these checks pass.

On the test Apple M4, two full 150,000,000-step puzzles took 586.9 and 622.1 seconds. Median offline puzzle-check times across ten checks of each receipt were 6.6 and 20.6 milliseconds, respectively. Each receipt occupies 200 binary bytes or 298 bytes including the step count and compact JSON encoding. The signed certificate also includes the short statement “Audit puzzle solved.” For a finalized synthetic edition containing 36 genuine timestamped seconds, producing the 35 required openings and exporting the signed certificate took a further 29.3 seconds. Checking the complete certificate and PDF offline took 0.62 seconds. The reader rejected a changed PDF and a missing required audit. A second export reused the verified evidence.

An unchanged allocation cannot get a different draw by regenerating Noir proof bytes or by clicking Export again. Changing a bound input produces a new puzzle. Under the sequential-work and pseudorandom sampling assumptions, ten independent, distinct candidates each with a 5% pass chance give a 40.1% chance of at least one pass. The protocol imposes a computational cost per candidate. Hidden attempts remain unobservable, multiple candidates can run in parallel, and faster hardware reduces elapsed time. The measured honest prover also produces a proof that an author could defer until deciding to publish.

### Issue and verify

In 0.7.30 normal finalization includes the puzzle and the selected openings directly in `certificate.json` for supported private editions. The standard browser reader and offline reader both verify the evidence. The existing all-marker chronology proof is still required. The original 0.7.29 detached export command remains available for compatible exhaustive editions. The detached format retains the original certificate and adds a separate issuer signature. Native 0.7.30 certificates use the ordinary allocation signature over the complete payload.

```sh
presence/.venv/bin/python -m pip install -r presence-0.7/requirements.txt
presence/.venv/bin/python presence-0.7/backend/verify.py paper.pdf certificate.json \
    --require-sampled-time-audit --trust /path/to/independently-obtained-trust.json
```

## What the author proves

For a private credential secret and a private UTC second, the circuit derives the original SHA-256 credential and second marker. It reconstructs the work-specific checkpoint, checks the timestamp structure and signer-validity interval, and enforces the recording deadline. The timestamp must follow the selected second and fall within 75 seconds of the minute's start. A reader checks the authority's RSA signature against the **same signed-attributes digest** bound inside the proof using the project's pinned Open TSA key. All proof runs use Barretenberg's zero-knowledge EVM-target prover.

There are two distinct membership checks. The **checkpoint** check ties a marker to what the timestamp authority signed. The **allocation** check ties that marker and checkpoint to the selected position in a larger committed allocation. The latter uses a fixed experimental tree of depth ten, with indices below 1,000. The allocation in this benchmark is synthetic. A deployed reader would obtain the expected root from a pre-draw commitment and the indices from the approved draw.

| Variant in the CSV | What the circuit does |
|---|---|
| `fixed-inside` | Reconstruct the current checkpoint's marker list at a fixed, exact occupancy. Check allocation membership inside the proof. This diagnostic reveals the occupancy through the circuit selected. |
| `hidden-inside` | Use one circuit shape for all checkpoint occupancies from one to sixty. Check allocation membership inside the proof. |
| `hidden-outside` | Keep the checkpoint membership check private. Output the opaque allocation leaf so the reader can check the outer path using the prescribed index and root. |
| `hidden-batch4` | Prove four different selected seconds from one signed checkpoint together. Each marker gets its own private opening, and the reader checks each outer path. |

For the original receipt format the prover reconstructs the canonical JSON list of hex-encoded markers. A fixed-capacity SHA-256 calculation hides the list length. The two old-format fixtures reproduce the public statement digests of the previous one-sample RISC Zero experiment. The Noir proof uses explicit public inputs for the credential, work, issuer, marker, signed digest and allocation binding. It has its own verification key.

## An alternative checkpoint for new recordings

The new fixture replaces the list digest with the root of a 64-slot Merkle tree under a distinct policy identifier. The private second offset chooses the slot. An occupied leaf hashes byte 3 followed by the **existing** second marker. An internal node hashes byte 5 followed by its two child hashes. The synthetic recorder fills empty leaves with a separate domain, a recording digest and the slot index. The checkpoint still binds the work ID, issuer, credential, recording commitment and minute. The original per-second markers remain comparable across formats under the same credential.

A single sample now needs six SHA-256 tree steps to establish checkpoint membership, regardless of how many seconds were recorded that minute. A real Open TSA response authenticates the experimental root for the 36-second synthetic recording. That response passed the project's timestamp verification when collected. All repeat runs use the saved fixture offline. Older timestamp receipts commit to the list digest and require the original list circuit.

The public leaf for an outside allocation check is SHA-256 of a domain byte, the marker and the private checkpoint digest. The leaf and sibling hashes let the reader check inclusion without opening the UTC minute. Exposing the signed digest permits linking samples that use the same receipt. Observers with a copy of the original timestamp can recognize it. The benchmark does not establish unlinkability of checkpoint groups.

## Measurements

| Checkpoint | Occupied seconds | Variant | Audits | Median generation | Per audited second | Peak RAM¹ |
|---|---:|---|---:|---:|---:|---:|
| List | 1 | fixed-inside | 1 | 0.932 s | 0.932 s | 492 MB |
| List | 1 | hidden-inside | 1 | 2.386 s | 2.386 s | 1225 MB |
| List | 1 | hidden-outside | 1 | 2.045 s | 2.045 s | 1184 MB |
| List | 36 | fixed-inside | 1 | 1.708 s | 1.708 s | 921 MB |
| List | 36 | hidden-inside | 1 | 2.504 s | 2.504 s | 1215 MB |
| List | 36 | hidden-outside | 1 | 2.152 s | 2.152 s | 1179 MB |
| List | 36 | hidden-batch4 | 4 | 2.276 s | 0.569 s | 1261 MB |
| Merkle | 36 | hidden-inside | 1 | 1.141 s | 1.141 s | 586 MB |
| Merkle | 36 | hidden-outside | 1 | 0.818 s | 0.818 s | 385 MB |
| Merkle | 36 | hidden-batch4 | 4 | 1.595 s | 0.399 s | 909 MB |

¹ Maximum across three runs, decimal MB. For comparison, the earlier RISC Zero succinct run took 19.57 seconds and peaked at 1,572 MB on the dense list fixture. The closest Noir counterpart keeps the allocation path inside the proof, preserves hidden occupancy and takes 2.50 seconds. The 0.82-second tree result also changes the checkpoint format and places the outer path check at the reader.

Times include witness generation and proving, exclude verification, and use prebuilt circuit and verification keys. The runner records one-time compilation and key preparation separately. Peak RAM is the larger peak resident size of the two sequential witness and prover subprocesses. Hardware was a 24 GB Apple M4. Nargo 1.0.0 and Barretenberg 6.0.0 used the local reference string. Three runs per variant give an indication of repeatability on this machine.

## Reproduce

From the repository root with the project's Python environment and Noir tools installed, run the following. The experiment uses throwaway build directories and synthetic test keys. Both commands use local, archived inputs.

```sh
presence/.venv/bin/python -B presence-0.7/experiments/sampled_time/benchmark.py --csv /tmp/sample-list.csv
presence/.venv/bin/python -B presence-0.7/experiments/sampled_time/benchmark.py --tree-only --csv /tmp/sample-tree.csv
```

The runner verifies each generated proof, matches every public input to the expected values, and rejects altered markers/offsets, issuer, recording digest, timestamp data and allocation binding. It checks altered inner paths in the tree experiment and repeated offsets for a shared receipt. The included dense fixture came from the temporary synthetic SWELL test registry. Its test-only credential and the tree fixture's credential are intentionally readable.

## Scope of the result

The circuits cover a tested subset of Open TSA DER encodings: three serial-number bytes, a 17-byte nonce, whole-second GeneralizedTime, eight decimal digits in the minute and a circuit parameter for the public work ID's length. FreeTSA uses different signature and timestamp profiles. Additional real encodings and key rotation require explicit support before release.

The independent reader must select its own verification key and signer policy, verify the signature and sample binding, and enforce coverage of every required draw. The four-sample optimization is applicable only when a draw already contains several seconds from the same receipt. These timings do not establish security against selective publication or repeated draws. They provide no end-to-end time estimate for the production certificate.
