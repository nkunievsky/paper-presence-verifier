# Paper Presence verifier

The [0.7.30 technical paper](reports/paper-presence-0.7.30.pdf) traces each reported quantity to its evidence and trust assumptions. The [LaTeX source](reports/paper-presence-0.7.30.tex) and [installable VS Code release](https://github.com/nkunievsky/paper-presence-verifier/releases/tag/v0.7.30) accompany it.


[Open the public verifier](https://nkunievsky.github.io/paper-presence-verifier/).

Choose the paper PDF and its Paper Presence certificate independently. Each input accepts a local file or a direct HTTPS link, up to 64 MiB. Verification runs in a web worker. Local files stay on the device. For a link, the browser downloads the file directly from its host, which must permit cross-origin access. GitHub file links and the extension’s certificate Gist links are supported.

## What the result covers

The public form requires a verified timestamped camera sample from every device claiming time by default. The result shows the registry-attested duration, verified window count, and number of contributing devices with verified samples. The current team format carries only the issuing device’s camera report. To inspect older receipts or a team allocation with unsampled contributors, clear the requirement. All attached proofs still undergo verification in either mode. Windows describe the disclosed recording runs. The certificate does not link individual credited seconds to those windows.

- The verifier checks the Ed25519 allocation signature against the pinned public registry key. Other issuers require a key obtained independently, selected under **Registry key**. An author-supplied key authenticates a signature only to the extent the reader trusts that key.
- The PDF’s SHA-256 must match the signed allocation. For an extension-generated publication copy, the verifier additionally checks its signed trailer, the original bytes, the annotated body, and the digest of the accompanying certificate. Reprinting or rebuilding a PDF can change its bytes.
- Recorded time is checked against unique allocated seconds within the certificate. Team receipts also require the signed paper manifest, independently signed contributions scoped to that manifest, unique device keys and credits, and exact aggregate totals. The device count does not identify distinct people. The verifier has no global database of other certificates.
- For native 0.7.30 sampled allocations, the browser verifies the 150-million-step puzzle with its bundled WebAssembly reader, reproduces the draw, verifies every required Noir opening and Open TSA signature, and checks the all-marker chronology proof. The results show the number of directly checked timestamp openings and the number of credited seconds. A reader can require exhaustive timestamp evidence separately. Include `sampled-time.js`, `circuits/time-puzzle.wasm` and `circuits/sampled-second.key` alongside the other static assets.
- For private 0.7.28 allocations the reader checks every claimed second, the allocation guest and all detached checkpoint signatures and Noir proofs. The reader requires no sampling round or network time lookup. The certificate discloses the number of detached receipts and the publication day.
- For protected allocations from 0.7.25 onward, the reader checks the timestamp and fixed-key second proofs for every attached marker. The reader accepts Open TSA for 0.7.26 v2 checkpoints and enforces FreeTSA for legacy checkpoints. **Compare time allocations** checks two PDFs and their disclosed histories. Selecting two files enables strict comparison with independently obtained recording credentials. A shared signed ancestor counts once. The result gives the proven seconds and total seconds for each history.
- For 0.7.23 SWELL editor-proxy receipts, the reader verifies the fixed UltraHonk circuit, linked private chunks, allocation context, covered windows and total smoothed milliseconds.
- Where present, all sampled face/edit and engagement-classification proofs are verified against the two fixed EZKL 23.0.5 circuits and the expected public inputs for the paper and observations. The worker executes their Solidity verification bytecode locally using EthereumJS. No blockchain, wallet, RPC, or transaction is involved.
- The worker reruns the Bayesian smoother and compares the estimated milliseconds and coverage to the receipt. A receipt with no embedded proofs says so. Interrupted or missed samples do not count as proofs. Passive liveness is a registry attestation. Physical presence, attention, and authorship depend on the capture process and model.
- For GitHub-witnessed consolidated-LaTeX chains, the browser recomputes the historical draw and allocation totals, checks each ancestor signature, verifies the signed GitHub witness artifacts and TLS transcript commitments, and verifies each required Noir proof. The result lists the inherited time, current time, requested model and comparison count. A positive result authenticates the provider's judgment under that protocol.
- The camera requirement applies to each contributing edition. A chain can pass continuity verification while receiving a separate camera-audit warning. Personal or designated notary chains and older abstract-judge chains require the desktop verifier.

## Trust anchor

The default registry ID is `94293088-5a7f-436b-8644-b5bf61d0bf8f`. Its Ed25519 public key in hexadecimal is `5609e907aac6e9feede098da7a54c7670eb381eb35125ebf98869d4d8fafcb12`. Compare it with a trusted copy of the issuer’s public key. Local registry secrets are never needed.

## Serving and rebuilding

Serve the repository using GitHub Pages, or run `python3 -m http.server` from its root and open localhost in a browser supporting Web Crypto Ed25519 and module workers. The committed assets are ready to serve.

The two contracts in `circuits/` were generated from the Paper Presence activity and engagement verification keys, settings, and public KZG SRS with EZKL 23.0.5 using `create_evm_verifier(..., reusable=False)`. Their checked-in binaries are the optimized runtime bytecode from solc 0.8.27, compiled with the source filenames `zkdata.sol` and `hmmdata.sol` respectively. Each exposes `verifyProof(bytes,uint256[])`.

To rebuild the browser engine with Node 22, run the following commands in `build/`.

```sh
npm ci
npm run bundle
```

The engine uses EthereumJS and its dependencies. The lockfile records the exact upstream sources and package integrity hashes. Distribution notices are in [Third-party notices](THIRD_PARTY.md).

## Experimental timestamped camera audit

For 0.7.9 first-edition certificates, the worker also checks the exact RFC 3161 request imprint, nonce, accepted policy, signed time, timestamp-signing EKU and signature chain to the FreeTSA root bundled in this verifier. It verifies each three-frame UltraHonk proof using a fixed verifier compiled by Barretenberg 6.0.0. Additional signed certificates selected under **Compare camera histories** share a credential-and-minute index during verification. There is no external lookup for omitted records. Verification uses the shipped static assets and opens no timestamp-service connection.

Reproduce the camera verifier from the repository root with the project's Barretenberg binary, then solc 0.8.27. Convert the hexadecimal runtime in `HonkVerifier.bin-runtime` into raw bytes for `circuits/camera.bin`. The browser PKI bundle incorporates the project's pinned FreeTSA root from `prototype/timestamp_trust`.

```sh
bb write_solidity_verifier -k presence-0.7/experiments/presence_proof/window_key.key -o /tmp/camera.sol -t evm --optimized
solc --optimize --bin-runtime /tmp/camera.sol -o /tmp/camera-runtime
```

New 0.7.10 camera windows use an embedded RISC Zero composite receipt. The worker verifies it with the shipped WebAssembly module and fixed guest image ID, and compares its 32-byte journal with the timed, signed window commitment. A positive proof covers the YuNet detection rule on each of three private output maps. Image-to-map inference, camera origin and liveness rely on the recording installation.

## Browser continuity verification

Continuity tools load on demand in the worker. The site contains the policy, notary workflow revision, public Sigstore root, and verification software. The reader reconstructs the Noir circuit from the public request policy and response template, compiles it with Noir 1.0.0, derives its key with Barretenberg 6.0.0, and verifies four public SHA-256 digests. Two bind the source commitments and two bind the signed TLS transcripts. The browser independently verifies each GitHub artifact digest, Fulcio identity, workflow revision, hosted-runner claim, invocation, transparency log and time evidence. It checks the signed session using the public key from the attested ready artifact.

The common CRS chunks ship with the site. Circuits above 2²⁰ points fetch larger public ranges from Aztec and verify their pinned SHA-256 digests before use. This fetch discloses a size range. The paper, certificate, and evaluation evidence stay in the browser. Very large circuits may exceed the device's WebAssembly memory.

The compiled assets are ready to serve. To reproduce them, run `npm ci` in `build` and `build/browser-packages`. Run `build/continuity_runtime.py` with the Aztec v6.0.0 single-threaded WASM release tarball and its public g2.dat, then `build/continuity_crs.py` with the official compressed BN254 G1 CRS. Run `build/witness/build.py` with Go 1.27.4 on PATH. In the extension source tree, `build/continuity_policy.py` exports the original Python desktop policy into `continuity/policy.py`. The static repository includes that generated policy. No private witness material is needed for these builds.

For 0.7.28 serve `receipt-time.js`, `circuits/merkle-time.wasm`, `circuits/receipt-time.key` and `circuits/receipt-batch.key` with the existing Honk runtime and CRS assets. The 0.7.27 private recording minutes use the reader-owned `circuits/private-time.wasm`. Serve it with this directory for offline verification. The coverage count includes ancestors and team contributions. Public-minute certificates retain their original disclosure.

To build the 0.7.30 offline puzzle reader, use Rust 1.89 with the `wasm32-unknown-unknown` target. From `private_time/puzzle_reader`, run `cargo build --locked --release --target wasm32-unknown-unknown` and copy `target/wasm32-unknown-unknown/release/paper_presence_puzzle_reader.wasm` to `verifier-site/circuits/time-puzzle.wasm`. The shipped file has SHA-256 `64d88747773506a978eea50972b627ffbc5a34a78cda9c25de4a7a500b652225`.
