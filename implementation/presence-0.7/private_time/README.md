# Private recording-time proofs

Version 0.7.28 uses the `merkle` guest and verifier feature. It preserves the pinned 0.7.27 reader for existing certificates. The [recording and verification protocol](../SCOPED_TIME.md) specifies the complete relations and disclosures.

For v2 build the guest with `--features merkle`, supply `--merkle` as the last argument to `package_guest.py`, then build the WASM verifier with `--features merkle` and copy it to `verifier-site/circuits/merkle-time.wasm`. The verifier embeds `merkle-image-id.txt`. Generate the fixed single and eight-receipt Noir sources with `python3 private_time/build_receipt_circuit.py` from the version directory. Compile each as the main program of a Noir binary package and generate its key with the same Barretenberg EVM transcript setting as the SWELL prover. The native reader pins both keys in `backend/receipt_time.py` and the web reader pins both in `verifier-site/continuity/honk.js`. The packaged CRS includes the 2^19 proving domain. All public timestamp evidence is verified offline.

## Version 1

The original relation is in `guest/src/main.rs` and `guest/src/receipt.rs`. The separately distributed verifier embeds `image-id.txt`. The release accepts a single RISC Zero 3.1.0 succinct join under the default verifier parameters with the exact 32-byte journal. The proof envelope uses a four-byte big-endian bincode length, the serialized receipt and zero padding to 384 KiB. Captured signed timestamps never leave the local prover. The [protocol report](../reports/paper-presence-0.7.27-private-recording-minutes.pdf) specifies the journal and its encoding.

## Build

Run from the repository root. The tested tools are Rust 1.89, its `riscv32im-unknown-none-elf` and `wasm32-wasip1` standard libraries, and RISC Zero 3.1.0. Use a non-incremental release build with the committed lockfiles. A toolchain or source change can produce a different guest measurement. Review that change and regenerate both verifier artifacts together.

```sh
rustup target add --toolchain 1.89.0 riscv32im-unknown-none-elf wasm32-wasip1
export CARGO_TARGET_DIR="$PWD/target-private-time"
export CARGO_TARGET_RISCV32IM_UNKNOWN_NONE_ELF_RUSTFLAGS="-C link-arg=-T$PWD/presence-0.7/experiments/presence_proof/original_heads/guest.ld"
export CARGO_TARGET_WASM32_WASIP1_RUSTFLAGS="-C link-arg=--max-memory=268435456"
cargo +1.89.0 build --locked --release --manifest-path presence-0.7/private_time/guest/Cargo.toml --target riscv32im-unknown-none-elf
python3 presence-0.7/private_time/package_guest.py "$CARGO_TARGET_DIR/riscv32im-unknown-none-elf/release/private-time" presence-0.7/.continuity-tools/bin/r0vm
cargo +1.89.0 build --locked --release --manifest-path presence-0.7/private_time/verifier/Cargo.toml --target wasm32-wasip1
cp "$CARGO_TARGET_DIR/wasm32-wasip1/release/private_time_verifier.wasm" presence-0.7/verifier-site/circuits/private-time.wasm
cargo +1.89.0 build --locked --release --manifest-path presence-0.7/private_time/driver/Cargo.toml
```

On Apple Silicon, copy the resulting native `private-time-prover` into `private_time/bin` before building the VSIX. For another platform build the driver natively, supply that platform’s `r0vm` 3.1.0 beside it in `PAPER_PRESENCE_TOOLS/bin`, and give both programs execute permission. Only the Apple Silicon publication path has been exercised here. The driver uses local SDK subprocess IPC. Segment limit 17 produces the ordinary join even for a one-second claim. The offline verifier rejects other recursion programs.

## Timestamp policy and accelerator

`profiles.py` verifies both archival fixtures under the independently pinned trust policy and regenerates the two narrow Rust profiles. Run it with the project's Python dependencies when reviewing an authority or token-format change. The profiles fix the leaf keys and normalize valid-at-issuance chain checks into validity bounds. A signer rotation needs a new version of the reader policy. The local full DER check and the private check both run for new publications.

The guest uses the unmodified Apache-2.0 `src/field/modmul_4096.blob` from the `risc0-bigint2` 1.4.6 crate. Its crate archive SHA-256 is `9810e2f9e859e2dca279da0b4c53eb87e2186ab21ecaad22a3ffadf3aabebd8d`. `rsa_guest.rs` calls the RISC Zero BIGINT2 ABI, implements exponent 65537 and checks canonical reduction. The program and its constants are part of the measured guest. The existing [Apache license](../camera_maps/RISC-Zero-LICENSE.txt) applies. Generic native tests use independent RustCrypto RSA arithmetic to check the fixture; the real VM test exercises the accelerator.

## Regression tests

`cargo test --locked --manifest-path presence-0.7/private_time/guest/Cargo.toml --lib` checks authentic and altered Open TSA and FreeTSA signatures. The Python suite in `tests/test_private_time.py` checks a real join receipt offline and exercises the VM's negative cases. Test inputs in `tests/fixtures/private-time` use a deliberately public synthetic secret. They are not author data. Development-mode execution is used only to check guest rejection paths. The shipped WASM always disables development proofs. Run `tests/test_scoped_time.py` for the previous policies, allocation comparisons and shared-history behavior.
