# Proving a comparison of two certified LaTeX manuscripts

An author chooses Claude, OpenAI, or Gemini and a model identifier. Both editions are opened locally from their signed source archives. The client sends their consolidated UTF-8 LaTeX texts, including comments, as separate text parts in one prescribed API request. The provider reads the sources. A designated notary participates in TLSNotary MPC-TLS and sees the provider domain, traffic lengths, timing and blinded commitments. An offline reader checks a detached JSON attachment with the two edition certificates and independently obtained issuer and notary public keys.

**The live example** used two short synthetic manuscripts about microscopy of quartz sample Q17. Google returned a positive Boolean from `gemini-3.1-flash-lite` on one authenticated request. The provider reported 239 input tokens and seven output tokens. The notary ran in a separate process on the author's machine for this test. The two example certificates were generated for the captured source texts using synthetic ledger credits after the call. This demonstrates cryptographic content binding; the example supplies no evidence that these sources were committed before sampling, or of actual researcher time. The normal comparison command opens both existing certificates before contacting the provider. [Public proof and test certificates](../results/continuity-gemini/)

## Verify the saved Gemini comparison

Run from the project root. The Python environment must contain the project requirements. Verification uses Nargo 1.0.0 and Barretenberg 6.0.0. With the public CRS cached, verification runs offline. The included example keys identify this demonstration.

```sh
demo=presence-0.7/results/continuity-gemini
presence/.venv/bin/python presence-0.7/continuity/compare.py verify \
  --certificates "$demo/previous-certificate.json" "$demo/current-certificate.json" \
  --issuer-trust "$demo/previous-issuer.json" "$demo/current-issuer.json" \
  --notary-key "$(cat "$demo/notary-public-key.txt")" --attachment "$demo/continuity.json"
```

In VS Code use **Proof of Work: Verify Continuity Attachment** for the same offline check. The verifier reconstructs the circuit and verification key from its own policy implementation. It verifies the notary signature, the source commitments for the two supplied certificates, the authenticated response model, and the UltraHonk proof. It needs neither manuscript, a provider key, nor a running notary. Normal verification of either edition's time and PDF remains available through the existing PDF verifier.

## GitHub Actions witness

Choose **GitHub Actions** when chaining or binding two certified editions. Sign in to GitHub CLI on github.com. The first use offers to create a public repository named `paper-presence-witness` on the signed-in account and install a launcher. If the name is occupied, choose a different one. The extension can install the launcher with an authorized Git credential or the GitHub CLI workflow permission. Actions and public reusable workflows must be enabled on the account. The setup automatically downloads a checksum-pinned Cloudflare client on supported macOS and Linux architectures when cloudflared is absent.

The launcher invokes a Paper Presence workflow pinned by full commit SHA. A fresh GitHub-hosted runner builds the pinned Rust witness, generates a signing key and exposes a temporary tunnel. The extension validates the runner's attested identity before authorizing the provider request. The provider sees the two sources; the public repository contains the launcher, public run metadata and blinded witness receipts. GitHub does not receive the provider API key or manuscript text. Expect runner startup and compilation time for each distinct comparison. The production comparison uses the original inline LaTeX proof and its 64 KiB combined HTTP request limit.

The signed certificate records `continuity.witness_mode` as `github-actions`, `local`, or `designated`. Each hosted comparison contains its repository, run ID and two attested artifacts. An offline reader needs a compatible GitHub CLI, the extension's separately shipped trust root, the local proof toolchain and cached CRS. Verification enforces the pinned signer workflow, revision, hosted runner, caller repository ID, run/attempt, session signature and transcript-bound Noir proof. The extension recognizes GitHub evidence in detached attachments automatically. From the command line use `compare.py verify --github-witness`. Older certificates retain their original witness trust rules. The browser verifier currently handles standalone time receipts.

## Trusting an independent server

Use **Proof of Work: Edit Trusted Notary List** to open the reader's local policy file at `~/.paper-presence/trusted-notaries.json`. It starts empty. Add a property whose name identifies the operator and whose value is its 64-digit Ed25519 public key. Obtain that key directly from the operator through an independently authenticated channel. An author cannot enroll a key by putting it in a certificate. Save the file and choose **Independent notary** when chaining. Select the operator, then enter its connection address or SSH tunnel. The server must implement the Paper Presence witness protocol below.

Offline readers configure their own list, or pass `--trusted-notaries /path/to/trusted-notaries.json` to `backend/verify.py` alongside the independent issuer trust file. Every independent link in the history must match an allowed key. For an ordinary key rotation, retain the older public key to keep accepting its receipts. Removing a key rejects every independent link that used it. The verifier does not contact the server.

Personal-test links require a separately supplied personal key and are reported as personal even when later editions use an independent server. VS Code recognizes the public key of its own personal witness. For an intentional personal test on the CLI, use `--personal-notary-key-file /path/to/continuity-notary-public-key.txt`. The default CLI policy rejects personal links. A history consisting entirely of independent links earns the independent result.

## Continuity model selection

Each time you choose a provider, the extension uses your key to load its current model catalog. The picker shows listed IDs in model families approved for structured output and zero-temperature requests. Newly listed snapshots of those families appear automatically. New families require a compatibility review because provider catalogs do not reliably say whether a model honors temperature. A new comparison sends temperature 0 and requires a structured Boolean result. If the provider rejects the configuration, certification stops. The signed chain records the model, temperature and evaluation policy. The Noir verifier reconstructs the exact request for that policy. Historical v1 proofs retain their original provider-default settings.

## Run a new comparison

This checkout includes the three local macOS arm64 tools in `presence-0.7/.continuity-tools/bin` and the public CRS used for the example. On another machine install the pinned versions of Nargo and Barretenberg, and build the Rust transport with Rust 1.95 and Cargo. Put executables on PATH or set `PAPER_PRESENCE_TOOLS` to a directory with a `bin` subdirectory. The VS Code setting is `paperPresence.continuityToolsPath`. A packaged extension includes the protocol and transport source. Tool installation and the initial CRS download are machine-specific. [Noir compiler](https://github.com/noir-lang/noir/releases/tag/v1.0.0) · [Barretenberg](https://github.com/AztecProtocol/aztec-packages/releases/tag/v6.0.0)

```sh
cargo install --locked --path presence-0.7/continuity/transport
```

Start the one-shot notary on a trusted machine. It prints its public key and listens on loopback. A reader must obtain the expected public key independently. Use an SSH tunnel for a remote witness. For a personal trial, the author and witness can run on the same machine. Other readers then depend on the author's control of that witness. To reuse an independently managed witness identity, pass `--key-file` with a private file containing its raw 32-byte Ed25519 signing key.

```sh
presence/.venv/bin/python presence-0.7/continuity/notary.py --port 7047
```

In desktop VS Code, **Proof of Work: Build Final PDF and Allocate Time** certifies the currently recorded manuscript. For a first edition, the command creates a standalone receipt. On the next **Start Session**, choose **Continue … as the next version** to record fresh time for the same manuscript. To carry forward certified time, select its predecessor, choose the witness and model, then enter the API key in the masked field. Choose a publication destination for the PDF and certificate, including a local folder or GitHub repository. The author footnote prints the judgment, model, inherited time, newly recorded time and cumulative time. Recording, source verification, judgment, proof checking and allocation must succeed before a linked open edition is issued. Choose **This computer** for a personal test. Readers then rely on the author's witness. An independent witness is selected from the configured list and reached at the operator’s address or SSH tunnel.

For longer histories the issuer draws two earlier editions with replacement, weighted by newly recorded seconds, in addition to the mandatory predecessor. Coincident draws share a proof. The signed certificate embeds its predecessor and the selected comparisons. A deterministic draw keyed by the installation and bound to the committed source and history gives the same sample on retry. Use the desktop or Python verifier for these certificates.

For editions finalized under 0.7.1, the command can reuse a saved `continuity.json` beside the current certificate. It issues a linked publication of the same allocation. It preserves the original signed receipt and PDF bytes and saves the linked pair in the edition’s `chained` subfolder. **Compare Two Finalized Versions (Detached Proof)** remains available for standalone comparison.

```sh
presence/.venv/bin/python presence-0.7/continuity/compare.py prove \
  --states "$EARLIER_LOCAL_STATE" "$CURRENT_LOCAL_STATE" \
  --certificates "$EARLIER_CERT" "$CURRENT_CERT" \
  --provider gemini --model gemini-3.1-flash-lite --api-key-file "$KEY_FILE" \
  --notary 127.0.0.1:7047 --notary-key "$NOTARY_PUBLIC_KEY" --attachment continuity.json
```

The provider field accepts `gemini`, `openai`, and `claude`. The model must support the selected API's structured response schema. Refusals, malformed answers, ambiguous responses, and negative judgments cannot produce an accepting proof. The CLI saves completed private sessions inside the current installation's private state so proof retries can use the same exchange. The local prover temporarily stages its private witness, including the encoded credential, inside a private temporary directory and removes it on normal exit. Retrying a saved session requires the same API key to reconstruct the original request. A connection loss after dispatch may leave an incomplete attempt whose billing status is unknown.

## What the verifier checks

- The local builder binds each 0.7 source using SHA-256 over a fixed 32-byte private salt and the exact recursively consolidated LaTeX bytes. A compatible 0.6 certificate signs its ZIP digest. Its originating installation can endorse the derivation from that ZIP and the main entry recorded in its ledger. The attachment binds both certificates by digest. [Source binding](../backend/continuity_source.py)
- The Rust witness checks the server certificate with Mozilla roots through TLSNotary, verifies that SHA-256 commitments cover every application byte in each direction, and receives the corresponding hashes. The application's Ed25519 signature binds the host, both blinded hashes and lengths, provider, policy, and attempt nonce from this single session. The signature format is specific to Paper Presence. [TLSNotary implementation](transport/src/main.rs)
- The Noir circuit opens the blinded request hash and both source commitments, checks the exact JSON escaping of each source, constrains the credential to safe header characters, and enforces every remaining request byte. The endpoint, headers, chosen model, instructions, inference configuration, and attempt ID are covered. [Constraints](constraints.nr)
- The circuit also opens the blinded response hash. The verifier parses the public response structure and checks the appropriate provider completion status, role, model identifier and positive Boolean. Private header values and private string metadata are masked. The circuit constrains their characters so they cannot change HTTP framing or JSON syntax. Public metadata includes byte lengths, response structure, model name and some numeric usage fields.
- The prover and verifier use the same pinned tools. The verifier constructs its key from its own circuit instead of accepting a key from the author. The included live attachment was independently verified and rejected after changes to the model, source commitment, response, proof bytes, notary key, and edition order.

## Pilot scope

The transport currently permits a **64 KiB HTTP request** and a **16 KiB response**, including framing and JSON escaping. A pair of full-length papers may exceed that budget. Sizes must be measured before increasing it, especially for MPC-TLS and proof setup. Gemini has a live end-to-end test. OpenAI and Claude have local request and response tests. The personal test does not enforce a single official attempt across independent installations. The existing browser verifier handles the original time receipts. Use the Python comparison verifier for this attachment.
