//go:build js && wasm

package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"syscall/js"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

//go:embed github-trusted-root.jsonl
var pinnedRoots string

const revision = "5bf25351e43e5b2e791c2c6833fcc1329829b9de"
const signer = "https://github.com/nkunievsky/paper-presence-witness-probe/.github/workflows/continuity.yml@" + revision

var repoPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
var idPattern = regexp.MustCompile(`^[1-9][0-9]*$`)

func check(args []js.Value) error {
	repo, id, run := args[2].String(), args[3].String(), args[4].String()
	if !repoPattern.MatchString(repo) || !idPattern.MatchString(id) || !idPattern.MatchString(run) {
		return errors.New("Invalid witness run identity")
	}
	data := make([]byte, args[0].Length())
	js.CopyBytesToGo(data, args[0])
	var b bundle.Bundle
	if err := json.Unmarshal([]byte(args[1].String()), &b); err != nil {
		return err
	}
	identity, err := verify.NewShortCertificateIdentity("https://token.actions.githubusercontent.com", "", signer, "")
	if err != nil {
		return err
	}
	identity.BuildSignerURI = signer
	identity.BuildSignerDigest = revision
	identity.RunnerEnvironment = "github-hosted"
	identity.SourceRepositoryURI = "https://github.com/" + repo
	identity.SourceRepositoryIdentifier = id
	identity.RunInvocationURI = fmt.Sprintf("https://github.com/%s/actions/runs/%s/attempts/1", repo, run)
	// Public Actions bundles are recorded in the public Sigstore transparency log.
	tr, err := root.NewTrustedRootFromJSON([]byte(strings.Split(strings.TrimSpace(pinnedRoots), "\n")[0]))
	if err != nil {
		return err
	}
	verifier, err := verify.NewVerifier(tr, verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1), verify.WithSignedCertificateTimestamps(1))
	if err != nil {
		return err
	}
	result, err := verifier.Verify(&b, verify.NewPolicy(verify.WithArtifact(bytes.NewReader(data)), verify.WithCertificateIdentity(identity)))
	if err != nil {
		return err
	}
	if result.Statement == nil || result.Statement.PredicateType != "https://slsa.dev/provenance/v1" {
		return errors.New("Unexpected witness artifact attestation type")
	}
	return nil
}

func main() {
	js.Global().Set("verifyWitnessBundle", js.FuncOf(func(this js.Value, args []js.Value) (out any) {
		defer func() {
			if r := recover(); r != nil {
				out = "Invalid witness bundle"
			}
		}()
		if err := check(args); err != nil {
			return err.Error()
		}
		return ""
	}))
	select {}
}
