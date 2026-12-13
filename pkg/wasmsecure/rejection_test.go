// Copyright 2026 The Sigstore Authors.
// Licensed under the Apache License, Version 2.0.
package wasmsecure

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func TestRejectionCategoriesRequireSpecificEvidence(t *testing.T) {
	f := newFixture(t)
	unsigned := f.module
	_, err := VerifyEmbedded(unsigned, f.p, f.root, f.now)
	if got := RejectionCategory(unsigned, err); got != "unsigned" {
		t.Fatalf("unsigned: %q (%v)", got, err)
	}
	valid, err := Embed(f.module, f.ev)
	if err != nil {
		t.Fatal(err)
	}
	if got := signatureMath(valid); got != "valid" {
		t.Fatalf("independent signature check: %s", got)
	}
	untrusted := f.p
	untrusted.Modules = map[string]ModuleRule{}
	_, err = VerifyEmbedded(valid, untrusted, f.root, f.now)
	if got := RejectionCategory(valid, err); got != "valid_untrusted" {
		t.Fatalf("untrusted: %q (%v)", got, err)
	}
	changed := append(append([]byte{}, f.module...), 0, 1, 0)
	modified, err := Embed(changed, f.ev)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyEmbedded(modified, f.p, f.root, f.now)
	if got := RejectionCategory(modified, err); got != "invalid" {
		t.Fatalf("digest mismatch: %q (%v)", got, err)
	}
	forged := f.ev
	forged.Signature = append([]byte{}, forged.Signature...)
	forged.Signature[len(forged.Signature)-1] ^= 1
	bad, err := Embed(f.module, forged)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyEmbedded(bad, f.p, f.root, f.now)
	if got := RejectionCategory(bad, err); got != "invalid" {
		t.Fatalf("forged: %q (%v)", got, err)
	}
	_, err = VerifyEmbedded(bad, untrusted, f.root, f.now)
	if got := RejectionCategory(bad, err); got == "valid_untrusted" {
		t.Fatal("unverified signature classified as valid")
	}
	revoked := f.ev
	revoked.CRLs = f.crl(t, f.now.Add(-time.Minute), f.now.Add(time.Hour), true)
	revokedModule, err := Embed(f.module, revoked)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyEmbedded(revokedModule, f.p, f.root, f.now)
	if got := RejectionCategory(revokedModule, err); got != "revoked" {
		t.Fatalf("revoked: %q (%v)", got, err)
	}
	second := f.ev
	second.Signature, err = Sign(f.module, f.m, f.key)
	if err != nil {
		t.Fatal(err)
	}
	multiple, err := EmbedAll(f.module, []Evidence{f.ev, second})
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyEmbedded(multiple, untrusted, f.root, f.now)
	if got := RejectionCategory(multiple, err); got != "valid_untrusted" {
		t.Fatalf("valid multi-signature: %q", got)
	}
}

func TestSelectedMultiSignatureRejectionUsesProtectedEvidence(t *testing.T) {
	f, list := multiFixture(t, AlgorithmEd25519)
	module, err := EmbedAll(f.module, list)
	if err != nil {
		t.Fatal(err)
	}
	untrusted := f.p
	untrusted.Modules = map[string]ModuleRule{}
	_, err = VerifyEmbedded(module, untrusted, f.root, f.now)
	if got := RejectionCategory(module, err); got != "valid_untrusted" {
		t.Fatalf("multi-signature trust rejection: %q (%v)", got, err)
	}

	garbage := Evidence{Signature: []byte("unlisted"), Certificates: []byte("unlisted"), CRLs: []byte("unlisted")}
	module, err = EmbedAll(f.module, append([]Evidence{garbage}, list...))
	if err != nil {
		t.Fatal(err)
	}
	rule := f.p.Modules[f.m.ModuleID]
	delivery := sha256.Sum256(module)
	rule.DeliverySHA256 = hex.EncodeToString(delivery[:])
	rule.EvidenceSHA256 = []string{EvidenceDigest(list[0]), EvidenceDigest(list[1])}
	f.p.Modules[f.m.ModuleID] = rule
	core, selected, err := ProtectedEvidence(module, f.p, f.m.ModuleID)
	if err != nil {
		t.Fatal(err)
	}
	if got := RejectionCategoryEvidence(core, selected, errManifestExpired); got != "expired" {
		t.Fatalf("selected evidence expiry: %q", got)
	}

	delivery = sha256.Sum256(f.module)
	rule.DeliverySHA256 = hex.EncodeToString(delivery[:])
	attachments := make([][]byte, 0, len(list))
	for _, entry := range list {
		data, err := EncodeDetachedEvidence(entry)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		rule.DetachedAttachments = append(rule.DetachedAttachments, DetachedBinding{SHA256: hex.EncodeToString(sum[:]), Path: "/trust/" + hex.EncodeToString(sum[:])})
		attachments = append(attachments, data)
	}
	f.p.Modules[f.m.ModuleID] = rule
	core, selected, err = ProtectedDetachedEvidence(f.module, attachments, f.p, f.m.ModuleID)
	if err != nil {
		t.Fatal(err)
	}
	if got := RejectionCategoryEvidence(core, selected, errManifestExpired); got != "expired" {
		t.Fatalf("detached evidence expiry: %q", got)
	}
	if got := RejectionCategoryEvidence(nil, nil, errManifestExpired); got != "other" {
		t.Fatalf("unavailable evidence must not establish expiry: %q", got)
	}
}

func TestExpiredRejectionRequiresSpecificAuthenticatedTimeEvidence(t *testing.T) {
	f := newFixture(t)
	makeModule := func(e Evidence) []byte {
		t.Helper()
		module, err := Embed(f.module, e)
		if err != nil {
			t.Fatal(err)
		}
		return module
	}
	check := func(module []byte, now time.Time, want string) {
		t.Helper()
		_, err := VerifyEmbedded(module, f.p, f.root, now)
		if err == nil {
			t.Fatal("expected rejection")
		}
		if got := RejectionCategory(module, err); got != want {
			t.Fatalf("at %s: got %q, want %q: %v", now, got, want, err)
		}
	}
	expired := f.ev
	m := f.m
	m.NotAfter = uint64(f.now.Unix() - 1)
	var err error
	expired.Signature, err = Sign(f.module, m, f.key)
	if err != nil {
		t.Fatal(err)
	}
	check(makeModule(expired), f.now, "expired")
	forged := expired
	forged.Signature = append([]byte{}, expired.Signature...)
	forged.Signature[len(forged.Signature)-1] ^= 1
	check(makeModule(forged), f.now, "invalid")
	check(makeModule(f.ev), f.now.Add(-2*time.Minute), "other")
	if got := RejectionCategory(makeModule(f.ev), errors.New("POL_004: trusted wall clock moved backwards")); got != "other" {
		t.Fatalf("clock rollback misclassified: %q", got)
	}
	for _, tc := range []struct {
		name          string
		before, after time.Time
		want          string
	}{
		{"expired leaf", f.now.Add(-2 * time.Hour), f.now.Add(-time.Minute), "expired"},
		{"not-yet-valid leaf", f.now.Add(time.Minute), f.now.Add(time.Hour), "other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf := *f.leaf
			leaf.NotBefore, leaf.NotAfter = tc.before, tc.after
			der, err := x509.CreateCertificate(rand.Reader, &leaf, f.ca, &f.key.PublicKey, f.caKey)
			if err != nil {
				t.Fatal(err)
			}
			evidence := f.ev
			evidence.Certificates = certificatePEM(der)
			check(makeModule(evidence), f.now, tc.want)
		})
	}
}
