// Copyright 2026 The Sigstore Authors.
// Licensed under the Apache License, Version 2.0.
package wasmsecure

import (
	"bytes"
	"crypto/sha256"
	"errors"

	"github.com/sigstore/cosign/v3/internal/wseanative"
)

var (
	errUnsigned           = errors.New("SIG_001: missing embedded WSEA custom section")
	errDigestMismatch     = errors.New("SIG_004: exact module bytes do not match signature")
	errPublisherUntrusted = errors.New("CERT_006: module has no publisher authorization")
	errRevoked            = errors.New("CERT_004: publisher key has a protected permanent revocation marker")
	errInvalidSignature   = errors.New("invalid signature")
	errManifestExpired    = errors.New("POL_004: manifest is not currently valid")
	errCertificateExpired = errors.New("CERT_003: signer certificate has expired")
)

// signatureMath checks mathematical relations only; it never grants trust.
func signatureMath(module []byte) string {
	core, evidence, err := ExtractAll(module)
	if err != nil {
		return "unknown"
	}
	return signatureMathEvidence(core, evidence)
}

func signatureMathEvidence(core []byte, evidence []Evidence) string {
	if len(evidence) == 0 {
		return "unknown"
	}
	digest := sha256.Sum256(core)
	unknown := false
	for _, entry := range evidence {
		m, payload, signature, err := Parse(entry.Signature)
		if err != nil {
			unknown = true
			continue
		}
		if m.Size != uint64(len(core)) || !bytes.Equal(m.Digest, digest[:]) {
			return "invalid"
		}
		certs, err := Certificates(entry.Certificates)
		if err != nil || len(certs) == 0 {
			unknown = true
			continue
		}
		err = verifyAlgorithmSignature(m.Algorithm, payload, signature, certs[0].PublicKey)
		if errors.Is(err, errInvalidSignature) {
			return "invalid"
		}
		if err != nil {
			unknown = true
		}
	}
	if unknown {
		return "unknown"
	}
	return "valid"
}

// RejectionCategory supplies a diagnostic classification, not a verification
// result. Unknown evidence remains deliberately unspecific.
func RejectionCategory(module []byte, err error) string {
	core, evidence, _ := ExtractAll(module)
	return RejectionCategoryEvidence(core, evidence, err)
}

// RejectionCategoryEvidence diagnoses only the evidence selected by the caller.
// It does not establish trust, certificate validity, a quorum, or authorization.
func RejectionCategoryEvidence(core []byte, evidence []Evidence, err error) string {
	switch {
	case errors.Is(err, errUnsigned):
		return "unsigned"
	case errors.Is(err, errRevoked), wseanative.IsRevoked(err):
		return "revoked"
	case errors.Is(err, errDigestMismatch):
		return "invalid"
	case errors.Is(err, errManifestExpired), errors.Is(err, errCertificateExpired):
		if signatureMathEvidence(core, evidence) == "valid" {
			return "expired"
		}
	case errors.Is(err, errPublisherUntrusted):
		if signatureMathEvidence(core, evidence) == "valid" {
			return "valid_untrusted"
		}
	}
	if signatureMathEvidence(core, evidence) == "invalid" {
		return "invalid"
	}
	return "other"
}
