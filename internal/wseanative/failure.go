// Copyright 2026 The Sigstore Authors.
// Licensed under the Apache License, Version 2.0.
package wseanative

import "errors"

// Failure carries a verifier-owned classification separately from diagnostics.
// An unknown code must never be interpreted as a successful crypto check.
type Failure struct {
	Revoked     bool
	TimeInvalid bool
	Message     string
}

func (e *Failure) Error() string { return e.Message }

func IsRevoked(err error) bool {
	var failure *Failure
	return errors.As(err, &failure) && failure.Revoked
}

func IsTimeInvalid(err error) bool {
	var failure *Failure
	return errors.As(err, &failure) && failure.TimeInvalid
}
