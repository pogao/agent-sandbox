//go:build !darwin

package seatbelt

import (
	"context"
	"errors"

	"github.com/pogao/agent-sandbox/internal/backend"
)

// New returns a backend that only reports why it cannot run.
func New() backend.Backend { return unavailable{} }

type unavailable struct{}

func (unavailable) Name() string     { return "seatbelt" }
func (unavailable) Available() error { return errors.New("seatbelt exists only on macOS") }
func (u unavailable) Run(context.Context, backend.Spec) (*backend.Result, error) {
	return nil, u.Available()
}
