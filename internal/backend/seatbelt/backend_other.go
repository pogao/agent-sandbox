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

// BusyPorts is not needed where nothing can run.
func BusyPorts() ([]int, error) { return nil, unavailable{}.Available() }

// PortInUse is not needed either.
func PortInUse(int) bool { return false }

// OtherTerminals is not needed either.
func OtherTerminals() ([]string, error) { return nil, unavailable{}.Available() }
