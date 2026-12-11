//go:build !linux

package collectors

import "errors"

type ProcessTracker struct{}

func NewProcessTracker() *ProcessTracker {
	return &ProcessTracker{}
}

func (t *ProcessTracker) CollectDelta(hostname string) ([][]byte, error) {
	return nil, errors.New("process delta collector is currently implemented for linux only")
}
