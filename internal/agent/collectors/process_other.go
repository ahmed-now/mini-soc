//go:build !linux

package collectors

import "errors"

func CollectProcessSnapshots(hostname string, maxProcs int) ([][]byte, error) {
	return nil, errors.New("process snapshot collector is currently implemented for linux only")
}
