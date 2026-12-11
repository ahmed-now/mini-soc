//go:build linux

package collectors

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type ProcessSnapshot struct {
	Timestamp   string `json:"timestamp"`
	Hostname    string `json:"hostname"`
	PID         int    `json:"pid"`
	ProcessName string `json:"process_name"`
	ProcessPath string `json:"process_path"`
	CommandLine string `json:"command_line"`
}

func readProcessCommandLine(pidDir string) string {
	raw, err := os.ReadFile(filepath.Join(pidDir, "cmdline"))
	if err != nil || len(raw) == 0 {
		return ""
	}

	cleaned := bytes.ReplaceAll(raw, []byte{0}, []byte(" "))
	return strings.TrimSpace(string(cleaned))
}

func readProcessExecutable(pidDir string) string {
	exePath, err := os.Readlink(filepath.Join(pidDir, "exe"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(exePath)
}

func readProcessName(pidDir, exePath string) string {
	if exePath != "" {
		return filepath.Base(exePath)
	}

	raw, err := os.ReadFile(filepath.Join(pidDir, "comm"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func CollectProcessSnapshots(hostname string, maxProcs int) ([][]byte, error) {
	if strings.TrimSpace(hostname) == "" {
		return nil, errors.New("hostname cannot be empty")
	}
	if maxProcs <= 0 {
		maxProcs = 256
	}

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("failed to read /proc: %w", err)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	results := make([][]byte, 0, len(entries))

	for _, entry := range entries {
		if len(results) >= maxProcs {
			break
		}
		if !entry.IsDir() {
			continue
		}

		pid, convErr := strconv.Atoi(entry.Name())
		if convErr != nil || pid <= 0 {
			continue
		}

		pidDir := filepath.Join("/proc", entry.Name())
		exePath := readProcessExecutable(pidDir)
		procName := readProcessName(pidDir, exePath)
		cmdLine := readProcessCommandLine(pidDir)

		if procName == "" && cmdLine == "" {
			continue
		}

		snap := ProcessSnapshot{
			Timestamp:   now,
			Hostname:    hostname,
			PID:         pid,
			ProcessName: procName,
			ProcessPath: exePath,
			CommandLine: cmdLine,
		}

		encoded, marshalErr := json.Marshal(snap)
		if marshalErr != nil {
			continue
		}
		results = append(results, encoded)
	}

	return results, nil
}
