//go:build linux

package collectors

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ahmed-now/mini-soc/internal/redact"
)

type ProcessSnapshot struct {
	Timestamp   string   `json:"timestamp"`
	Hostname    string   `json:"hostname"`
	PID         int      `json:"pid"`
	PPID        int      `json:"ppid"`
	UID         int      `json:"uid"`
	StartTicks  uint64   `json:"start_ticks,omitempty"`
	ProcessName string   `json:"process_name"`
	ProcessPath string   `json:"process_path"`
	CommandLine string   `json:"command_line"`
	CommandArgs []string `json:"command_args,omitempty"`
}

type ProcessTracker struct {
	mu       sync.Mutex
	lastSeen map[int]string
}

func NewProcessTracker() *ProcessTracker {
	return &ProcessTracker{
		lastSeen: make(map[int]string),
	}
}

func readProcessArgs(pidDir string) []string {
	raw, err := os.ReadFile(filepath.Join(pidDir, "cmdline"))
	if err != nil || len(raw) == 0 {
		return nil
	}

	trimmed := bytes.TrimRight(raw, "\x00")
	if len(trimmed) == 0 {
		return nil
	}

	parts := bytes.Split(trimmed, []byte{0})
	args := make([]string, 0, len(parts))
	for _, p := range parts {
		args = append(args, string(p))
	}
	return args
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

func readProcMeta(pidDir string) (ppid int, uid int, startTicks uint64) {
	if statRaw, err := os.ReadFile(filepath.Join(pidDir, "stat")); err == nil {
		closeParen := bytes.LastIndexByte(statRaw, ')')
		if closeParen != -1 && closeParen+2 < len(statRaw) {
			fields := strings.Fields(string(statRaw[closeParen+2:]))

			if len(fields) > 1 {
				ppid, _ = strconv.Atoi(fields[1])
			}
			if len(fields) > 19 {
				startTicks, _ = strconv.ParseUint(fields[19], 10, 64)
			}
		}
	}

	if statusRaw, err := os.ReadFile(filepath.Join(pidDir, "status")); err == nil {
		for _, line := range strings.Split(string(statusRaw), "\n") {
			if strings.HasPrefix(line, "Uid:") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					uid, _ = strconv.Atoi(parts[1])
				}
				break
			}
		}
	}

	return ppid, uid, startTicks
}

func buildProcessSignature(ppid, uid int, startTicks uint64, procName, exePath string, args []string) string {
	var b strings.Builder
	b.WriteString(procName)
	b.WriteByte(0)
	b.WriteString(exePath)
	b.WriteByte(0)
	b.WriteString(strconv.Itoa(ppid))
	b.WriteByte(0)
	b.WriteString(strconv.Itoa(uid))
	b.WriteByte(0)
	b.WriteString(strconv.FormatUint(startTicks, 10))
	for _, arg := range args {
		b.WriteByte(0)
		b.WriteString(arg)
	}
	return b.String()
}

func (t *ProcessTracker) CollectDelta(hostname string) ([][]byte, error) {
	return t.collectDeltaAt("/proc", hostname, time.Now().UTC(), 0)
}

func (t *ProcessTracker) collectDeltaAt(procRoot, hostname string, now time.Time, maxProcs int) ([][]byte, error) {
	cleanHost := strings.TrimSpace(hostname)
	if cleanHost == "" {
		return nil, errors.New("hostname cannot be empty")
	}
	if maxProcs < 0 {
		return nil, errors.New("maxProcs cannot be negative")
	}

	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", procRoot, err)
	}

	pids := make([]int, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, convErr := strconv.Atoi(entry.Name())
		if convErr != nil || pid <= 0 {
			continue
		}
		pids = append(pids, pid)
	}
	sort.Ints(pids)

	t.mu.Lock()
	defer t.mu.Unlock()

	ts := now.UTC().Format(time.RFC3339)
	currentState := make(map[int]string, len(pids))
	results := make([][]byte, 0)

	for _, pid := range pids {
		if maxProcs > 0 && len(results) >= maxProcs {
			break
		}

		pidDir := filepath.Join(procRoot, strconv.Itoa(pid))
		exePath := readProcessExecutable(pidDir)
		procName := readProcessName(pidDir, exePath)
		args := readProcessArgs(pidDir)
		cmdLine := strings.Join(args, " ")

		if procName == "" && cmdLine == "" {
			continue
		}

		ppid, uid, startTicks := readProcMeta(pidDir)
		sig := buildProcessSignature(ppid, uid, startTicks, procName, exePath, args)
		currentState[pid] = sig

		if prevSig, exists := t.lastSeen[pid]; exists && prevSig == sig {
			continue
		}

		safeArgs := redact.Args(args)
		snap := ProcessSnapshot{
			Timestamp:   ts,
			Hostname:    cleanHost,
			PID:         pid,
			PPID:        ppid,
			UID:         uid,
			StartTicks:  startTicks,
			ProcessName: procName,
			ProcessPath: exePath,
			CommandLine: strings.Join(safeArgs, " "),
			CommandArgs: safeArgs,
		}

		encoded, marshalErr := json.Marshal(snap)
		if marshalErr != nil {
			return nil, fmt.Errorf("marshal process snapshot for pid %d: %w", pid, marshalErr)
		}
		results = append(results, encoded)
	}

	t.lastSeen = currentState
	return results, nil
}
