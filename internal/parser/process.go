package parser

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/ahmed-now/mini-soc/internal/redact"
)

type RawProcessLog struct {
	Timestamp   string   `json:"timestamp"`
	Hostname    string   `json:"hostname"`
	HostIP      string   `json:"host_ip"`
	UserName    string   `json:"user_name"`
	UID         int      `json:"uid"`
	PID         int      `json:"pid"`
	PPID        int      `json:"ppid"`
	ParentPID   int      `json:"parent_pid"`
	ParentName  string   `json:"parent_name"`
	StartTicks  uint64   `json:"start_ticks"`
	ProcessName string   `json:"process_name"`
	ProcessPath string   `json:"process_path"`
	CommandLine string   `json:"command_line"`
	CommandArgs []string `json:"command_args"`
}

type NormalizedProcessEvent struct {
	BaseEvent
	Process ProcessDetails `json:"process"`
}

func resolveCommandLine(raw *RawProcessLog) string {
	if len(raw.CommandArgs) > 0 {
		safeArgs := redact.Args(raw.CommandArgs)
		kept := make([]string, 0, len(safeArgs))
		for _, arg := range safeArgs {
			if strings.TrimSpace(arg) != "" {
				kept = append(kept, arg)
			}
		}
		if len(kept) > 0 {
			return strings.Join(kept, " ")
		}
	}
	return SanitizeSensitiveText(raw.CommandLine)
}

func decodeAndValidateProcessLog(rawBytes []byte) (*RawProcessLog, error) {
	if len(rawBytes) == 0 {
		return nil, errors.New("empty raw process log payload")
	}

	var raw RawProcessLog
	if err := json.Unmarshal(rawBytes, &raw); err != nil {
		return nil, err
	}

	raw.Hostname = CleanString(raw.Hostname)
	raw.ProcessName = CleanString(raw.ProcessName)

	if raw.Hostname == "" {
		return nil, errors.New("missing required field: hostname")
	}
	if raw.ProcessName == "" {
		return nil, errors.New("missing required field: process_name")
	}

	return &raw, nil
}

func ParseProcessLog(rawBytes []byte, receivedAt time.Time) (*NormalizedProcessEvent, error) {
	raw, err := decodeAndValidateProcessLog(rawBytes)
	if err != nil {
		return nil, err
	}

	var ips []string
	if cleanIP := CleanString(raw.HostIP); cleanIP != "" {
		ips = []string{cleanIP}
	}

	parentPID := raw.PPID
	if parentPID == 0 && raw.ParentPID != 0 {
		parentPID = raw.ParentPID
	}

	sanitizedCmd := resolveCommandLine(raw)

	return &NormalizedProcessEvent{
		BaseEvent: BaseEvent{
			EventType:   "process_activity",
			TimestampMS: NormalizeTimestampMS(raw.Timestamp, receivedAt),
			Hostname:    raw.Hostname,
			HostIPs:     ips,
			UserName:    CleanString(raw.UserName),
			RawData:     sanitizedCmd,
		},
		Process: ProcessDetails{
			PID:         raw.PID,
			ProcessName: raw.ProcessName,
			CommandLine: sanitizedCmd,
			ParentName:  CleanString(raw.ParentName),
			ParentPID:   parentPID,
		},
	}, nil
}
