package parser

import (
	"encoding/json"
	"errors"
	"time"
)

// RawProcessLog يمثل السجل الخام القادم من الـ Agent/Collector لأحداث العمليات
type RawProcessLog struct {
	Timestamp   string `json:"timestamp"`
	Hostname    string `json:"hostname"`
	HostIP      string `json:"host_ip"`
	UserName    string `json:"user_name"`
	PID         int    `json:"pid"`
	ProcessName string `json:"process_name"`
	CommandLine string `json:"command_line"`
	ParentName  string `json:"parent_name"`
	ParentPID   int    `json:"parent_pid"`
}

// NormalizedProcessEvent يجمع الحقول المشتركة مع تفاصيل العملية
type NormalizedProcessEvent struct {
	BaseEvent
	Process ProcessDetails `json:"process"`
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

// ParseProcessLog يحوّل سجل العملية الخام إلى حدث موحد جاهز للتحليل والتخزين
func ParseProcessLog(rawBytes []byte, receivedAt time.Time) (*NormalizedProcessEvent, error) {
	raw, err := decodeAndValidateProcessLog(rawBytes)
	if err != nil {
		return nil, err
	}

	var ips []string
	if cleanIP := CleanString(raw.HostIP); cleanIP != "" {
		ips = []string{cleanIP}
	}

	return &NormalizedProcessEvent{
		BaseEvent: BaseEvent{
			EventType:   "process_activity",
			TimestampMS: NormalizeTimestampMS(raw.Timestamp, receivedAt),
			Hostname:    raw.Hostname,
			HostIPs:     ips,
			UserName:    CleanString(raw.UserName),
			RawData:     string(rawBytes),
		},
		Process: ProcessDetails{
			PID:         raw.PID,
			ProcessName: raw.ProcessName,
			CommandLine: SanitizeSensitiveText(raw.CommandLine),
			ParentName:  CleanString(raw.ParentName),
			ParentPID:   raw.ParentPID,
		},
	}, nil
}
