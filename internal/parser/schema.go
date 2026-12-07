package parser

// BaseEvent يمثل الحقول المشتركة بين جميع أنواع الأحداث الموحّدة في النظام
type BaseEvent struct {
	EventType   string   `json:"event_type"`
	TimestampMS int64    `json:"timestamp_ms"`
	Hostname    string   `json:"hostname"`
	HostIPs     []string `json:"host_ips,omitempty"`
	UserName    string   `json:"user_name,omitempty"`
	RawData     string   `json:"raw_data"`
}

// ProcessDetails يمثل التفاصيل الخاصة بأحداث العمليات فقط
type ProcessDetails struct {
	PID         int    `json:"pid"`
	ProcessName string `json:"process_name"`
	CommandLine string `json:"command_line,omitempty"`
	ParentName  string `json:"parent_name,omitempty"`
	ParentPID   int    `json:"parent_pid,omitempty"`
}
