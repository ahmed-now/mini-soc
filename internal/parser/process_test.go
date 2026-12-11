package parser

import (
	"strings"
	"testing"
	"time"
)

func TestParseProcessLogDoesNotLeakSecrets(t *testing.T) {
	const secret = "S3cret!"
	tests := []struct {
		name string
		json string
	}{
		{"flag and value as separate args", `{"hostname":"h1","process_name":"mysql","command_args":["mysql","--password","S3cret!","-h","db"]}`},
		{"flag=value in one arg", `{"hostname":"h1","process_name":"mysql","command_args":["mysql","--password=S3cret!"]}`},
		{"joined command line only", `{"hostname":"h1","process_name":"mysql","command_line":"mysql --password S3cret! -h db"}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ev, err := ParseProcessLog([]byte(tc.json), time.Unix(1700000000, 0))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if strings.Contains(ev.Process.CommandLine, secret) || strings.Contains(ev.RawData, secret) {
				t.Fatalf("secret leaked: command_line=%q raw_data=%q", ev.Process.CommandLine, ev.RawData)
			}
		})
	}
}
