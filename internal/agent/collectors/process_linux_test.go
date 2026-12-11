package collectors

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// writeFakeProc creates <root>/<pid>/{cmdline,comm,stat,status,exe}.
func writeFakeProc(t *testing.T, root string, pid int, name string, args []string) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(file, content string) {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("cmdline", strings.Join(args, "\x00")+"\x00")
	write("comm", name+"\n")
	// state=S ppid=1, then 17 filler fields, then starttime=4242 (index 19 after ") ").
	write("stat", strconv.Itoa(pid)+" ("+name+") S 1"+strings.Repeat(" 0", 17)+" 4242 0 0\n")
	write("status", "Name:\t"+name+"\nUid:\t1000\t1000\t1000\t1000\n")
	if err := os.Symlink("/usr/bin/"+name, filepath.Join(dir, "exe")); err != nil {
		t.Fatal(err)
	}
}

func TestCollectDeltaAtRedactsAndReportsOnlyChanges(t *testing.T) {
	root := t.TempDir()
	writeFakeProc(t, root, 100, "mysql", []string{"mysql", "--password", "S3cret!", "-h", "db"})
	writeFakeProc(t, root, 101, "ssh", []string{"ssh", "-p", "2222", "host"})

	tracker := NewProcessTracker()
	now := time.Unix(1700000000, 0)

	events, err := tracker.collectDeltaAt(root, "host-a", now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("first cycle: want 2 events, got %d", len(events))
	}

	byPID := map[int]ProcessSnapshot{}
	for _, raw := range events {
		if strings.Contains(string(raw), "S3cret!") {
			t.Fatalf("secret leaked in payload: %s", raw)
		}
		var snap ProcessSnapshot
		if err := json.Unmarshal(raw, &snap); err != nil {
			t.Fatal(err)
		}
		byPID[snap.PID] = snap
	}
	if got := byPID[100].CommandLine; got != "mysql --password [REDACTED] -h db" {
		t.Fatalf("unexpected command line: %q", got)
	}
	if got := byPID[101].CommandLine; got != "ssh -p 2222 host" {
		t.Fatalf("ssh port must stay visible, got %q", got)
	}
	if byPID[100].PPID != 1 || byPID[100].UID != 1000 || byPID[100].StartTicks != 4242 {
		t.Fatalf("metadata parse wrong: %+v", byPID[100])
	}

	again, err := tracker.collectDeltaAt(root, "host-a", now.Add(15*time.Second), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Fatalf("second cycle without changes: want 0 events, got %d", len(again))
	}
}
