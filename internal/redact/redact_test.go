package redact

import (
	"reflect"
	"testing"
)

func TestArgs(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{"flag and value separate", []string{"mysql", "--password", "S3cret!", "-h", "db"}, []string{"mysql", "--password", Mask, "-h", "db"}},
		{"flag=value", []string{"mysql", "--password=S3cret!"}, []string{"mysql", "--password=" + Mask}},
		{"single dash long name", []string{"tool", "-token", "abc"}, []string{"tool", "-token", Mask}},
		{"flag followed by another flag", []string{"tool", "--token", "--verbose"}, []string{"tool", "--token", "--verbose"}},
		{"flag at end", []string{"tool", "--password"}, []string{"tool", "--password"}},
		{"mysql attached password", []string{"/usr/bin/mysql", "-pS3cret!", "-u", "root"}, []string{"/usr/bin/mysql", "-p" + Mask, "-u", "root"}},
		{"mysql -p with space is a db name", []string{"mysql", "-p", "mydb"}, []string{"mysql", "-p", "mydb"}},
		{"ssh -p is a port", []string{"ssh", "-p", "2222", "host"}, []string{"ssh", "-p", "2222", "host"}},
		{"curl -k is insecure", []string{"curl", "-k", "https://example.com/x.sh"}, []string{"curl", "-k", "https://example.com/x.sh"}},
		{"ls -p", []string{"ls", "-p", "/tmp"}, []string{"ls", "-p", "/tmp"}},
		{"env style", []string{"env", "MYSQL_PWD=abc", "mysql"}, []string{"env", "MYSQL_PWD=" + Mask, "mysql"}},
		{"PWD is not a secret", []string{"env", "PWD=/home/u"}, []string{"env", "PWD=/home/u"}},
		{"url userinfo", []string{"wget", "https://user:pass@host/f"}, []string{"wget", "https://user:" + Mask + "@host/f"}},
		{"auth header", []string{"curl", "-H", "Authorization: Bearer abc123"}, []string{"curl", "-H", "Authorization: Bearer " + Mask}},
		{"--token-file is a path", []string{"tool", "--token-file", "/etc/t"}, []string{"tool", "--token-file", "/etc/t"}},
		{"empty", nil, []string{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			orig := append([]string(nil), tc.in...)
			got := Args(tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Args(%q)\n got  %q\n want %q", tc.in, got, tc.want)
			}
			if !reflect.DeepEqual(tc.in, orig) {
				t.Fatalf("input was modified: %q", tc.in)
			}
		})
	}
}

func TestCommandLine(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"flag space value", "mysql --password S3cret! -h db", "mysql --password " + Mask + " -h db"},
		{"quoted value", `tool --secret "a b c" --x 1`, `tool --secret ` + Mask + ` --x 1`},
		{"flag=value", "mysql --password=S3cret!", "mysql --password=" + Mask},
		{"ssh -p is a port", "ssh -p 2222 host", "ssh -p 2222 host"},
		{"curl -k unchanged", "curl -k https://example.com/x.sh", "curl -k https://example.com/x.sh"},
		{"ls -p unchanged", "ls -p /tmp", "ls -p /tmp"},
		{"env style", "MYSQL_PWD=abc mysql", "MYSQL_PWD=" + Mask + " mysql"},
		{"auth header quoted", `curl -H 'Authorization: Bearer abc123' https://x`, `curl -H 'Authorization: Bearer ` + Mask + `' https://x`},
		{"url userinfo", "wget https://user:pass@host/f", "wget https://user:" + Mask + "@host/f"},
		{"--pass-through is not --pass", "tool --pass-through value", "tool --pass-through value"},
		{"whitespace preserved", "echo  a   b", "echo  a   b"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := CommandLine(tc.in); got != tc.want {
				t.Fatalf("CommandLine(%q)\n got  %q\n want %q", tc.in, got, tc.want)
			}
		})
	}
}
