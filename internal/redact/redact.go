// Package redact masks secrets in process command lines.
//
// It works on argument vectors first (flag and value are separate elements
// in /proc/PID/cmdline) and falls back to regexes for plain strings.
package redact

import (
	"path/filepath"
	"regexp"
	"strings"
)

// Mask replaces every secret value.
const Mask = "[REDACTED]"

// secretFlags are option names (without leading dashes, lowercase) whose
// value is a secret. Short generic flags such as -p and -k are deliberately
// absent: they mean "port", "insecure", "print", etc. in most tools.
var secretFlags = map[string]bool{
	"password":     true,
	"passwd":       true,
	"pwd":          true,
	"pass":         true,
	"token":        true,
	"secret":       true,
	"apikey":       true,
	"api-key":      true,
	"api_key":      true,
	"auth-token":   true,
	"auth_token":   true,
	"access-token": true,
	"access_token": true,
	"bearer":       true,
}

// attachedShortPassword lists programs where "-pSECRET" (no space) is the
// password. With a space, "-p db" means "prompt, then database db".
var attachedShortPassword = map[string]bool{
	"mysql":     true,
	"mysqldump": true,
	"mariadb":   true,
}

var (
	// https://user:pass@host
	urlUserinfoRe = regexp.MustCompile(`(://[^/\s:@]+:)[^@\s/]+(@)`)

	// Authorization: Bearer xxx
	authHeaderRe = regexp.MustCompile(`(?i)(authorization\s*:\s*(?:bearer|basic|token)\s+)[^\s'"]+`)

	// KEY=value, including env style (MYSQL_PWD=x) and --password=x.
	keyValueRe = regexp.MustCompile(
		`(?i)([A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[-_]?key|_pwd|--pwd|_pass)[A-Za-z0-9_.-]*\s*=\s*)("[^"]*"|'[^']*'|[^\s'"]+)`,
	)

	// "--password value" inside a plain string.
	flagSpaceValueRe = regexp.MustCompile(
		`(?i)(^|\s)(--?(?:password|passwd|pwd|pass|token|secret|api[-_]?key|auth[-_]?token|access[-_]?token|bearer)\s+)("[^"]*"|'[^']*'|\S+)`,
	)
)

// inline masks secrets that are self-contained in one string.
func inline(s string) string {
	s = urlUserinfoRe.ReplaceAllString(s, "${1}"+Mask+"${2}")
	s = authHeaderRe.ReplaceAllString(s, "${1}"+Mask)
	s = keyValueRe.ReplaceAllString(s, "${1}"+Mask)
	return s
}

// flagName returns the lowercase option name of an argument such as
// "--password" or "-token" ("" if arg is not an option).
func flagName(arg string) string {
	if !strings.HasPrefix(arg, "-") {
		return ""
	}
	return strings.ToLower(strings.TrimLeft(arg, "-"))
}

// Args masks secrets in an argument vector. The input is not modified.
func Args(args []string) []string {
	out := make([]string, len(args))
	program := ""
	if len(args) > 0 {
		program = filepath.Base(args[0])
	}

	hideNext := false
	for i, a := range args {
		if hideNext {
			hideNext = false
			if !strings.HasPrefix(a, "--") {
				out[i] = Mask
				continue
			}
		}

		if secretFlags[flagName(a)] {
			out[i] = a
			hideNext = true
			continue
		}

		if i > 0 && attachedShortPassword[program] &&
			strings.HasPrefix(a, "-p") && !strings.HasPrefix(a, "--") && len(a) > 2 {
			out[i] = "-p" + Mask
			continue
		}

		out[i] = inline(a)
	}
	return out
}

// CommandLine masks secrets in a single command line string.
func CommandLine(s string) string {
	s = flagSpaceValueRe.ReplaceAllString(s, "${1}${2}"+Mask)
	return inline(s)
}
