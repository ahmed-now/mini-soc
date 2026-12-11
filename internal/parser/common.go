
package parser

import (
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

var sensitiveRegex = regexp.MustCompile(
	`(?i)(--?(?:password|passwd|pwd|token|secret|api[-_]?key|auth[-_]?token|bearer|pass)\s*(?:=|:|\s)\s*|-(?:p|k)\s+)(?:"[^"]*"|'[^']*'|\S+)`,
)

func CleanString(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}

	redacted := sensitiveRegex.ReplaceAllString(s, `${1}[REDACTED]`)

	return strings.Join(strings.FieldsFunc(redacted, unicode.IsSpace), " ")
}

func SanitizeSensitiveText(text string) string {
	return CleanString(text)
}


func NormalizeTimestampMS(rawTS string, fallback time.Time) int64 {
    cleaned := strings.TrimSpace(rawTS)

    if cleaned == "" {
        return fallback.UTC().UnixMilli()
    }

    if parsed, err := time.Parse(time.RFC3339Nano, cleaned); err == nil {
        return parsed.UTC().UnixMilli()
    }

    if value, err := strconv.ParseInt(cleaned, 10, 64); err == nil {
        switch {
        case value >= 1_000_000_000_000:
            return value
        case value >= 1_000_000_000:
            return value * 1000
        }
    }

    if fallback.IsZero() {
        return 0
    }

    return fallback.UTC().UnixMilli()
}
