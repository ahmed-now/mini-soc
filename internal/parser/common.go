package parser

import (
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/ahmed-now/mini-soc/internal/redact"
)

// CleanString trims and collapses whitespace. It does NOT mask secrets: use
// SanitizeSensitiveText for command lines.
func CleanString(s string) string {
	return strings.Join(strings.FieldsFunc(s, unicode.IsSpace), " ")
}

// SanitizeSensitiveText masks secrets in a command line string while keeping
// its original spacing, so the evidence is not altered.
func SanitizeSensitiveText(text string) string {
	if strings.TrimSpace(text) == "" {
		return ""
	}
	return redact.CommandLine(text)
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
