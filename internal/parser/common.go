package parser

import (
	"regexp"
	"strings"
	"time"
)

var sensitiveFlagRegex = regexp.MustCompile(`(?i)(--?(?:password|passwd|pwd|token|secret|api[-_]?key)\s*[=:]\s*)(\S+)`)

// CleanString يزيل المسافات الزائدة في بداية ونهاية النص
func CleanString(s string) string {
	return strings.TrimSpace(s)
}

// NormalizeTimestampMS يحوّل أي وقت RFC3339 إلى Milliseconds بصيغة UTC مع قيمة احتياطية عند الفشل
func NormalizeTimestampMS(rawTS string, fallback time.Time) int64 {
	cleaned := CleanString(rawTS)
	if cleaned == "" {
		return fallback.UTC().UnixMilli()
	}

	parsed, err := time.Parse(time.RFC3339Nano, cleaned)
	if err != nil {
		parsed, err = time.Parse(time.RFC3339, cleaned)
		if err != nil {
			return fallback.UTC().UnixMilli()
		}
	}

	return parsed.UTC().UnixMilli()
}


func SanitizeSensitiveText(text string) string {
	cleaned := CleanString(text)
	if cleaned == "" {
		return ""
	}
	return sensitiveFlagRegex.ReplaceAllString(cleaned, `${1}[REDACTED]`)
}
