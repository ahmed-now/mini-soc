package parser

import (
	"regexp"
	"strings"
)

var (

	sensitiveSecretRegex = regexp.MustCompile(
		`(?i)\b(?:--?(?:password|passwd|pwd|token|secret|api[-_]?key|auth[-_]?token|bearer|pass)\b\s*[:=]\s*|--?(?:password|passwd|pwd|token|secret|api[-_]?key)\s+|-(?:p|k)\s+)(\S+)`,
	)
)

func CleanString(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}

	
	redacted := sensitiveSecretRegex.ReplaceAllStringFunc(trimmed, func(match string) string {
		
		for i := len(match) - 1; i >= 0; i-- {
			if match[i] == '=' || match[i] == ':' || match[i] == ' ' || match[i] == '\t' {
				return match[:i+1] + "[REDACTED]"
			}
		}
		return "[REDACTED]"
	})

	return strings.Join(strings.Fields(redacted), " ")
}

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
