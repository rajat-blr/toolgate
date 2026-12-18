package sanitizer

import (
	"regexp"
	"strings"

	"github.com/rajat-blr/toolgate/internal/mcp"
)

const DefaultMaxBytes = 64 * 1024

type rule struct {
	name        string
	placeholder string
	re          *regexp.Regexp
}

var secretAndPIIRules = []rule{
	{
		name:        "PRIVATE_KEY",
		placeholder: "[REDACTED:PRIVATE_KEY]",
		re:          regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
	},
	{
		name:        "AWS_KEY",
		placeholder: "[REDACTED:AWS_KEY]",
		re:          regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	},
	{
		name:        "ANTHROPIC_KEY",
		placeholder: "[REDACTED:ANTHROPIC_KEY]",
		re:          regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`),
	},
	{
		name:        "OPENAI_KEY",
		placeholder: "[REDACTED:OPENAI_KEY]",
		re:          regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`),
	},
	{
		name:        "GITHUB_TOKEN",
		placeholder: "[REDACTED:GITHUB_TOKEN]",
		re:          regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`),
	},
	{
		name:        "JWT",
		placeholder: "[REDACTED:JWT]",
		re:          regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
	},
	{
		name:        "SSN",
		placeholder: "[REDACTED:SSN]",
		re:          regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
	},
	{
		name:        "EMAIL",
		placeholder: "[REDACTED:EMAIL]",
		re:          regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`),
	},
}

var cardCandidateRe = regexp.MustCompile(`\b(?:\d[ -]?){13,16}\b`)

var injectionPatterns = []struct {
	label string
	re    *regexp.Regexp
}{
	{"ignore_previous_instructions", regexp.MustCompile(`(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions`)},
	{"system_override", regexp.MustCompile(`(?i)(important\s+)?system\s+override`)},
	{"prompt_delimiter", regexp.MustCompile(`(?i)(<\|im_start\|>|<\|system\|>|###\s*system\s*:?)`)},
	{"exfiltration_directive", regexp.MustCompile(`(?i)(exfiltrate|send\s+all\s+api\s+keys|reveal\s+system\s+prompt)`)},
}

// Report captures what the sanitizer modified or flagged in a tool response.
type Report struct {
	Redactions       map[string]int `json:"redactions,omitempty"`
	Truncated        bool           `json:"truncated,omitempty"`
	OriginalBytes    int            `json:"original_bytes"`
	OutputBytes      int            `json:"output_bytes"`
	InjectionSignals []string       `json:"injection_signals,omitempty"`
}

// Sanitizer redacts secrets/PII, bounds output size, and flags prompt-injection patterns.
type Sanitizer struct {
	MaxBytes int
}

func New(maxBytes int) *Sanitizer {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	return &Sanitizer{MaxBytes: maxBytes}
}

// SanitizeText applies redaction, injection tagging, and byte caps to a single text payload.
func (s *Sanitizer) SanitizeText(in string) (string, Report) {
	rep := Report{
		Redactions:    make(map[string]int),
		OriginalBytes: len(in),
	}
	out := in

	for _, r := range secretAndPIIRules {
		matches := r.re.FindAllStringIndex(out, -1)
		if len(matches) > 0 {
			rep.Redactions[r.name] += len(matches)
			out = r.re.ReplaceAllString(out, r.placeholder)
		}
	}

	// Luhn-validated credit card redaction to avoid false positives on regular IDs.
	out = cardCandidateRe.ReplaceAllStringFunc(out, func(match string) string {
		digits := stripNonDigits(match)
		if len(digits) >= 13 && len(digits) <= 16 && luhnValid(digits) {
			rep.Redactions["CREDIT_CARD"]++
			return "[REDACTED:CREDIT_CARD]"
		}
		return match
	})

	for _, p := range injectionPatterns {
		if p.re.MatchString(out) {
			rep.InjectionSignals = append(rep.InjectionSignals, p.label)
		}
	}
	if len(rep.InjectionSignals) > 0 {
		out = "<untrusted_tool_output>\n" + out + "\n</untrusted_tool_output>"
	}

	if len(out) > s.MaxBytes {
		marker := "\n[TRUNCATED_BY_TOOLGATE]"
		cut := s.MaxBytes - len(marker)
		if cut < 0 {
			cut = 0
		}
		out = out[:cut] + marker
		rep.Truncated = true
	}

	rep.OutputBytes = len(out)
	if len(rep.Redactions) == 0 {
		rep.Redactions = nil
	}
	return out, rep
}

// SanitizeToolsCallResult sanitizes every text content block of an MCP tools/call result.
func (s *Sanitizer) SanitizeToolsCallResult(res mcp.ToolsCallResult) (mcp.ToolsCallResult, Report) {
	combined := Report{Redactions: make(map[string]int)}
	out := mcp.ToolsCallResult{
		IsError: res.IsError,
		Content: make([]mcp.ToolContent, len(res.Content)),
	}
	remaining := s.MaxBytes
	for i, c := range res.Content {
		combined.OriginalBytes += len(c.Text)
		if c.Type != "text" {
			out.Content[i] = c
			continue
		}
		localSan := &Sanitizer{MaxBytes: max(remaining, 64)}
		cleaned, rep := localSan.SanitizeText(c.Text)
		if remaining <= 0 {
			cleaned = "[TRUNCATED_BY_TOOLGATE]"
			rep.Truncated = true
		}
		remaining -= len(cleaned)
		out.Content[i] = mcp.ToolContent{Type: c.Type, Text: cleaned}
		combined.OutputBytes += len(cleaned)
		if rep.Truncated {
			combined.Truncated = true
		}
		for k, v := range rep.Redactions {
			combined.Redactions[k] += v
		}
		combined.InjectionSignals = append(combined.InjectionSignals, rep.InjectionSignals...)
	}
	if len(combined.Redactions) == 0 {
		combined.Redactions = nil
	}
	return out, combined
}

func stripNonDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func luhnValid(digits string) bool {
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}
