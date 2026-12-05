package guardrails

import (
	"context"
	"fmt"
)

// CheckResult is the combined result of running all scanners.
type CheckResult struct {
	// Passed is true if all scanners passed (or only log-action scanners failed).
	Passed bool

	// Results contains individual results from each scanner.
	Results []Result

	// Content is the possibly-redacted content.
	Content string

	// Redacted is true if any content was modified by redaction.
	Redacted bool
}

// Reason returns the first failure reason, or empty if all passed.
func (r *CheckResult) Reason() string {
	for _, res := range r.Results {
		if !res.Passed {
			return res.Message
		}
	}
	return ""
}

// Reasons returns all failure reasons.
func (r *CheckResult) Reasons() []string {
	var reasons []string
	for _, res := range r.Results {
		if !res.Passed {
			reasons = append(reasons, res.Message)
		}
	}
	return reasons
}

type scannerEntry struct {
	scanner   Scanner
	action    Action
	threshold *float64 // when set, violation is score >= threshold, not just !Passed
}

// violated reports whether a result counts as a violation for this entry: by the
// risk score when a threshold is configured, otherwise by the pass/fail verdict.
func (e scannerEntry) violated(r *Result) bool {
	if e.threshold != nil {
		return r.effectiveScore() >= *e.threshold
	}
	return !r.Passed
}

// Guard composes multiple scanners and runs them in sequence.
type Guard struct {
	entries []scannerEntry
}

// Option configures the guard.
type Option func(*Guard)

// WithScanner adds a scanner with the specified action. A violation is whatever
// the scanner reports as not passed.
func WithScanner(s Scanner, action Action) Option {
	return func(g *Guard) {
		g.entries = append(g.entries, scannerEntry{scanner: s, action: action})
	}
}

// WithScannerThreshold adds a scanner whose violation is decided by its risk
// score: the action fires when the scanner's score is at least threshold (in
// [0,1]), regardless of the scanner's own pass/fail verdict. Use it to tune the
// sensitivity of a probabilistic scanner (toxicity, relevance, grounding, …).
func WithScannerThreshold(s Scanner, action Action, threshold float64) Option {
	return func(g *Guard) {
		g.entries = append(g.entries, scannerEntry{scanner: s, action: action, threshold: &threshold})
	}
}

// New creates a new Guard with the given scanner options.
//
// Example:
//
//	guard := guardrails.New(
//		guardrails.WithScanner(scanners.NewPII(), guardrails.ActionRedact),
//		guardrails.WithScanner(scanners.NewToxicity(), guardrails.ActionBlock),
//		guardrails.WithScanner(scanners.NewPromptInjection(), guardrails.ActionBlock),
//	)
func New(opts ...Option) *Guard {
	g := &Guard{}
	for _, opt := range opts {
		opt(g)
	}
	return g
}

// Scan runs all scanners on the content and returns the combined result.
// Scanners run in order. For "redact" actions, subsequent scanners see
// the redacted content.
func (g *Guard) Scan(ctx context.Context, content string) *CheckResult {
	return g.run(ctx, nil, content)
}

// ScanOutput runs the scanners on an LLM's output, giving those that implement
// [OutputScanner] the input that produced it so they can judge relevance,
// grounding and the like. Other scanners run on the output alone. Use it for an
// output guard; use [Guard.Scan] for an input guard.
func (g *Guard) ScanOutput(ctx context.Context, input, output string) *CheckResult {
	return g.run(ctx, &input, output)
}

// run executes the scanners. When input is non-nil the content is treated as
// LLM output and OutputScanners receive the input.
func (g *Guard) run(ctx context.Context, input *string, content string) *CheckResult {
	out := &CheckResult{
		Passed:  true,
		Content: content,
	}

	for _, entry := range g.entries {
		var result *Result
		if input != nil {
			if os, ok := entry.scanner.(OutputScanner); ok {
				result = os.ScanOutput(ctx, *input, out.Content)
			}
		}
		if result == nil {
			result = entry.scanner.Scan(ctx, out.Content)
		}
		result.Scanner = entry.scanner.Type()

		violated := entry.violated(result)
		// A threshold can promote a passing result (empty message) to a
		// violation; give it a reason so a blocked or logged request stays
		// diagnosable.
		if violated && result.Message == "" && entry.threshold != nil {
			result.Message = fmt.Sprintf("%s score %.2f met threshold %.2f",
				result.Scanner, result.effectiveScore(), *entry.threshold)
		}
		// Record the effective verdict so Reason/Reasons reflect thresholding.
		result.Passed = !violated

		if violated {
			switch entry.action {
			case ActionBlock:
				out.Passed = false
			case ActionRedact:
				if redactor, ok := entry.scanner.(Redactor); ok {
					out.Content = redactor.Redact(ctx, out.Content)
					out.Redacted = true
				} else {
					// Scanner doesn't support redaction, treat as block.
					out.Passed = false
				}
			case ActionLog:
				// Record but don't block.
			}
		}

		out.Results = append(out.Results, *result)
	}

	return out
}

// Redact is a convenience method that runs all scanners with redact action
// and returns the sanitized content.
func (g *Guard) Redact(ctx context.Context, content string) string {
	current := content
	for _, entry := range g.entries {
		if redactor, ok := entry.scanner.(Redactor); ok {
			result := entry.scanner.Scan(ctx, current)
			if entry.violated(result) {
				current = redactor.Redact(ctx, current)
			}
		}
	}
	return current
}
