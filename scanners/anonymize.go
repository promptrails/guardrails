package scanners

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/promptrails/guardrails"
)

// Anonymize replaces sensitive values with stable placeholders, recording the
// mapping in a [guardrails.Vault] so they can be restored in the LLM's output
// with [guardrails.Vault.Restore]. Unlike PII redaction, which is one-way, this
// is reversible — the model works on placeholders and the real values are put
// back afterwards.
//
// It implements both Scanner (reporting that sensitive data was found) and
// Redactor (performing the placeholder substitution), so it is used with
// [guardrails.ActionRedact].
type Anonymize struct {
	vault    *guardrails.Vault
	detector guardrails.Detector
}

// NewAnonymize creates an Anonymize scanner backed by vault. By default it finds
// sensitive values with the built-in PII detector; pass a different
// [guardrails.Detector] with WithDetector to use a stronger model.
func NewAnonymize(vault *guardrails.Vault, opts ...AnonymizeOption) *Anonymize {
	a := &Anonymize{vault: vault, detector: NewPIIDetector()}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

// AnonymizeOption configures an Anonymize scanner.
type AnonymizeOption func(*Anonymize)

// WithDetector sets the entity detector (default: the built-in PII detector).
func WithDetector(d guardrails.Detector) AnonymizeOption {
	return func(a *Anonymize) {
		if d != nil {
			a.detector = d
		}
	}
}

func (a *Anonymize) Type() guardrails.ScannerType { return "anonymize" }

func (a *Anonymize) Scan(ctx context.Context, content string) *guardrails.Result {
	entities := a.detector.Detect(ctx, content)
	if len(entities) == 0 {
		return &guardrails.Result{Passed: true, Scanner: a.Type()}
	}
	values := make([]string, 0, len(entities))
	for _, e := range entities {
		values = append(values, e.Value)
	}
	return &guardrails.Result{
		Passed:  false,
		Scanner: a.Type(),
		Message: fmt.Sprintf("anonymized %d sensitive value(s)", len(entities)),
		Matches: values,
		Score:   1.0,
	}
}

// Redact replaces each detected value with a vault placeholder. Longer values
// are replaced first so one value that contains another is not corrupted.
func (a *Anonymize) Redact(ctx context.Context, content string) string {
	entities := a.detector.Detect(ctx, content)
	sort.SliceStable(entities, func(i, j int) bool {
		return len(entities[i].Value) > len(entities[j].Value)
	})
	seen := map[string]bool{}
	for _, e := range entities {
		if e.Value == "" || seen[e.Value] {
			continue
		}
		seen[e.Value] = true
		placeholder := a.vault.Placeholder(e.Type, e.Value)
		content = strings.ReplaceAll(content, e.Value, placeholder)
	}
	return content
}

// piiDetector finds PII values (not just their presence) using the same regexes
// as the PII scanner, so Anonymize works out of the box.
type piiDetector struct {
	types []string
}

// NewPIIDetector returns a [guardrails.Detector] for the built-in PII types, or
// only the named ones (email, phone, ssn, credit_card, ip_address).
func NewPIIDetector(types ...string) guardrails.Detector {
	return &piiDetector{types: types}
}

func (d *piiDetector) Detect(_ context.Context, content string) []guardrails.Entity {
	patterns := (&PII{types: d.types}).activePatterns()
	var entities []guardrails.Entity
	for name, re := range patterns {
		for _, m := range re.FindAllString(content, -1) {
			entities = append(entities, guardrails.Entity{
				Type:  strings.ToUpper(name),
				Value: m,
			})
		}
	}
	return entities
}
