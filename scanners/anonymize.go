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

// Redact replaces each detected value with a vault placeholder. Substitutions
// are computed as spans over the ORIGINAL content and applied in a single pass,
// so a value that happens to occur inside an already-inserted placeholder is
// never matched (which would corrupt the placeholder and break restoration).
// Overlapping spans are resolved leftmost-first, then longest-first.
func (a *Anonymize) Redact(ctx context.Context, content string) string {
	entities := a.detector.Detect(ctx, content)

	type span struct {
		start, end int
		typ, val   string
	}
	var spans []span
	for _, e := range entities {
		if e.Value == "" {
			continue
		}
		for from := 0; ; {
			i := strings.Index(content[from:], e.Value)
			if i < 0 {
				break
			}
			i += from
			spans = append(spans, span{i, i + len(e.Value), e.Type, e.Value})
			from = i + len(e.Value)
		}
	}
	sort.SliceStable(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})

	var b strings.Builder
	last := 0
	for _, s := range spans {
		if s.start < last {
			continue // overlaps a span we already took
		}
		b.WriteString(content[last:s.start])
		b.WriteString(a.vault.Placeholder(s.typ, s.val))
		last = s.end
	}
	b.WriteString(content[last:])
	return b.String()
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
