package guardrails

import "context"

// Action defines what to do when a scanner detects a violation.
type Action string

const (
	// ActionBlock stops processing and returns an error.
	ActionBlock Action = "block"

	// ActionRedact sanitizes the content and continues.
	ActionRedact Action = "redact"

	// ActionLog records the violation but continues unchanged.
	ActionLog Action = "log"
)

// ScannerType identifies a scanner.
type ScannerType string

const (
	ScannerPII             ScannerType = "pii"
	ScannerToxicity        ScannerType = "toxicity"
	ScannerBanSubstrings   ScannerType = "ban_substrings"
	ScannerPromptInjection ScannerType = "prompt_injection"
	ScannerSecrets         ScannerType = "secrets"
)

// Scanner checks content for violations.
type Scanner interface {
	// Scan checks the content and returns a result.
	Scan(ctx context.Context, content string) *Result

	// Type returns the scanner type identifier.
	Type() ScannerType
}

// OutputScanner is a scanner that judges an LLM's output against the input (or
// retrieved context) that produced it — for relevance, grounding, and similar
// checks that a single string cannot express. A [Guard] calls ScanOutput for
// scanners that implement it when run via [Guard.ScanOutput]; otherwise it falls
// back to the plain Scan on the output alone.
type OutputScanner interface {
	Scanner

	// ScanOutput checks output in the light of the input that produced it.
	ScanOutput(ctx context.Context, input, output string) *Result
}

// Redactor can sanitize content by replacing detected violations.
type Redactor interface {
	// Redact returns the content with violations replaced.
	Redact(ctx context.Context, content string) string
}

// Entity is a sensitive span found in content by a [Detector].
type Entity struct {
	// Type labels the entity, e.g. "EMAIL" or "PERSON". It is used to build the
	// placeholder when anonymizing.
	Type string

	// Value is the exact substring detected.
	Value string
}

// Detector finds sensitive entities to anonymize. The built-in PII detector is
// the default; plug a stronger model (for example piimask) by implementing this.
type Detector interface {
	Detect(ctx context.Context, content string) []Entity
}

// Embedder turns texts into vectors, for similarity-based scanners (relevance,
// grounding). It is brought by the caller so GuardRails stays dependency-free;
// langrails or any embedding client can satisfy it.
type Embedder interface {
	Embed(ctx context.Context, texts []string) ([][]float32, error)
}

// Classifier scores text against candidate labels in [0,1] (zero-shot), for
// topic bans and similar semantic checks. Brought by the caller.
type Classifier interface {
	Classify(ctx context.Context, text string, labels []string) (map[string]float64, error)
}

// Completer runs a single prompt through an LLM and returns its completion, for
// LLM-judged scanners. Brought by the caller (for example langrails).
type Completer interface {
	Complete(ctx context.Context, prompt string) (string, error)
}

// Result represents the outcome of a single scan.
type Result struct {
	// Passed is true if no violation was detected.
	Passed bool

	// Scanner is the type of scanner that produced this result.
	Scanner ScannerType

	// Message describes the violation. Empty if Passed is true.
	Message string

	// Matches contains the specific strings that triggered the scanner.
	Matches []string

	// Score is the scanner's confidence that the content is a violation, in
	// [0,1] (0 = safe, 1 = certain). Probabilistic scanners set it so a [Guard]
	// configured with a threshold can decide on it; heuristic scanners may leave
	// it zero, in which case a failure counts as 1.0 for thresholding.
	Score float64

	// Err records a scanner that could not run (e.g. an embedder call failed),
	// as opposed to one that ran and found no violation. It is advisory: the
	// scanner still returns a Result (failing closed or open per its policy).
	Err error
}

// effectiveScore is the score a Guard thresholds on: the explicit Score when
// set, otherwise 1.0 for a failure and 0.0 for a pass. This lets a threshold
// work uniformly over probabilistic and plain pass/fail scanners.
func (r *Result) effectiveScore() float64 {
	if r.Score > 0 {
		return r.Score
	}
	if !r.Passed {
		return 1.0
	}
	return 0.0
}
