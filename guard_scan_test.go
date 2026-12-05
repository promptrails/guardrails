package guardrails

import (
	"context"
	"strings"
	"testing"
)

// scoreScanner is a stub that reports a fixed score and verdict.
type scoreScanner struct {
	passed bool
	score  float64
}

func (s scoreScanner) Type() ScannerType { return "score_stub" }
func (s scoreScanner) Scan(_ context.Context, _ string) *Result {
	return &Result{Passed: s.passed, Score: s.score}
}

func TestThresholdDecidesOnScore(t *testing.T) {
	// The scanner itself "passes" (Passed: true) but reports a 0.8 risk score;
	// a threshold of 0.5 must still fire the action.
	g := New(WithScannerThreshold(scoreScanner{passed: true, score: 0.8}, ActionBlock, 0.5))
	if r := g.Scan(context.Background(), "x"); r.Passed {
		t.Error("score 0.8 >= threshold 0.5 should block")
	}

	// Below the threshold: passes.
	g2 := New(WithScannerThreshold(scoreScanner{passed: true, score: 0.3}, ActionBlock, 0.5))
	if r := g2.Scan(context.Background(), "x"); !r.Passed {
		t.Error("score 0.3 < threshold 0.5 should pass")
	}
}

func TestThresholdUsesEffectiveScoreForPlainScanners(t *testing.T) {
	// A plain failing scanner (no score) counts as 1.0, so any threshold <= 1 fires.
	g := New(WithScannerThreshold(scoreScanner{passed: false, score: 0}, ActionBlock, 0.9))
	if r := g.Scan(context.Background(), "x"); r.Passed {
		t.Error("a failed plain scanner should exceed a 0.9 threshold")
	}
}

// inputAwareScanner is an OutputScanner that fails only when the output does not
// echo the input (a toy relevance check), proving ScanOutput passes the input.
type inputAwareScanner struct{ sawInput string }

func (s *inputAwareScanner) Type() ScannerType { return "input_aware" }
func (s *inputAwareScanner) Scan(_ context.Context, _ string) *Result {
	return &Result{Passed: true} // no-op without input
}
func (s *inputAwareScanner) ScanOutput(_ context.Context, input, output string) *Result {
	s.sawInput = input
	if input != "" && output != "" && !strings.Contains(output, input) {
		return &Result{Passed: false, Message: "output unrelated to input"}
	}
	return &Result{Passed: true}
}

func TestScanOutputPassesInputToOutputScanner(t *testing.T) {
	s := &inputAwareScanner{}
	g := New(WithScanner(s, ActionBlock))

	// Output echoes input -> passes, and the scanner saw the input.
	if r := g.ScanOutput(context.Background(), "weather", "the weather is fine"); !r.Passed {
		t.Error("related output should pass")
	}
	if s.sawInput != "weather" {
		t.Errorf("ScanOutput did not pass input, saw %q", s.sawInput)
	}

	// Unrelated output -> blocked.
	if r := g.ScanOutput(context.Background(), "weather", "stock prices rose"); r.Passed {
		t.Error("unrelated output should be blocked")
	}
}

func TestScanOutputFallsBackToScanForPlainScanners(t *testing.T) {
	// A plain scanner (not OutputScanner) still runs on the output in ScanOutput.
	g := New(WithScanner(scoreScanner{passed: false, score: 1}, ActionBlock))
	if r := g.ScanOutput(context.Background(), "in", "out"); r.Passed {
		t.Error("plain scanner should run on the output and block")
	}
}
