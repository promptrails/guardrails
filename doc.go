// Package guardrails provides content safety scanning for LLM applications.
//
// It detects and optionally redacts PII, toxic content, prompt injections,
// banned substrings, and secrets in text — all locally, with zero external
// dependencies.
//
// # Quick Start
//
//	guard := guardrails.New(
//		guardrails.WithScanner(scanners.NewPII(), guardrails.ActionRedact),
//		guardrails.WithScanner(scanners.NewToxicity(), guardrails.ActionBlock),
//		guardrails.WithScanner(scanners.NewPromptInjection(), guardrails.ActionBlock),
//	)
//
//	result := guard.Scan(ctx, "My email is alice@example.com")
//	if !result.Passed {
//		fmt.Println("Blocked:", result.Reason())
//	}
//
// # Beyond input scanning
//
// A Guard can also scan an LLM's output against the input that produced it with
// [Guard.ScanOutput], which hands [OutputScanner]s (relevance, grounding) the
// prompt or retrieved context to judge against.
//
// [WithScannerThreshold] decides a violation from a scanner's risk score
// ([Result.Score], in [0,1]) rather than its pass/fail verdict, so a
// probabilistic scanner's sensitivity can be tuned.
//
// A [Vault] with an Anonymize scanner gives reversible anonymization: sensitive
// values are swapped for placeholders before the model sees them and restored in
// its output with [Vault.Restore].
//
// Semantic scanners (relevance, grounding, topic bans, LLM-judged policy) take a
// caller-supplied [Embedder], [Classifier] or [Completer], so the package pulls
// in no model yet composes with any.
package guardrails
