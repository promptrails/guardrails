# Advanced

Beyond scanning a single input string, GuardRails can scan outputs against their
input, decide on risk scores, reversibly anonymize, and run model-backed
semantic checks.

## Output guards

`Guard.Scan(ctx, content)` is an **input** guard. `Guard.ScanOutput(ctx, input,
output)` is an **output** guard: scanners that implement `OutputScanner` receive
the `input` (the prompt, or the retrieved context for RAG) so they can judge the
output against it. Plain scanners run on the output alone.

```go
out := guardrails.New(
    guardrails.WithScanner(scanners.NewRelevance(embedder, 0.4), guardrails.ActionBlock),
    guardrails.WithScanner(scanners.NewPII(), guardrails.ActionRedact), // plain: runs on output
)
res := out.ScanOutput(ctx, userQuestion, modelAnswer)
```

Write your own with:

```go
type OutputScanner interface {
    Scanner
    ScanOutput(ctx context.Context, input, output string) *guardrails.Result
}
```

## Risk scores & thresholds

Every `Result` has a `Score float64` in `[0,1]` (0 = safe, 1 = certain
violation). Probabilistic scanners set it; heuristic ones may leave it zero, in
which case a failure counts as `1.0`.

`WithScannerThreshold(scanner, action, threshold)` fires the action when the
score is at least `threshold`, instead of using the scanner's own pass/fail
verdict — so you can tune sensitivity per scanner:

```go
guardrails.WithScannerThreshold(scanners.NewRelevance(embedder, 0.4), guardrails.ActionBlock, 0.7)
```

`Result.Err` records a scanner that could not run (e.g. a failed embedder call).
Semantic scanners **fail open** — they pass and set `Err` — so a transient model
outage does not block traffic; inspect `Err` if you prefer to fail closed.

## Reversible anonymization

A `Vault` maps placeholders to the original values they replaced, so a value
redacted out of the input can be restored in the output.

```go
vault := guardrails.NewVault()
in := guardrails.New(guardrails.WithScanner(scanners.NewAnonymize(vault), guardrails.ActionRedact))

clean := in.Scan(ctx, userInput)   // "contact [EMAIL_1]"; vault now holds [EMAIL_1] -> the address
answer := callLLM(clean.Content)   // the model works on the placeholder
final := vault.Restore(answer)     // real value restored in the reply
```

- The same value always maps to the same placeholder within a vault (consistent
  substitution, correct restore).
- Create one vault per request.
- By default entities come from the built-in PII detector. Plug a stronger one
  (for example [piimask](https://github.com/promptrails/piimask)) by implementing
  `guardrails.Detector` and passing `scanners.WithDetector(d)`.

## Semantic scanners (bring your own model)

These take a caller-supplied model interface, so GuardRails adds no dependency.

| Scanner | Needs | Checks |
|---------|-------|--------|
| `NewRelevance(embedder, minSim)` | `Embedder` | output is on-topic for the input |
| `NewGrounding(embedder, minSupport)` | `Embedder` | every output sentence is supported by the context |
| `NewBanTopics(classifier, maxScore, topics...)` | `Classifier` | content is not about a banned topic |
| `NewLLMScanner(completer, policy)` / `NewLLMPromptInjection(completer)` | `Completer` | an LLM judges the content against a policy |

```go
type Embedder interface {
    Embed(ctx context.Context, texts []string) ([][]float32, error)
}
type Classifier interface {
    Classify(ctx context.Context, text string, labels []string) (map[string]float64, error)
}
type Completer interface {
    Complete(ctx context.Context, prompt string) (string, error)
}
```

`Relevance` and `Grounding` are `OutputScanner`s (use `ScanOutput`); `BanTopics`
works on either input or output; `LLMScanner` judges whatever string it is given.
