# How the score works

The score runs from 0 to 100 and comes with a grade from A to F. It is simple, deterministic and
documented here in full. **It is a motivator, not a certification.**

## Formula

```
start at 100

for each unique (rule_id, path) QUANTUM_VULNERABLE finding        (confidence high/medium only)
    CRITICAL −15, HIGH −8, MEDIUM −4, LOW −1
    the 2nd and later file for the same rule costs half

NOT_AGILE findings:           −2 each, capped at −10 in total
CLASSICAL_WEAK (--hygiene):   −3 each, capped at −15 in total
PQ_READY findings:            +3 each, capped at +15 (the score cannot exceed 100)

floor at 0
grade: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F < 40
```

Notes:

- "Unique (rule_id, path)": ten RSA calls in one file count once, at the highest severity seen.
- Low-confidence findings (for example matches inside comments) never count, and are hidden
  unless you pass `--all`.
- Findings under `test/`, `tests/`, `spec/`, `__tests__/`, `*_test.go`, `*.test.ts` and similar
  are one severity level lower, so they cost less.
- Committed private keys (`SL-SECRET-001`) are reported prominently but do not change the score
  directly. The key's algorithm finding (`SL-KEY-001`) does.
- Suppressed findings (inline `shorline: ignore` comments or a baseline) don't count.

## Worked example

| Finding | Severity | Cost |
|---|---|---|
| `SL-PY-RSA-001` in `src/auth/keys.py` | HIGH | −8 |
| `SL-PY-RSA-001` in `src/auth/legacy.py` (2nd file, same rule) | HIGH | −4 |
| `SL-CFG-NGINX-001` in `deploy/nginx.conf` | HIGH | −8 |
| `SL-JWT-001` in `src/api/tokens.ts` | MEDIUM | −4 |
| `SL-DEP-001` in `requirements.txt` | LOW | −1 |
| `SL-AGILE-001` (one literal in 4 files) | LOW, not-agile | −2 |
| `SL-GO-MOD-001` (Go ≥ 1.24 defaults) | pq-ready | +3 |

100 − 8 − 4 − 8 − 4 − 1 − 2 + 3 = **76, grade B**. The test
`tests/test_scoring.py::test_worked_example_from_docs` checks this example.
