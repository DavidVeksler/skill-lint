# skill-lint

[![ci](https://github.com/DavidVeksler/skill-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/DavidVeksler/skill-lint/actions/workflows/ci.yml)

A CI linter for AI agent skills. Zero dependencies, one file, runs anywhere Python 3.9+ runs.

At a regulated lender I built a governance gate for an agent-skill marketplace. The auditor produced a report, not a verdict, and a human merged every skill. Half of that auditor was LLM judgment that needed our context. The other half was deterministic checks that every team shipping agent skills needs and keeps rebuilding badly. This is that half, extracted. Run it in CI. It will not merge anything for you. That part stays human, and that is the point.

Full write-up of the production system this came from: [Founding an AI Delivery Function at a Regulated Commercial Lender](https://davidveksler.com/david/ai-strategy.html?ref=skill-lint).

## Install / run

```bash
# no install needed: it is one stdlib-only file
curl -O https://raw.githubusercontent.com/DavidVeksler/skill-lint/main/skill_lint.py
python3 skill_lint.py path/to/skills/

# or as a package
pip install git+https://github.com/DavidVeksler/skill-lint
skill-lint .claude/skills/ --fail-on warning
```

## What it checks

| Code | Severity | Check |
|---|---|---|
| SL001 | error | Secrets in skill content: AWS keys, `sk-` keys, GitHub/Slack tokens, private-key blocks, JWTs, credential-shaped assignments |
| SL002 | warning | PII patterns: SSN/EIN-formatted numbers, emails, phone numbers. Skills should reference PII, never embed it |
| SL010-014 | error/warning | Frontmatter contract: block present, `name` + `description` present, kebab-case, name matches directory, description length sane (routers select on descriptions) |
| SL020-021 | warning | Connectors declared = connectors used. The connector credential is the real access boundary; undeclared use is how confused-deputy problems start |
| SL030 | error | Explicit autonomous external send ("automatically email the customer"). Hard-reject category |
| SL031 | warning | Outbound action with no human checkpoint anywhere in the skill |
| SL040 | warning | Status-language inflation: "in production", "battle-tested", "deployed" with no referenced verification (tests, evals, telemetry). Drafted is not prototyped is not built |
| SL050 | warning | Near-duplicate skills across the catalog (shingled Jaccard on name + description) |

## Example report

```
tests/fixtures/leaky-skill/SKILL.md
  8: [ERROR SL001] possible AWS access key id in skill content
  9: [ERROR SL001] credential-shaped assignment (key/secret/token = literal)
  10: [WARNING SL002] SSN-formatted number in skill content; skills should reference PII, never embed it

skill-lint v0.1.0: 10 file(s) scanned, 4 error(s), 6 warning(s).
This is a report, not a verdict. A human merges.
```

## CI

```yaml
# .github/workflows/skill-lint.yml
- uses: actions/checkout@v4
- uses: DavidVeksler/skill-lint@main
  with:
    paths: .claude/skills/
    fail-on: error
```

Or skip the action and run the file directly: `python3 skill_lint.py .claude/skills/ --fail-on error`. `--json` emits machine-readable output for dashboards.

## What the production version adds (and this tool deliberately does not)

The deterministic layer you are holding catches the mechanical failures. The production auditor adds an LLM judgment pass that routes domain flags to named human reviewers: credit-adjacent language to compliance, financial calculations to the AI team, system-of-record writes to the platform owner, NPI to counsel. That pass needs your org chart and your risk appetite; no generic tool should pretend to have them. Build it on top; the report format here gives you the seam.

## Why the status-language check exists

Status inflation is how an AI program loses credibility with risk and audit. A skill that claims "battle-tested in production" with no referenced tests, evals, or telemetry is not lying yet, but it is upstream of the lie. Lint for it the way you lint for secrets.

## License

MIT. This is a sanitized personal reference implementation; check patterns are generic and contain no client rules or data.
