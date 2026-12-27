# AWS Guardrail Agent

A [LangGraph](https://github.com/langchain-ai/langgraph) agent that reads the
[AWS What's New RSS feed](https://aws.amazon.com/about-aws/whats-new/recent/feed/) every day, finds
new AWS services, new resource types and security-relevant feature launches, and writes guardrails
for each affected resource. Every control maps to **NIST SP 800-53 Rev. 5**.

Generated guardrails go in [`guardrails/`](guardrails/README.md), one folder per service:

```
guardrails/
  README.md                       index of all services
  <service>/                      e.g. amazon-s3
    README.md                     index of the service's resources
    <resource-type>/              e.g. aws-s3-bucket
      README.md                   controls, NIST mapping, rationale, sources
      scp.json                    preventive: Service Control Policy (Deny statements)
      proactive.guard             proactive: CloudFormation Guard 2.x rules
      config-rules.yaml           detective: CloudFormation template of AWS Config rules
      guardrail.json              machine-readable source of the above
```

## What the guardrails cover

The agent asks for **comprehensive** coverage of every applicable security and operational best
practice for the resource. It draws on the service's security docs, the Well-Architected Security
Pillar, Security Hub standards (FSBP, CIS, NIST 800-53), AWS Config managed rules and AWS
Prescriptive Guidance. That usually means 10 to 25 controls across these categories: encryption,
key management, secrets, retention, versioning, private connectivity, network segmentation,
internet exposure, public access, org boundaries, IAM, authentication, resource policies, logging,
threat detection, patching, hardening, backups, deletion protection, tagging, data residency and
service-specific risks.

Each guardrail set must meet a **minimum baseline**. Every category below needs a control, or an
explicit `not_applicable` with a reason:

| Baseline category | Key NIST 800-53 controls |
|---|---|
| Encryption at rest with a **customer managed KMS key** (whenever the resource supports one) | SC-28, SC-28(1), SC-12, SC-13 |
| Encryption in transit (TLS 1.2+) | SC-8, SC-8(1) |
| Private connectivity (PrivateLink / VPC endpoints, VPC placement) | SC-7, SC-7(4), AC-17, AC-4 |
| No internet access | SC-7, SC-7(5), AC-4 |
| Block public access / sharing outside the org | AC-3, AC-6, AC-21 |
| Least-privilege IAM | AC-2, AC-3, AC-6, IA-2, IA-5 |
| Logging and monitoring | AU-2, AU-3, AU-6, AU-12, SI-4 |

## How it works

```mermaid
graph TD
  A[fetch_feed] --> B[select_new]
  B -->|fan-out per item| C[triage_item]
  B -->|nothing new| H[finalize]
  C --> D[plan_tasks]
  D -->|fan-out per resource| E
  D -->|none| G[write_outputs]
  subgraph E[guardrail_worker subgraph]
    E1[research<br/>web search + fetch on AWS docs] --> E2[generate<br/>structured output]
    E2 --> E3[check<br/>deterministic validation]
    E3 -->|issues, attempts left| E2
    E3 -->|valid| E4[accept]
    E3 -->|out of attempts| E5[reject]
  end
  E --> G --> H
```

1. **fetch_feed / select_new**: parses the RSS feed and drops items already recorded in
   `state/processed_items.json` or older than the lookback window.
2. **triage_item** (parallel): Claude classifies each announcement. Region expansions, pricing
   changes and instance types are skipped. New services, new resource types and security-relevant
   features continue, with their CloudFormation resource types.
3. **plan_tasks**: dedupes into one task per `(service, resource type)`.
4. **guardrail_worker** (parallel subgraph):
   - **research**: Claude uses web search and web fetch, limited to `aws.amazon.com`,
     `docs.aws.amazon.com` and `repost.aws`. It collects IAM condition keys, CloudFormation
     properties, PrivateLink support, Config rules and so on. Brand-new services postdate the
     model's training data, so this step matters.
   - **generate**: Claude returns a `GuardrailSet` as validated structured output.
   - **check**: deterministic validation. It checks baseline coverage, that CMK encryption is
     enforced when supported, that the set goes beyond the baseline, NIST id format, SCP JSON
     validity (Deny-only, Sids, no `Principal`, 5,120-character limit), Config rule shape, and that
     the Guard rules target the right resource type. Any issues go back to the model, up to
     `max_attempts` tries.
5. **write_outputs / finalize**: writes the files, rebuilds the indexes and records processed
   items. Failed items are left unrecorded, so the next run retries them. If a resource already has
   guardrails, the existing set is passed in and updated, keeping control ids stable.

## Setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt pytest
export ANTHROPIC_API_KEY=...        # see .env.example for optional settings
```

## Usage

```bash
python -m guardrail_agent --dry-run            # triage and plan only, writes nothing
python -m guardrail_agent                      # full run on the live feed
python -m guardrail_agent --max-items 5 --lookback-days 7
python -m guardrail_agent --feed ./some-feed.xml --reprocess --no-research
```

The run prints a JSON summary. It exits 1 if any item failed; successful guardrails are still
written.

| Env var | Default | Meaning |
|---|---|---|
| `ANTHROPIC_API_KEY` | (local runs only) | Claude API key; the GitHub workflow signs in without one |
| `GUARDRAIL_AGENT_MODEL` | `claude-sonnet-5-6` | Claude model |
| `GUARDRAIL_AGENT_MAX_ITEMS` | `25` | Max feed items per run |
| `GUARDRAIL_AGENT_LOOKBACK_DAYS` | `2` | Ignore older items (`0` = no limit) |
| `GUARDRAIL_AGENT_MAX_ATTEMPTS` | `3` | Generate/validate attempts per resource |
| `GUARDRAIL_AGENT_WEB_RESEARCH` | `true` | Ground generation in live AWS docs |
| `GUARDRAIL_AGENT_MAX_CONCURRENCY` | `4` | Parallel graph branches |
| `AWS_WHATS_NEW_FEED_URL` | AWS feed | Override the feed |

Model calls use adaptive thinking (low effort for triage, high for generation), streaming, prompt
caching on the system prompts, and server-side refusal fallbacks (`fallbacks: "default"`).

## Daily automation

`.github/workflows/daily-guardrails.yml` runs at 07:00 UTC. It runs the tests, runs the agent, and
opens a pull request on `guardrails/daily` with the new guardrails and updated state, so a person
reviews every guardrail before it merges. The workflow signs in to the Claude API with
[workload identity federation](https://platform.claude.com/docs/en/manage-claude/wif-providers/github-actions),
so no API key secret is needed. Allow Actions to create pull requests (Settings → Actions → General).

## Tests

```bash
python -m pytest -q
```

The tests use a stub LLM to cover feed parsing, the validator, the fan-out graph, the
validate-and-retry loop, file output, state tracking and dry runs.

> Generated guardrails are a starting point. Review them, and test SCPs in a sandbox OU before
> attaching them to production accounts.
