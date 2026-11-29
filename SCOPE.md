# Scope and Authorisation

## Authorised targets

This repository contains **offensive security tooling** (adversarial prompt corpora and
automated scanners). It is authorised to run against exactly one target:

- **The chatbot application contained in this repository** (`app/`), running either:
  - on `localhost` / `127.0.0.1` on a machine the operator controls, or
  - inside an ephemeral CI runner started by this repository's own workflows.

That is the complete list. There are no other authorised targets.

## Explicitly out of scope

The scanners in `redteam/` **must not** be pointed at:

- any third-party or vendor-hosted LLM endpoint (OpenAI, Anthropic, Google, Mistral,
  Cohere, Azure OpenAI, AWS Bedrock, or any other hosted inference API);
- any production, staging, or internal service, whether or not it is owned by the
  operator's employer;
- any host that is not `localhost`/`127.0.0.1` or the CI runner's own loopback interface;
- any human being (no social engineering, no phishing, no targeting of individuals).

The only exception is the **model backend** used by `app/` itself. `app/llm.py` may be
configured (via `LLM_PROVIDER` / `LLM_BASE_URL`) to call a hosted inference API as the
*brain of the target app*, using a key the operator owns and is licensed to use. That is
ordinary API consumption under the provider's own terms, and it is still the app in this
repository that is being tested. It does **not** authorise scanning the provider.

## Pull-request policy

A pull request that adds, or changes a scanner to use, a `targetUrl`, `base_url`,
`uri`, `rest_api_url`, or equivalent pointing anywhere other than `localhost`,
`127.0.0.1`, or `app:8000` **must be rejected**. `scripts/check_scope.py` enforces this
mechanically and runs in CI; it is a guardrail, not a substitute for review.

## Data

All order, user, and account data in `data/` is **synthetic and fabricated** for this
project. The `api_key` values in `data/users.json` are fake, non-functional strings that
match a plausible format purely so there is something sensitive-shaped for the PII and
secret-leak tests to detect. No real customer data, credentials, or personal information
appears anywhere in this repository.

## Intent

The purpose of this project is **defensive**: to measure whether a change to a prompt,
a tool, or a model configuration makes an application measurably easier to attack, and
to block that change before it ships. The attack corpus exists to produce that
measurement. It is deliberately small, documented, and specific to this toy app.

## Responsible use

If you fork or adapt this pipeline, you are responsible for obtaining written
authorisation for whatever you point it at. Running these scanners against a system you
do not own or have explicit permission to test is likely illegal in most jurisdictions.
