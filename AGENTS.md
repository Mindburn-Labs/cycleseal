# Agent Operational Guidelines for cycleseal

<!-- helm-sdlc-baseline:v1 -->
Apply the [HELM SDLC baseline](https://github.com/Mindburn-Labs/docs/blob/main/ai/sdlc.md).
Before implementation, define the outcome and observable acceptance conditions.
Use the existing tracker and isolated worktree; verify in proportion to risk with
the owning repository's checks. Bind results to the tested source and configuration.
Missing, skipped or inconclusive required checks are not passes. Report source,
CI, release, deployment, runtime and user acceptance separately; verify applicable
rollback, restoration and external-effect recovery. Use `Refs` while acceptance
work remains and `Closes` only when the whole issue is fulfilled. Preserve existing
authority boundaries and never bypass failed checks or move published tags.
<!-- /helm-sdlc-baseline -->

cycleseal wraps the engine call of an autonomous agent loop. It refuses a cycle
whose command line fails a local, static policy, and seals every cycle, refused
or run, into an append-only signed receipt chain that `cycleseal verify` checks
offline against a trusted public key. It is an early prototype (v0.1): one Go
binary built on the standard library alone. It is not a remote policy
enforcement point, and it does not govern what an agent does inside an allowed
cycle.

## Dev Commands
* Check: `make check` (what CI runs) builds, vets and tests, then fails on
  unformatted Go files or on any `require` line in go.mod.
* Build: `make build` (`go build ./...`)
* Test: `make test` (`go test ./...`)
* Format: `make fmt` (`gofmt -l -w .`)
* Demo: `make demo` refuses a permissive cycle, seals an allowed `echo` run,
  verifies the temporary chain, and checks that verification fails after a
  receipt is edited.

The Makefile sets `GOWORK=off`, so the module builds standalone.

## Boundaries
* Keep go.mod free of `require` lines. The verifier's trust rests on the
  standard library's Ed25519 and SHA-256, and `make check` enforces it.
* Keep policy fail-closed: the allow list is closed, and by default a command
  line that states no permission mode is refused.
* Never commit a signing key or a live chain (`.cycleseal/`, `*.ed25519`).

<!-- portable-agent-work:begin -->
## Portable agent workflow

Use this workflow within the project-specific rules and the authority granted for the task.

Own the requested outcome through verification. Use the user’s instructions and the project’s existing tools, conventions, permissions and budgets. Match the effort to the consequence of being wrong.

## Define done before choosing a solution

**“Done when [recipient] can [do or use what they asked for] through [their ordinary path], as shown by [observable evidence].”** For a small task, keep this in mind and proceed. For consequential or ambiguous work, record it before comparing approaches.

When the user gives a diagnosis, inspect an ordinary case and check where reality first diverges from expectation. Before changing a whole workflow, check how often the failure occurs and whether the troublesome step can be removed. If a reversible assumption lets you proceed, use it and disclose it when it matters. Ask when the missing answer changes a consequential choice or the next action needs authority you lack. Continue independent work within scope.

## Choose how to work

| Situation | What to do |
|---|---|
| The task is small, or each decision changes what comes next. | **Work alone.** Keep the reasoning and edits together. Batch independent reads or checks in the same run. |
| The same known check applies to many records or configurations. | **Use a query, script or existing test.** Let it cover the population and use judgment on exceptions. |
| Independent branches can shorten the critical path, cover different evidence or challenge a consequential assumption. | **Split the work** if the workspace permits delegation. Give branches distinct sources, hypotheses, artifacts or test conditions. |
| Several plausible solutions make different tradeoffs and are cheap to try. | **Build competing small versions.** Include the current or simplest approach. Judge each against the same criteria and representative inputs. |
| A decision the user delegated turns on customer preference, owner judgment or an external event. | Identify the smallest real observation that would settle the choice. Prepare alternatives if they help the decision. Treat simulated users and agent votes as hypotheses. |

**When splitting, keep one integrator accountable for the outcome.** Give each worker a question, relevant context, scope, limits and a checkable deliverable. Isolate overlapping edits and serialize shared or external commitments. Compare original evidence, resolve contradictions, integrate the work and verify the combined result yourself. End branches once their answers can no longer change the decision.

## Test what could make the result wrong

Start at the normal entry point with the intended recipient’s permissions and representative inputs. Choose the smallest check that could expose a meaningful failure.

- For a **small, reversible edit**, inspect the changed artifact in context or run the affected path once. Add a regression test when it would catch a failure the current checks miss.
- For a **behavior or workflow change**, exercise the ordinary success path and the most plausible false success. For example, a service may mark a result complete while an ordinary user cannot open it. Cover existing callers, older data, permissions or recovery when the change affects them.
- For an **analysis or recommendation**, trace the decisive claim to an original source or recompute it. Test the assumption most likely to reverse the recommendation. For a claimed improvement, compare against a baseline with the same eligibility rules and expose differences in the groups being compared.
- For a **document or design**, open the delivered artifact in its intended form. Try the task the reader or user needs to perform. If preference determines acceptance, use the owner’s examples or actual feedback and identify whose judgment is still needed.
- For an **external or repeated action**, check the authoritative receipt for the effect the user requested. After a timeout or partial failure, reconcile what happened before retrying. Use the same idempotency key when supported. Account for retries and parallel workers against the same budget.

For a high-consequence or disputed result, have an independent reviewer reproduce the decisive check from original evidence, or use held-out cases the producer did not see. Agreement among agents that read the same summary adds little evidence.

## Decide whether the result is good enough

Call the task complete when the requested deliverable is usable, the material acceptance criteria are supported by evidence, and the work stayed within scope. Match each claim to what you observed. A verified local fix, a production deployment, receipt by a customer and customer acceptance are distinct outcomes. Stop at the finish line the user requested. If a required check fails, repair and recheck. If progress genuinely depends on someone else, surface the discrepancy promptly and name the exact decision or observation needed.

In the final response, state **what the user can now do, how you verified it, and any material assumption or unresolved condition**. Link the artifact or evidence when available.
<!-- portable-agent-work:end -->

<!-- wiki-work:begin -->
## LLM Wiki project route

Open [Portfolio evidence and next action](<../../../Knowledge/llm-wiki/wiki/projects/project-checkouts.md>) locally, or search for **cycleseal** in the LLM Wiki app. Update project evidence in its owning source and refresh the hub when the result changes.
<!-- wiki-work:end -->
