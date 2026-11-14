# TrustWall Supervised Agent Architecture

## Roles

- **Network Agent** is the field telemetry component. It uses the existing Suricata EVE Runner to read EVE JSON, maintain a checkpoint, batch events, and submit them to the FastAPI backend.
- **AI Commander** coordinates a bounded investigation after an authorized security user selects an alert. It correlates nearby events from the same source type and endpoint context, requests an evidence summary from the configured local Ollama model, and returns a review plan.
- **Human analyst** reviews the evidence and decides whether any operational response is appropriate.

## Supervised investigation stages

1. Receive the selected alert and its sensor metadata.
2. Retrieve a limited set of related events from the same source type and a 15-minute window.
3. Produce a triage summary using the configured AI model.
4. If the model is unavailable or its response cannot be used, return evidence-only fallback triage.
5. Record a minimal audit entry without raw IP addresses, prompts, tokens, or credentials.
6. Mark the mission as awaiting human review.

## Safety boundary

The current implementation is a supervised, read-only orchestration workflow. The AI model does not call arbitrary tools and cannot execute shell commands, change firewall rules, block IP addresses, or modify network configuration. Every operational response remains a human decision.

The mission timeline represents deterministic backend checks and model-assisted triage. It must not be described as a fully autonomous or self-directed agent.

## Validation

The integration test covers the supervised response, fallback behavior, audit record, and read-only guarantees. The backend suite, frontend lint, and production build should be run before deployment.

## Evidence validation refinements

- Related-event correlation is restricted to the same source_type, the same sensor_id, a 15-minute receive-time window, and matching source/destination endpoint context.
- Model-generated sentences that contain unsupported security verdicts or action recommendations are removed. If no usable factual content remains, the backend returns evidence-only fallback triage.
- Very short model summaries receive deterministic context fields: event type and the count of related events from the same sensor.
- The Ollama model receives a bounded prompt and token budget. It has no tool execution interface in this workflow.
