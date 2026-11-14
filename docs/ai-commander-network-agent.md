# TrustWall Network Agent and AI Commander

## Scope

This release adds an evidence-led investigation coordinator to the existing TrustWall pipeline. It does not introduce an autonomous response system.

## Components

### Network Agent

The Network Agent role is currently fulfilled by the existing Suricata EVE Runner service:

- Reads Suricata EVE JSON incrementally.
- Uses a persistent checkpoint to avoid reprocessing already-sent records.
- Normalizes and batches events.
- Sends batches to the TrustWall API using the configured ingestion bearer token.
- Retries transient delivery failures.

The service remains named `trustwall-suricata-runner.service` for compatibility. The dashboard labels it as the Network Agent. It is not a second Suricata process.

### AI Commander

AI Commander is a FastAPI orchestration layer backed by the configured local Ollama model:

- Checks Network Agent, Suricata, checkpoint, and model availability.
- Receives an analyst-selected alert.
- Retrieves up to three related events from the same source type and sensor within a 15-minute window, with matching source/destination endpoint context.
- Sends a compact evidence package to Qwen.
- Validates the model summary, then adds deterministic observations and passive verification checks from the recorded evidence.
- Uses an evidence-only fallback if the model times out or returns invalid output.

## Dashboard

Open **AI Commander** from the security workspace. The page displays:

- Network Agent and Suricata service states.
- Checkpoint state.
- Qwen model availability.
- Live event, alert, and sensor counts for the last 24 hours.
- Alert selection and investigation results.

## Safety boundary

This implementation is read-only. AI Commander cannot:

- Run shell commands.
- Execute arbitrary tools.
- Block an IP address.
- Change firewall or Suricata rules.
- Modify network events.

It provides a triage priority suggestion, observations, and passive verification steps. An authorized human analyst remains responsible for operational decisions.

## Current limitations

- Network Agent status is inferred from the existing systemd collector, Suricata service, checkpoint, and latest received event. It is not yet a separate endpoint-installed agent with its own cryptographic identity or remote command channel.
- AI Commander currently investigates one selected alert per request. Continuous autonomous monitoring, multi-agent delegation, persistent investigation memory, and response playbooks are not included.
- Model availability means the configured model is present and the Ollama tags endpoint responds. It does not guarantee that an inference will finish within the configured timeout.
