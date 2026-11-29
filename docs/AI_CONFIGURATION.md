# AI Investigation Configuration & Safety Boundaries

CloudSentinel's AI subsystem (`backend/app/engines/ai/`) assists security analysts in summarizing findings, explaining exposure paths, and correlating timelines—without replacing deterministic detection engines or compromising cloud secrets.

---

## 1. Supported Providers

Configure globally via environment variables or per-organization in **Settings** (`PATCH /api/v1/settings`):

| Provider | Configuration | Behavior |
| :--- | :--- | :--- |
| `deterministic` (Default) | No external keys needed | Generates evidence-grounded analysis directly from DB findings, assets, relationships, threat intel, and events. |
| `openai` | `AI_API_KEY`, `AI_MODEL` (e.g. `gpt-4o-mini`), optional `AI_BASE_URL` | Sends scrubbed, fenced context to OpenAI-compatible Chat Completions API (`/chat/completions`). |
| `anthropic` | `AI_API_KEY`, `AI_MODEL` | Sends scrubbed, fenced context to Anthropic Messages API (`/messages`). |
| `ollama` | `AI_BASE_URL` (e.g. `http://localhost:11434`), `AI_MODEL` | Sends scrubbed, fenced context to self-hosted Ollama (`/api/chat`) so zero data leaves your network. |

If any external provider is unconfigured, times out, returns invalid JSON, or fails validation, `AIInvestigationEngine` automatically falls back to the deterministic engine and persists `fallback_used=true`.

---

## 2. Security, Privacy & Epistemic Grounding Guarantees

1. **Pre-Inference Secret Redaction (`sanitizer.py`)**:
   `sanitize_context_payload()` recursively scrubs keys matching credential patterns (`password`, `secret`, `token`, `private_key`, `access_key`, `api_key`) and AWS/PEM/Bearer tokens inside strings before building prompts.
2. **Untrusted Data Fencing & Anti-Injection (`build_fenced_prompt_context()`)**:
   Cloud resource names, tags, CloudTrail parameters, and event metadata are treated strictly as untrusted input, stripped of common prompt-injection phrases (`ignore previous instructions`, `system prompt`, `mark as confirmed`, etc.), and enclosed within `<untrusted_cloud_data>...</untrusted_cloud_data>` fences.
3. **Strict Epistemic Grounding (`grounding.py`)**:
   `validate_and_ground_ai_output()` separates outputs into three distinct categories:
   - **`confirmed_observations`**: Retained **only** if `evidence_id` matches a verified database UUID collected in `_gather_context()`. Unverified LLM claims claiming to be "confirmed" are automatically downgraded to `suspected_threats` or `ai_hypotheses`.
   - **`suspected_threats`**: Correlated anomalies and suspicious patterns pending analyst confirmation.
   - **`ai_hypotheses`**: Analyst-assistive reasoning explicitly marked as unconfirmed hypotheses.
4. **Read-Only Scope**:
   `AIInvestigationEngine` has zero access to remediation execution or write credentials and cannot alter finding/incident status.
5. **Full Auditability**:
   Every investigation stores `asked_by_id`, `provider`, `model`, `fallback_used`, `context_hash` (SHA-256), `citations`, and an `audit_logs` entry (`ai_investigation.executed`).
