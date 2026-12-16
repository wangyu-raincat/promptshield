# PromptShield — Local-First LLM Privacy & PII Redaction

![PromptShield demo: paste a contract, PII is redacted locally, the reply is restored](docs/demo.gif)

PromptShield intercepts sensitive data (names, emails, phones, SSN/IDs, credit cards, API keys, monetary amounts, and organizations) before it leaves your machine, replaces it with reversible placeholders (`[PERSON_1]`, `[EMAIL_1]`, `[AMOUNT_1]`), and restores the original values seamlessly in both JSON and SSE-streamed LLM responses.

## Project Structure

- `core/` — Offline reversible PII detection (`RegexHeuristicDetector` + extensible `BaseDetector` / `PresidioDetector` interface), overlap resolution, and thread-safe bidirectional `MappingVault`.
- `proxy/` — OpenAI-compatible FastAPI proxy (`/v1/chat/completions`) with `--mock` offline demo mode, split-chunk `SSEBufferStateMachine`, and a built-in HTML Playground at `/`.
- `extension/` — Chrome Manifest V3 extension targeting `chatgpt.com` and `claude.ai` for paste/submit redaction and DOM response restoration.
- `tests/` — `pytest` unit and integration tests.

## Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the Tests
```bash
pytest -v
```

### 3. Start the Local Proxy & Playground (Offline Mock Mode)
```bash
python -m proxy.main --mock --port 8000
```
Open **http://127.0.0.1:8000** in your browser to test sample contracts, inspect the redacted outbound payload, view the bidirectional vault, and stream restored responses.

### 4. Forward to a Real OpenAI-Compatible Upstream (Optional)
```bash
export OPENAI_API_KEY="sk-..."
python -m proxy.main --no-mock --upstream https://api.openai.com/v1 --port 8000
```

### 5. Load the Chrome Extension (MV3)
1. Open `chrome://extensions` in Chrome and enable **Developer mode**.
2. Click **Load unpacked** and select the `extension/` folder.
3. Visit `chatgpt.com` or `claude.ai` — pasted/typed PII is redacted locally (or via `http://127.0.0.1:8000` when **Local Proxy** mode is selected in the popup) and restored in replies.
