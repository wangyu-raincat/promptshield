(() => {
  const DEFAULT_PROXY_URL = "http://127.0.0.1:8000";
  const PLACEHOLDER_RE = /\[([A-Z][A-Z0-9_]*_\d+)\]/g;

  const state = {
    enabled: true,
    mode: "local", // "local" | "proxy"
    proxyUrl: DEFAULT_PROXY_URL,
    entityToPlaceholder: new Map(),
    placeholderToEntity: new Map(),
    counters: new Map(),
  };

  // Load persisted settings from chrome.storage.local
  if (typeof chrome !== "undefined" && chrome.storage?.local) {
    chrome.storage.local.get(
      { enabled: true, mode: "local", proxyUrl: DEFAULT_PROXY_URL },
      (cfg) => {
        state.enabled = cfg.enabled;
        state.mode = cfg.mode;
        state.proxyUrl = cfg.proxyUrl;
        updateBadge();
      }
    );
  }

  function getOrCreatePlaceholder(type, original) {
    const key = `${type}::${original}`;
    if (state.entityToPlaceholder.has(key)) {
      return state.entityToPlaceholder.get(key);
    }
    const next = (state.counters.get(type) || 0) + 1;
    state.counters.set(type, next);
    const placeholder = `[${type}_${next}]`;
    state.entityToPlaceholder.set(key, placeholder);
    state.placeholderToEntity.set(placeholder, original);
    syncStats();
    return placeholder;
  }

  function luhnCheck(digits) {
    if (!/^\d{13,19}$/.test(digits)) return false;
    let sum = 0;
    for (let i = 0; i < digits.length; i++) {
      let n = parseInt(digits[digits.length - 1 - i], 10);
      if (i % 2 === 1) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
    }
    return sum % 10 === 0;
  }

  function detectLocal(text) {
    const matches = [];
    const addMatches = (regex, type, priority, validator = null) => {
      for (const m of text.matchAll(regex)) {
        const val = m[1] !== undefined ? m[1] : m[0];
        const start = m[1] !== undefined ? m.index + m[0].indexOf(m[1]) : m.index;
        const end = start + val.length;
        if (!validator || validator(val)) {
          matches.push({ start, end, type, text: val, priority });
        }
      }
    };

    addMatches(/\b(?:sk-proj-|sk-ant-|ghp_|AKIA)[A-Za-z0-9_-]{12,}\b/g, "API_KEY", 1);
    addMatches(/\bsk-[A-Za-z0-9]{20,}\b/g, "API_KEY", 1);
    addMatches(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "EMAIL", 2);
    addMatches(/(?<!\d)(?:\d{4}[-\s]?){3}\d{1,7}(?!\d)/g, "CREDIT_CARD", 3, (v) =>
      luhnCheck(v.replace(/[-\s]/g, ""))
    );
    addMatches(/\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g, "SSN", 4);
    addMatches(
      /(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)/g,
      "PHONE",
      5
    );
    addMatches(
      /(?:[$€£¥]\s?\d+(?:,\d{3})*(?:\.\d{1,2})?|\b\d+(?:,\d{3})*(?:\.\d{1,2})?\s?(?:USD|EUR|GBP|CNY|RMB)\b)/g,
      "AMOUNT",
      6
    );
    addMatches(
      /\b(?:Mr\.?|Mrs\.?|Ms\.?|Dr\.?|Prof\.?)\s+([A-Z][a-z]{1,20}(?:\s+[A-Z]\.?)?\s+[A-Z][a-z]{1,20})\b/g,
      "PERSON",
      7
    );

    matches.sort(
      (a, b) => a.priority - b.priority || b.end - b.start - (a.end - a.start) || a.start - b.start
    );

    const accepted = [];
    for (const cand of matches) {
      const overlaps = accepted.some(
        (ex) => !(cand.end <= ex.start || cand.start >= ex.end)
      );
      if (!overlaps) accepted.push(cand);
    }
    accepted.sort((a, b) => a.start - b.start);
    return accepted;
  }

  function redactLocal(text) {
    if (!text) return text;
    const spans = detectLocal(text);
    if (!spans.length) return text;

    let out = "";
    let cursor = 0;
    for (const s of spans) {
      if (s.start > cursor) out += text.slice(cursor, s.start);
      out += getOrCreatePlaceholder(s.type, s.text);
      cursor = s.end;
    }
    if (cursor < text.length) out += text.slice(cursor);
    return out;
  }

  async function redactText(text) {
    if (!state.enabled || !text) return text;
    if (state.mode === "proxy") {
      try {
        const res = await fetch(`${state.proxyUrl}/v1/redact`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text }),
        });
        if (res.ok) {
          const data = await res.json();
          for (const [ph, orig] of Object.entries(data.mappings || {})) {
            state.placeholderToEntity.set(ph, orig);
          }
          syncStats();
          return data.redacted_text;
        }
      } catch (_) {
        // Fallback to local engine if proxy is offline
      }
    }
    return redactLocal(text);
  }

  function restoreText(text) {
    if (!text || !text.includes("[")) return text;
    return text.replace(PLACEHOLDER_RE, (full) => {
      return state.placeholderToEntity.get(full) || full;
    });
  }

  function getPromptInputElement() {
    return (
      document.querySelector("#prompt-textarea") ||
      document.querySelector('div[contenteditable="true"].ProseMirror') ||
      document.querySelector('div[contenteditable="true"]') ||
      document.querySelector("textarea")
    );
  }

  function readInputText(el) {
    if (!el) return "";
    return el.tagName === "TEXTAREA" ? el.value : el.innerText || el.textContent || "";
  }

  function writeInputText(el, newText) {
    if (!el) return;
    if (el.tagName === "TEXTAREA") {
      el.value = newText;
      el.dispatchEvent(new Event("input", { bubbles: true }));
    } else {
      el.textContent = newText;
      el.dispatchEvent(new InputEvent("input", { bubbles: true, data: newText }));
    }
  }

  // Intercept paste events to redact immediately
  document.addEventListener(
    "paste",
    async (e) => {
      if (!state.enabled) return;
      const target = e.target;
      const inputEl = getPromptInputElement();
      if (!inputEl || (target !== inputEl && !inputEl.contains(target))) return;

      const pasted = e.clipboardData?.getData("text/plain");
      if (!pasted) return;
      const redacted = await redactText(pasted);
      if (redacted !== pasted) {
        e.preventDefault();
        document.execCommand("insertText", false, redacted);
      }
    },
    true
  );

  // Intercept Enter key before submission to redact any typed PII
  document.addEventListener(
    "keydown",
    async (e) => {
      if (!state.enabled || e.key !== "Enter" || e.shiftKey) return;
      const inputEl = getPromptInputElement();
      if (!inputEl || (e.target !== inputEl && !inputEl.contains(e.target))) return;
      const raw = readInputText(inputEl);
      if (!raw) return;
      const redacted = redactLocal(raw);
      if (redacted !== raw) {
        writeInputText(inputEl, redacted);
      }
    },
    true
  );

  // Restore placeholders inside assistant response DOM nodes
  function restoreSubtree(root) {
    if (!state.enabled || state.placeholderToEntity.size === 0) return;
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode())) {
      const parentTag = node.parentElement?.tagName;
      if (parentTag === "TEXTAREA" || node.parentElement?.isContentEditable) continue;
      if (node.nodeValue && node.nodeValue.includes("[")) {
        const restored = restoreText(node.nodeValue);
        if (restored !== node.nodeValue) {
          node.nodeValue = restored;
        }
      }
    }
  }

  const observer = new MutationObserver((mutations) => {
    if (!state.enabled || state.placeholderToEntity.size === 0) return;
    for (const m of mutations) {
      for (const node of m.addedNodes) {
        if (node.nodeType === Node.ELEMENT_NODE) {
          restoreSubtree(node);
        } else if (node.nodeType === Node.TEXT_NODE && node.nodeValue?.includes("[")) {
          const restored = restoreText(node.nodeValue);
          if (restored !== node.nodeValue) node.nodeValue = restored;
        }
      }
      if (m.type === "characterData" && m.target.nodeValue?.includes("[")) {
        const restored = restoreText(m.target.nodeValue);
        if (restored !== m.target.nodeValue) m.target.nodeValue = restored;
      }
    }
  });

  observer.observe(document.body, {
    childList: true,
    subtree: true,
    characterData: true,
  });

  // Floating status badge
  const badge = document.createElement("div");
  badge.id = "promptshield-badge";
  Object.assign(badge.style, {
    position: "fixed",
    bottom: "16px",
    right: "16px",
    zIndex: "999999",
    padding: "6px 12px",
    borderRadius: "999px",
    fontSize: "12px",
    fontFamily: "system-ui, sans-serif",
    fontWeight: "600",
    background: "#0f172a",
    color: "#38bdf8",
    border: "1px solid #334155",
    boxShadow: "0 4px 12px rgba(0,0,0,0.3)",
    pointerEvents: "none",
  });
  document.body.appendChild(badge);

  function updateBadge() {
    badge.textContent = state.enabled
      ? `🛡️ PromptShield (${state.mode}) • ${state.placeholderToEntity.size} protected`
      : "🛡️ PromptShield: Paused";
    badge.style.opacity = state.enabled ? "1" : "0.6";
  }

  function syncStats() {
    updateBadge();
    if (typeof chrome !== "undefined" && chrome.storage?.local) {
      chrome.storage.local.set({ protectedCount: state.placeholderToEntity.size });
    }
  }

  // Handle popup messages
  if (typeof chrome !== "undefined" && chrome.runtime?.onMessage) {
    chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
      if (msg.type === "SET_CONFIG") {
        if (typeof msg.enabled === "boolean") state.enabled = msg.enabled;
        if (msg.mode) state.mode = msg.mode;
        updateBadge();
        sendResponse({ ok: true, count: state.placeholderToEntity.size });
      } else if (msg.type === "CLEAR_VAULT") {
        state.entityToPlaceholder.clear();
        state.placeholderToEntity.clear();
        state.counters.clear();
        syncStats();
        sendResponse({ ok: true, count: 0 });
      } else if (msg.type === "GET_STATUS") {
        sendResponse({
          enabled: state.enabled,
          mode: state.mode,
          count: state.placeholderToEntity.size,
        });
      }
      return true;
    });
  }

  updateBadge();
})();
