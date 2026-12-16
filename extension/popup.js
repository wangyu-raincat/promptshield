document.addEventListener("DOMContentLoaded", () => {
  const enabledToggle = document.getElementById("enabled-toggle");
  const modeSelect = document.getElementById("mode-select");
  const countLabel = document.getElementById("count-label");
  const clearBtn = document.getElementById("clear-btn");

  function sendToActiveTab(payload, cb) {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs[0]?.id) {
        chrome.tabs.sendMessage(tabs[0].id, payload, (resp) => {
          if (!chrome.runtime.lastError && cb) cb(resp);
        });
      }
    });
  }

  chrome.storage.local.get(
    { enabled: true, mode: "local", protectedCount: 0 },
    (cfg) => {
      enabledToggle.checked = cfg.enabled;
      modeSelect.value = cfg.mode;
      countLabel.textContent = `${cfg.protectedCount} protected`;
    }
  );

  sendToActiveTab({ type: "GET_STATUS" }, (resp) => {
    if (resp) {
      enabledToggle.checked = resp.enabled;
      modeSelect.value = resp.mode;
      countLabel.textContent = `${resp.count} protected`;
    }
  });

  enabledToggle.addEventListener("change", () => {
    const enabled = enabledToggle.checked;
    chrome.storage.local.set({ enabled });
    sendToActiveTab({ type: "SET_CONFIG", enabled });
  });

  modeSelect.addEventListener("change", () => {
    const mode = modeSelect.value;
    chrome.storage.local.set({ mode });
    sendToActiveTab({ type: "SET_CONFIG", mode });
  });

  clearBtn.addEventListener("click", () => {
    chrome.storage.local.set({ protectedCount: 0 });
    countLabel.textContent = "0 protected";
    sendToActiveTab({ type: "CLEAR_VAULT" });
  });
});
