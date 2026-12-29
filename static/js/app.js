/* Lightweight vanilla JS helpers for Webhook Delivery Engine */

document.addEventListener("DOMContentLoaded", () => {
  // Mobile sidebar toggle
  const menuBtn = document.querySelector("[data-menu-toggle]");
  const sidebar = document.querySelector("[data-sidebar]");
  if (menuBtn && sidebar) {
    menuBtn.addEventListener("click", () => {
      sidebar.classList.toggle("open");
    });
    document.addEventListener("click", (evt) => {
      if (
        sidebar.classList.contains("open") &&
        !sidebar.contains(evt.target) &&
        !menuBtn.contains(evt.target)
      ) {
        sidebar.classList.remove("open");
      }
    });
  }

  // Copy-to-clipboard buttons
  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const target = document.getElementById(btn.getAttribute("data-copy-target"));
      if (!target) return;
      const text = (target.value !== undefined ? target.value : target.textContent).trim();
      try {
        await navigator.clipboard.writeText(text);
        const orig = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(() => (btn.textContent = orig), 1600);
      } catch {
        btn.textContent = "Select manually";
      }
    });
  });

  // Confirmation prompts on sensitive POST forms (replay, rotate secret, revoke token)
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (evt) => {
      const msg = form.getAttribute("data-confirm");
      if (msg && !window.confirm(msg)) {
        evt.preventDefault();
      }
    });
  });

  // Quick event type chip picker on Publish Event page
  const eventInput = document.getElementById("id_event_type");
  document.querySelectorAll("[data-event-chip]").forEach((chip) => {
    chip.addEventListener("click", () => {
      if (eventInput) {
        eventInput.value = chip.getAttribute("data-event-chip");
        eventInput.focus();
      }
    });
  });

  // Live JSON object validation & prettify helper on Publish Event page
  const jsonEditor = document.getElementById("id_payload_json");
  const jsonStatus = document.getElementById("json-validation-status");
  const formatBtn = document.querySelector("[data-format-json]");

  function validateJsonEditor() {
    if (!jsonEditor || !jsonStatus) return;
    const raw = jsonEditor.value.trim();
    if (!raw) {
      jsonStatus.textContent = "Waiting for JSON object…";
      jsonStatus.className = "field-help";
      return;
    }
    try {
      const parsed = JSON.parse(raw);
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        jsonStatus.textContent = "Payload must be a JSON object ({ ... }), not an array or primitive.";
        jsonStatus.className = "field-error";
        return;
      }
      const bytes = new TextEncoder().encode(JSON.stringify(parsed)).length;
      const maxBytes = Number(jsonEditor.getAttribute("data-max-bytes") || "65536");
      if (bytes > maxBytes) {
        jsonStatus.textContent = `Payload too large: ${bytes} / ${maxBytes} bytes.`;
        jsonStatus.className = "field-error";
      } else {
        jsonStatus.textContent = `Valid JSON object (${bytes} bytes).`;
        jsonStatus.className = "field-help";
        jsonStatus.style.color = "#34d399";
      }
    } catch (err) {
      jsonStatus.textContent = `Invalid JSON: ${err.message}`;
      jsonStatus.className = "field-error";
      jsonStatus.style.color = "";
    }
  }

  if (jsonEditor) {
    jsonEditor.addEventListener("input", validateJsonEditor);
    validateJsonEditor();
  }
  if (formatBtn && jsonEditor) {
    formatBtn.addEventListener("click", () => {
      try {
        const parsed = JSON.parse(jsonEditor.value);
        jsonEditor.value = JSON.stringify(parsed, null, 2);
        validateJsonEditor();
      } catch {
        validateJsonEditor();
      }
    });
  }
});
