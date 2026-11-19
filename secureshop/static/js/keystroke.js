/* Collect raw keystroke dwell and flight times (ms) on the password field.
   All z-score math and decisions happen on the server. */
(() => {
  const pw = document.querySelector("#f-password");
  const out = document.querySelector("#f-keystroke-json");
  if (!pw || !out) return;

  let downTime = {};
  let lastUp = null;
  let dwell = [];
  let flight = [];

  pw.addEventListener("keydown", (e) => {
    if (e.key === "Tab" || e.key === "Enter" || e.key === "Shift") return;
    if (e.key === "Backspace") {
      downTime = {};
      lastUp = null;
      dwell = [];
      flight = [];
      return;
    }
    const now = performance.now();
    if (!downTime[e.code]) {
      downTime[e.code] = now;
      if (lastUp !== null) {
        flight.push(Math.round(now - lastUp));
      }
    }
  });

  pw.addEventListener("keyup", (e) => {
    const start = downTime[e.code];
    if (start) {
      const now = performance.now();
      dwell.push(Math.round(now - start));
      lastUp = now;
      delete downTime[e.code];
    }
  });

  if (pw.form) {
    pw.form.addEventListener("submit", () => {
      out.value = JSON.stringify({ dwell_ms: dwell, flight_ms: flight });
    });
  }
})();
