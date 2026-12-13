// File purpose: Synthetic Semgrep positive/negative examples; NEVER execute.
// Version/date: SENT-STD.3.3 / 2026-12-12
// Company: Blacksmith Labs
// Owner: Habip.D
function examples(value: string, token: string) {
  // ruleid: sentinel.frontend-dangerous-html
  const unsafe = <div dangerouslySetInnerHTML={{__html: value}} />;
  // ok: sentinel.frontend-dangerous-html
  const safe = <div>{value}</div>;
  // ruleid: sentinel.frontend-token-log
  console.log("token", token);
  // ok: sentinel.frontend-token-log
  console.log("completed");
  // ruleid: sentinel.frontend-unsafe-window-open
  window.open(value, "_blank");
  // ok: sentinel.frontend-unsafe-window-open
  window.open(value, "_blank", "noopener,noreferrer");
  // ruleid: sentinel.frontend-dynamic-eval
  eval(value);
  // ruleid: sentinel.frontend-dynamic-eval
  new Function(value);
  // ok: sentinel.frontend-dynamic-eval
  JSON.parse(value);
}

function additionalExamples(element, value) {
  // ruleid: sentinel.frontend-inner-html-assignment
  element.innerHTML = value;
  // ok: sentinel.frontend-inner-html-assignment
  element.textContent = value;
  // ruleid: sentinel.frontend-wildcard-message
  window.postMessage(value, "*");
  // ok: sentinel.frontend-wildcard-message
  window.postMessage(value, "https://example.invalid");
  // ruleid: sentinel.frontend-quality-debugger
  debugger;
  // ok: sentinel.frontend-quality-debugger
  console.debug("completed");
  // ruleid: sentinel.frontend-quality-empty-catch
  try { operation(); } catch (err) { }
  // ok: sentinel.frontend-quality-empty-catch
  try { operation(); } catch (err) { throw err; }
}

// SENT-KP.7.2: synthetic fixture; never execute.
function kpHtml(node: Element, markup: string) {
  // ruleid: sentinel.kp.dom-html-sink
  node.outerHTML = markup;
  // ok: sentinel.kp.dom-html-sink
  node.outerHTML = "<p>fixed</p>";
}
