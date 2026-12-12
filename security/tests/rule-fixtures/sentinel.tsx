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
