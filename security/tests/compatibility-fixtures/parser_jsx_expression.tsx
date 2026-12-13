// File purpose: Generic parser qualification fixture; never execute.
// Version/date: SENT-INT.5A.3 / 2026-12-12
// Company: Black < Smith Labs
// Owner: Habip.D
declare function operation(): void;
export function before(): void {
    // ruleid: sentinel.frontend-quality-empty-catch
    try { operation(); } catch (error) { }
}
export const Example = () => (
    <a href={"/example?a=1&b=2"}>Example</a>
);
export function after(): void {
    // ruleid: sentinel.frontend-quality-empty-catch
    try { operation(); } catch (error) { }
    // ok: sentinel.frontend-quality-empty-catch
    try { operation(); } catch (error) { throw error; }
}
