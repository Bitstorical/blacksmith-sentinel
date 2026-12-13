// File purpose: Generic parser qualification fixture; never execute.
// Version/date: SENT-INT.5A.3 / 2026-12-12
// Company: Black < Smith Labs
// Owner: Habip.D
export interface Item { id: number; }
declare global {
    namespace JSX {
        interface IntrinsicElements { a: { href: string; children?: unknown }; }
    }
}
