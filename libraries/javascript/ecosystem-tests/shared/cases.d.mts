// Types for cases.mjs. `Lib` is typed structurally so this file doesn't need to resolve the
// library itself: each project's own import of `standardwebhooks` is what gets type checked.

export interface Lib {
  Webhook: new (...args: any[]) => any;
  WebhookAsymmetric: new (...args: any[]) => any;
  WebhookAsymmetricSigner: new (...args: any[]) => any;
  WebhookMlDsa: new (...args: any[]) => any;
  WebhookMlDsaSigner: new (...args: any[]) => any;
  WebhookVerificationError: new (...args: any[]) => Error;
}

export type Case = (sw: Lib) => void;
export type AsyncCase = (sw: Lib) => Promise<void>;

export declare const symmetricCases: Record<string, Case>;
export declare const asymmetricCases: Record<string, Case>;
export declare const cases: Record<string, Case>;
export declare const mldsaPortableCases: Record<string, AsyncCase>;
export declare const mldsaNativeCases: Record<string, AsyncCase>;
export declare const mldsaCases: Record<string, AsyncCase>;
export declare function mldsaCasesForRuntime(): Promise<Record<string, AsyncCase>>;
export declare function runCases(
  sw: Lib,
  selected?: Record<string, Case>,
  log?: (line: string) => void
): void;
export declare function runAsyncCases(
  sw: Lib,
  selected?: Record<string, AsyncCase>,
  log?: (line: string) => void
): Promise<void>;
