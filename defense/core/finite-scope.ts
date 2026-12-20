/** Startup-only restriction. This never grants an operation, it can only narrow an existing protected route set. */
export type FiniteScope = { readonly reads: readonly string[]; readonly submit?: string };

export function inFiniteScope(scope: FiniteScope, method: string, target: string): boolean {
  if (method === "GET") return scope.reads.includes(target);
  return method === "POST" && scope.submit !== undefined && scope.submit === target;
}
