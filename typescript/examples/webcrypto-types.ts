// Compile-only consumer: owned output buffers work directly with Web Crypto's
// BufferSource types without casts or SharedArrayBuffer-capable output types.
import { start, Suite } from "@schollz/pqpake";
import type { Result, Initiator, Responder } from "@schollz/pqpake";
export async function importSessionKey(result: Result): Promise<CryptoKey> {
  await crypto.subtle.digest("SHA-256", result.transcriptHash);
  return crypto.subtle.importKey("raw", result.key, "AES-GCM", false, [
    "encrypt",
    "decrypt",
  ]);
}
export function cancel(state: Initiator | Responder): void {
  state.destroy();
}
export function initiate(): ReturnType<typeof start> {
  return start(
    Suite.CPaceOQUAKEP384MLKEM1024,
    new TextEncoder().encode("temporary code"),
  );
}
