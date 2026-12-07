// Both peers are shown together for demonstration. Only messages and final
// confirmation tags cross the wire in an application; keys stay on each peer.
import { Suite, start, respond, encodePublicContext } from "../dist/index.js";
import type { Result } from "../dist/index.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { equalBytes } from "@noble/curves/utils.js";

const utf8 = (s: string) => new TextEncoder().encode(s);
function confirmation(
  result: Result,
  role: "initiator" | "responder",
): Uint8Array {
  const key = hkdf(
    sha256,
    result.key,
    result.transcriptHash,
    utf8("example/pqpake/final-confirmation/" + role),
    32,
  );
  try {
    return hmac(sha256, key, result.transcriptHash);
  } finally {
    key.fill(0);
  }
}
const context = encodePublicContext(
  crypto.getRandomValues(new Uint8Array(16)),
  utf8("receiver"),
  utf8("sender"),
);
const password = utf8("a temporary shared code");
const initiator = start(Suite.CPaceOQUAKEP384MLKEM1024, password, context);
let responder: ReturnType<typeof respond> | undefined;
try {
  responder = respond(
    Suite.CPaceOQUAKEP384MLKEM1024,
    password,
    context,
    new Uint8Array(),
    initiator.message,
  );
  const last = initiator.state.finish(responder.message);
  const b = responder.state.finish(last.message),
    a = last.result;
  try {
    const sentByA = confirmation(a, "initiator"),
      sentByB = confirmation(b, "responder");
    const acceptedByA = equalBytes(sentByB, confirmation(a, "responder"));
    const acceptedByB = equalBytes(sentByA, confirmation(b, "initiator"));
    if (!acceptedByA || !acceptedByB)
      throw new Error("Peer authentication failed");
    // Derive separate, domain-separated traffic keys only after both checks.
    console.log(
      `Messages: ${initiator.message.length} / ${responder.message.length} / ${last.message.length} bytes`,
    );
    console.log("Final keys mutually confirmed");
  } finally {
    a.key.fill(0);
    b.key.fill(0);
  }
} finally {
  password.fill(0);
  initiator.state.destroy();
  responder?.state.destroy();
}
