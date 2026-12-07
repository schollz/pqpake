/**
 * Native TypeScript symmetric PAKEs pinned to draft-vos-cfrg-pqpake-04.
 * Experimental and unaudited. Neither an exception-free finish nor a matching
 * public transcript authenticates a peer: mutually confirm the FINAL key.
 * Run in a dedicated Worker; JavaScript cryptography is not guaranteed constant time.
 */
export {
  REVISION,
  Suite,
  PakeError,
  encodePublicContext,
  suiteName,
  messageSizes,
} from "./common.js";
export type { Result, ErrorCode, Bytes } from "./common.js";
export { start, respond } from "./protocol.js";
export type { Initiator, Responder } from "./protocol.js";
