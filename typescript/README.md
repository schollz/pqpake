# Native TypeScript PQ-PAKE

Native TypeScript implementation of the same five symmetric suites as the
[Go package](https://github.com/schollz/pqpake#readme), pinned to **draft-vos-cfrg-pqpake-04**. It runs in
browsers, ES module Workers, and Node without WebAssembly, Go runtime glue,
Node built-ins, or Buffer polyfills. The runtime needs `Uint8Array`, `BigInt`,
`TextEncoder`, and a secure `globalThis.crypto.getRandomValues` implementation.

**Experimental, unaudited research software.** JavaScript/JIT execution and
Noble's BigInt curve arithmetic are not guaranteed constant time. Passing
vectors and browser tests does not establish production security. The draft
is work in progress with the limitations described in its §11. Applications supply their own network protocol and final-key confirmation.

## Build and use

From the repository root, using Node 22.22.2 or newer:

```sh
npm ci
npm run build
npm run example
```

`typescript/dist/index.js` and declarations are the ESM package entry point.
`typescript/dist/browser.js` is a self-contained browser ESM bundle, with `LICENSE` and
`NOTICE` copied alongside it. A browser can import that bundle directly from
an HTTP(S) server. A bundler can import the package as
`@schollz/pqpake` or `@schollz/pqpake/browser`. Package exports deliberately
exclude internal test hooks and deterministic random inputs. The package is published as `@schollz/pqpake@0.1.0` under the `experimental`
dist-tag. GitHub installs are also supported with
`npm install 'github:schollz/pqpake#v0.1.0'`; the repository-root `prepare`
script builds the same exports automatically.

Run cryptographic operations in a dedicated module Worker, since the API is
synchronous. An application can own handshake states in a handle map inside
that worker; release a state on cancellation and terminate the worker when it
is no longer needed. The browser tests exercise exactly this runtime context.
No specific network transport or worker RPC scheme is imposed by the package.

```ts
import { Suite, start, respond, encodePublicContext } from "@schollz/pqpake";

const enc = new TextEncoder();
const code = enc.encode("a temporary shared code");
const context = encodePublicContext(
  crypto.getRandomValues(new Uint8Array(16)),
  enc.encode("receiver"),
  enc.encode("sender"),
);

const a = start(Suite.CPaceOQUAKEP384MLKEM1024, code, context);
const b = respond(
  Suite.CPaceOQUAKEP384MLKEM1024,
  code,
  context,
  new Uint8Array(),
  a.message,
);
try {
  const last = a.state.finish(b.message);
  const peer = b.state.finish(last.message);
  // last.result and peer contain { key, transcriptHash }.
  // MUTUALLY CONFIRM the final key before sending filenames or payloads.
} finally {
  a.state.destroy();
  b.state.destroy();
}
```

The sketch shows both participants in one place; in a real application they
exchange only the returned messages. Ensure both peers use the same context,
including the fresh session ID, initiator/responder order, suite/version and
application purpose. The context is public, while the optional secret context
must never be sent on the wire. The executable
[`examples/exchange.ts`](examples/exchange.ts) includes application-level
final-key confirmation and cleanup even when a handshake operation throws.

## API

- `REVISION`: exactly `draft-vos-cfrg-pqpake-04`.
- `Suite`: `OQUAKE1024`, `OQUAKE768`, `CPaceOQUAKEX25519MLKEM1024`,
  `CPaceOQUAKEX25519MLKEM768`, `CPaceOQUAKEP384MLKEM1024`.
- `suiteName(suite)`: the exact draft §9 configuration identifier.
- `messageSizes(suite)`: `[message1Bytes, message2Bytes, message3Bytes]`.
- `encodePublicContext(sessionID?, initiatorID?, responderID?)`: Appendix C.1
  encoding with four-byte big-endian lengths. The total must fit 65535 bytes.
- `start(suite, password, publicContext?, secretContext?)`:
  `{ state: Initiator, message: Uint8Array }`.
- `respond(suite, password, publicContext, secretContext, message1)`:
  `{ state: Responder, message: Uint8Array }`.
- `initiator.finish(message2)`: `{ result: Result, message: Uint8Array }`.
- `responder.finish(message3?)`: `Result`.
- `state.destroy()`: idempotent best-effort cleanup and cancellation.
- `Result`: independent byte arrays `{ key, transcriptHash }`, each 32 bytes.
- `PakeError`: stable `code` values `ERR_SUITE`, `ERR_MESSAGE`, `ERR_CONTEXT`,
  `ERR_POINT`, `ERR_STATE`, `ERR_RANDOM`, and `ERR_INPUT`.

For standalone OQUAKE, `initiator.finish` returns an empty third message, and
`responder.finish()` obtains its provisional result. Each state may finish
only once; malformed input also consumes it. Input buffers are copied when
retained, and returned messages/results remain usable after state destruction.
Shared-memory input buffers are rejected. Input values must be byte arrays;
string encoding and password normalization are the application's responsibility.
Public and secret contexts are independently limited to 65535 bytes.

A wrong password, altered context, or forged OQUAKE confirmation normally
returns an unrelated key **without throwing**, as specified in §6.3. Neither
a successful return nor a matching public transcript authenticates the peer.
Applications must mutually confirm possession of the final key using
role-specific, domain-separated keys bound to the transcript. Derive separate
traffic keys afterward. Never expose or confirm the intermediate CPace key.
There is no suite negotiation, automatic fallback, or downgrade handling in
this package; the integrating protocol must bind or fix the suite.

## Implementation

ML-KEM uses exactly pinned `@noble/post-quantum` 0.7.1; CPace uses
`@noble/curves` 2.4.0 and hashing uses `@noble/hashes` 2.4.0. These versions
share one dependency tree and match croc's current curve/hash dependencies.
The npm lockfile records the complete dependency graph and integrity hashes.

Kemeleon (`t=132`) uses fixed-size typed-array arithmetic for hidden
coefficients and its random multiplier. BigInt is used in that module only
to construct public constants. Sampling examines a fixed batch of 256
133-bit candidates and selects the first valid one; exhaustion probability
is below 2^-256 per polynomial. The unmasked public rho preserves the draft's
Tempo construction. CPace uses Elligator 2 for X25519 and the exact RFC 9380
P-384 nonuniform SSWU mapping and domain tag. State lives in private fields.

Fixed loop bounds and explicit buffer wiping are useful precautions, but
JavaScript has no constant-time execution or comprehensive memory-erasure
guarantee. Curve BigInts, JIT temporaries, garbage-collected objects, library
internals, and engine copies can outlive a buffer wipe. A separate review of
this implementation and its dependencies is required before protecting real
secrets.

## Verification

```sh
npm test
npm run typecheck
npm run test:browser
npm audit
```

`npm test` runs the published draft vectors and independent CPace vectors,
protocol validation tests, and a real Go/TypeScript interoperability matrix
for all five suites in both roles. It also covers wrong passwords, mismatched
public/secret contexts, large contexts, forged confirmations, malformed
messages, invalid points, state reuse, input ownership, cancellation and
entropy failure. Go is needed to build the test oracle, not to run the library.
Fixtures are shared with Go under `../testdata`; source hashes, archived drafts
and reference commits remain pinned in `../spec/sources.json`.

For browser tests, install Playwright's browsers once if needed:

```sh
npx playwright install chromium firefox webkit
npm run test:browser
```

The six browser tests cover Chromium, Firefox and mobile-sized WebKit in
both page and actual ES module Worker contexts. Each context runs all five
suites with Go in both roles, wrong-password cases, browser-local exchanges,
and native Web Crypto AES-GCM checks. WebAssembly is set to `undefined` before
loading the package, `.wasm` requests are blocked, and Node shims are absent.
The Go oracle runs only in the local test harness.

The archived PQ-PAKE draft has no complete P-384 hybrid vector. Its CPace
primitives are checked against independent published vectors, and fresh
P-384 hybrid exchanges are checked directly against Go. This distinction
also applies to parameter sets without their own published end-to-end vector.
