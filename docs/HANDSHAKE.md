# Browser and server identity test

From packages/verification run `npm run verify:handshake`. Pass `-- --visible` to show Chrome or set CHROME to an installed executable. The test needs Node 26, Playwright Core, a local openssl executable supporting req -addext and permission to bind a random loopback port. No cloud endpoint or external identity service participates.

## Trust assumptions

The local test controller is trusted. It creates a new TLS certificate, extracts its SPKI fingerprint and launches a temporary Chrome profile with a certificate exception restricted to that fingerprint. The server requires TLS 1.3. It listens on 127.0.0.1 and accepts only its exact host and origin for JSON requests. The SPKI exception is a test trust mechanism. The suite does not install a system root CA.

The controller provisions application identity pins through Playwright and in-process calls before each scenario. Browser and server generate their own disposable ML-DSA-87 keys. Only their public keys cross the controller boundary. Trust in that provisioning channel is essential. The browser test is an automated local page, with no dashboard dependency.

## Flow

1. The server creates a fresh session ID and ML-KEM-1024 receiver. It signs a fixed-order transcript containing the role, session ID, both pinned identity public keys and the ephemeral KEM public key.
2. The browser checks the server pin and signature, encapsulates to that KEM key, and signs the transcript with the ciphertext and client role. The server consumes the pending session, verifies the client against its pin and decapsulates.
3. Both peers hash the full transcript using SHA-384. Web Crypto HKDF-SHA-384 derives independent keys for two HMAC confirmations and two single-record AES-256-GCM directions. Both confirmation tags cover the transcript digest. Application signatures, KEM and AES use the selected providers. HKDF and HMAC are transport helpers shared by all cases.
4. After confirmations the browser sends a fresh encrypted test value with transcript-bound additional data. The server authenticates and echoes it under the reply key. Only one record is allowed per session.

The [runner](../packages/verification/src/handshake/run.mjs) executes UUIDNA and Noble in Chrome, each against UUIDNA, Node OpenSSL and Noble on the server. It checks success, a mismatched server pin, a different client identity, a wrong client confirmation, replay of the consumed authentication request and an altered GCM tag. A handshake-only OpenSSL selection has no eligible browser and returns UNSUPPORTED.

This disposable single-session experiment is for interoperability. It has no production identity lifecycle, concurrent session store, recovery or assurance review. The underlying TLS certificate uses a conventional EC key. No claim is made that the TLS stack itself negotiated a CNSA cipher suite. References include [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html) and [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final).
