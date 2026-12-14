# 0061 · Detect a disconnected SSE reader while an upload still occupies memory

- Status: proposed
- Date: 2026-12-12
- Amends the keepalive interval in [ADR 0058 §4](0058-private-bridge-and-long-streaming.md) for early SSE responses.

## Context

A provider can start an event stream before reading the request. The proxy
must count the buffered upload until it finishes sending it or the call ends.
A caller can legitimately close its sending side while waiting for the answer.
On the relayed path a read EOF therefore cannot cancel the upload.

On macOS the first write after a disconnect succeeded on each of the two
connections. The next write exposed the failure. The forwarder detected the
disconnect on the second keepalive and the proxy on the fourth. With the
usual 30-second interval an abandoned upload held almost the full 32 MiB test
budget for 120 seconds. The enclave's existing check allows 45 seconds.

## Decision

While a request still occupies the upload buffer and its provider has already
started an SSE response, cap the interval between keepalive opportunities at
five seconds. Four intervals take 20 seconds on the observed path. Check the
existing upload slot when a short timer fires. Once the last piece has been
handed off, use the usual interval measured from the last output.

Use the existing event-boundary tracker, redactor, backpressure and provider
deadlines. Keep the original 45-second test. Leave non-stream responses,
including Git transfers, and the half-close protocol unchanged.

## Consequences

Quiet streams that still hold an upload can send up to twelve comments per
minute. A comment may only go between events. A partial event, a full queue
or additional network hops can delay disconnect detection. The check covers
the relayed test path, not a universal network deadline.
