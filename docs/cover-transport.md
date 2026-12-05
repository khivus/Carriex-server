# Protected relay transport

[Русский](cover-transport.ru.md)

`GET /health` advertises `cover_transport: "carriex-cover-v1"`. An authenticated
client must negotiate `Sec-WebSocket-Protocol: carriex-cover-v1` on
`/ws/cover/<user_id>`. Missing negotiation returns 426. Legacy clients use the
original text protocol on `/ws/<user_id>`.

Both peers send one 1024-byte binary message every 200 ms while connected,
including during inactivity. Each message starts with a one-byte kind and a
two-byte unsigned big-endian payload length. Kind 0 is cover with zero length;
kind 1 is a continuation with exactly 1021 bytes; kind 2 ends a record with
1–1021 bytes. The remainder contains cryptographically random padding. Cover
messages may appear between fragments. Records cannot interleave in either
direction and may contain at most 2,097,152 UTF-8 bytes of JSON. Compression and
server WebSocket pings are disabled for this protocol. The server closes peers
that provide no valid frame for ten seconds. It sends no catch-up bursts.

Requests have the form
`{"type":"request","id":"<32 lowercase hex>","method":"GET|POST","path":"/path?query","body":"<optional exact JSON body>"}`.
Responses contain `type: "response"`, the same `id`, numeric HTTP `status`, the
HTTP response text as `body`, and optional `retry_after` matching `Retry-After`.
An oversized response becomes a bounded 413 JSON error.

Only the messaging, inbox policy, acknowledgements, read receipts, statuses,
group and prekey endpoints listed in `src/cover_transport.py` are accepted.
Dispatch uses a new Flask application and request context with the original
bearer credential, trusted source address and scheme. Normal authentication,
ownership checks, HTTP limits and endpoint limits apply to every request.
Authentication enrollment, health, diagnostics, administration, notification
credentials and WebSocket routes are unavailable through this dispatch.

The independent sender emits queued response/event fragments or cover while
the request thread handles database work. Push events and RPC responses each
have their own `WS_PENDING_LIMIT` records and `WS_PENDING_BYTES` budget (at
defaults, at most 32 records and 4 MiB total). Responses precede pushes that
have not started transmission; an active record always finishes first.
Backpressure drops additional push notifications without closing the stream.
Their corresponding messages, group state and receipt statuses remain available
through normal polling. Responses exceeding their reserved queue budget close
the socket instead of growing memory without a bound.

Protected ingress uses `WS_COVER_FRAME_RATE` (default 360 per minute, allowing
slack over the nominal 300) with the existing bounded receive queue and byte
budget. The legacy message-rate limit remains unchanged. Reconnection recovery
uses paginated inbox requests and acknowledgements; a protected socket does not
automatically replay its old inbox. Delivery to a socket is not an acknowledgement.

This reduces application payload size and activity timing visible to a passive
network observer on an established connection. TLS remains necessary; connection
endpoints, connection duration, network outages and transport control packets
remain observable. The relay still sees the routing and authentication metadata
needed to perform its existing service.
