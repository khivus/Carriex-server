"""Protected transport checks against a real relay and isolated protocol units."""
import json
import secrets
import time

import pytest
import websocket
from simple_websocket import ConnectionClosed

from auth_client import user_id
from src.cover_transport import CHUNK_BYTES, Decoder, MAX_RECORD_BYTES, ScheduledSocket, frame


def encode(record):
    payload = json.dumps(record).encode()
    return [frame(2 if offset + CHUNK_BYTES >= len(payload) else 1,
                  payload[offset:offset + CHUNK_BYTES])
            for offset in range(0, len(payload), CHUNK_BYTES)]


@pytest.fixture
def protected(server_port, sessions):
    sockets = []

    def connect(identity):
        ws = websocket.create_connection(
            f"ws://127.0.0.1:{server_port}/ws/cover/{identity}", timeout=4,
            http_no_proxy=["127.0.0.1"], subprotocols=["carriex-cover-v1"],
            header={"Authorization": "Bearer " + sessions(identity),
                    "Sec-WebSocket-Extensions": "permessage-deflate"})
        sockets.append(ws)
        assert ws.getsubprotocol() == "carriex-cover-v1"
        assert "sec-websocket-extensions" not in ws.getheaders()
        return ws

    yield connect
    for ws in sockets:
        ws.close()


def rpc(ws, method, path, body=None):
    request_id = secrets.token_hex(16)
    record = {"type": "request", "id": request_id, "method": method, "path": path}
    if body is not None:
        record["body"] = json.dumps(body)
    for packet in encode(record):
        ws.send_binary(packet)
    decoder = Decoder()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        result = decoder.accept(ws.recv())
        if result and result.get("id") == request_id:
            return result
    pytest.fail("No RPC response")


def test_negotiation_idle_cadence_and_health(protected, raw_client):
    assert raw_client.get("/health").json()["cover_transport"] == "carriex-cover-v1"
    ws = protected(user_id("alice"))
    arrivals, payloads = [], []
    for _ in range(5):
        payloads.append(ws.recv())
        arrivals.append(time.monotonic())
    assert all(isinstance(value, bytes) and len(value) == 1024 and value[:3] == b"\0\0\0" for value in payloads)
    assert len(set(payloads)) == 5
    assert all(0.13 < right - left < 0.6 for left, right in zip(arrivals, arrivals[1:]))


def test_protected_route_rejects_missing_subprotocol(server_port, sessions):
    owner = user_id("alice")
    with pytest.raises(websocket.WebSocketBadStatusException) as error:
        websocket.create_connection(
            f"ws://127.0.0.1:{server_port}/ws/cover/{owner}", timeout=4,
            http_no_proxy=["127.0.0.1"], header={"Authorization": "Bearer " + sessions(owner)})
    assert error.value.status_code == 426


def test_rpc_auth_allowlist_backlog_and_events(protected, sessions, client):
    alice, bob = user_id("alice"), user_id("bob")
    sessions(bob)
    ws = protected(alice)
    assert rpc(ws, "GET", "/health")["status"] == 403
    assert rpc(ws, "POST", "/auth/challenge", {})["status"] == 403
    assert rpc(ws, "GET", "/messages/" + bob)["status"] == 403
    assert rpc(ws, "POST", "/send", {"sender": alice, "recipient": bob, "ciphertext": "queued"})["status"] == 201
    recipient = protected(bob)
    response = rpc(recipient, "GET", "/messages/" + bob + "?after=0")
    messages = json.loads(response["body"])["messages"]
    assert [m["ciphertext"] for m in messages] == ["queued"]
    assert rpc(recipient, "POST", "/messages/" + bob + "/ack", {"ids": [m["id"] for m in messages]})["status"] == 200
    assert json.loads(rpc(recipient, "GET", "/messages/" + bob)["body"])["messages"] == []
    assert client.post("/send", json={"sender": alice, "recipient": bob, "ciphertext": "live"}).status_code == 201
    decoder = Decoder()
    while True:
        event = decoder.accept(recipient.recv())
        if event:
            assert event["type"] == "message" and event["message"]["ciphertext"] == "live"
            break


@pytest.mark.parametrize("packet", [b"short", "text", frame(3), frame(1, b"short"), frame(2), frame(0, b"x")])
def test_decoder_rejects_noncanonical_frames(packet):
    with pytest.raises(ValueError):
        Decoder().accept(packet)


def test_decoder_fragments_utf8_cover_interleaving_and_size_limit():
    original = {"value": "é" * 1100}
    packets = encode(original)
    decoder = Decoder()
    for packet in packets[:-1]:
        assert decoder.accept(packet) is None
        assert decoder.accept(frame()) is None
    assert decoder.accept(packets[-1]) == original
    decoder.pending = bytearray(MAX_RECORD_BYTES)
    with pytest.raises(ValueError):
        decoder.accept(frame(2, b"x"))


def test_sender_remains_scheduled_without_request_processing_and_is_bounded():
    class Socket:
        auth_header = "Bearer test"
        auth_expires_at = time.monotonic() + 30

        def __init__(self):
            self.arrivals = []
            self.closes = 0

        def send(self, payload):
            self.arrivals.append((time.monotonic(), payload))

        def close(self):
            self.closes += 1
            raise ConnectionClosed(1000)

    socket = Socket()
    scheduled = ScheduledSocket(socket, {"WS_PENDING_BYTES": 2048, "WS_PENDING_LIMIT": 1})
    scheduled.send_response(json.dumps({"body": "x" * 1100}))
    with pytest.raises(OverflowError):
        scheduled.send_response("x" * 1500)
    assert scheduled.stopped.is_set()
    scheduled = ScheduledSocket(socket, {"WS_PENDING_BYTES": 2048, "WS_PENDING_LIMIT": 1})
    scheduled.send(json.dumps({"body": "x" * 1100}))
    scheduled.start()
    time.sleep(0.85)
    scheduled.close()
    assert socket.closes == 1
    assert len(socket.arrivals) >= 3
    assert [value[1][0] for value in socket.arrivals[:3]] == [1, 2, 0]
    assert all(len(value[1]) == 1024 for value in socket.arrivals)


def test_dispatch_uses_fresh_context_trusted_origin_and_bounds_responses():
    from flask import Flask, g, jsonify, request
    from src.cover_transport import dispatch

    app = Flask(__name__)
    observed = []

    @app.before_request
    def authorize():
        observed.append((getattr(g, "socket_slot", None), request.remote_addr, request.scheme,
                         request.headers.get("Authorization")))
        g.user_id = "inner"

    @app.get("/messages/test", endpoint="api.get_messages")
    def messages():
        if request.args.get("large"):
            return jsonify(body="x" * MAX_RECORD_BYTES)
        return jsonify(error="limited"), 429, {"Retry-After": "17"}

    record = {"type": "request", "id": "a" * 32, "method": "GET", "path": "/messages/test"}
    with app.app_context():
        g.socket_slot, g.user_id = "outer-slot", "outer"
        result = dispatch(app, "Bearer original", "192.0.2.1", "https", "relay.test", record)
        assert result["status"] == 429 and result["retry_after"] == "17"
        assert observed == [(None, "192.0.2.1", "https", "Bearer original")]
        assert (g.socket_slot, g.user_id) == ("outer-slot", "outer")
        record["path"] += "?large=1"
        result = dispatch(app, "Bearer original", "192.0.2.1", "https", "relay.test", record)
        assert result["status"] == 413 and len(json.dumps(result)) < 300


def test_wire_rejects_malformed_frames(protected):
    ws = protected(user_id("alice"))
    ws.send_binary(frame(1, b"invalid-short-continuation"))
    # The receiver closes the authenticated stream rather than emitting an
    # immediate application error that reveals request timing.
    assert ws.recv() == ""


def test_push_backpressure_reserves_responses_and_preserves_fragment_order():
    class Socket:
        auth_header = "test"
        auth_expires_at = time.monotonic() + 30

    scheduled = ScheduledSocket(Socket(), {"WS_PENDING_BYTES": 4096, "WS_PENDING_LIMIT": 3})
    first = json.dumps({"type": "message", "value": "x" * 1100})
    assert scheduled.send(first)
    start = scheduled._next_frame()
    assert start[0] == 1
    assert scheduled.send("{}")
    assert scheduled.send("{}")
    assert scheduled.send("{}") is False
    assert not scheduled.stopped.is_set()
    for n in range(3):
        assert scheduled.send_response(json.dumps({"type": "response", "id": n}))
    decoder = Decoder()
    assert decoder.accept(start) is None
    assert decoder.accept(scheduled._next_frame()) == json.loads(first)
    assert [decoder.accept(scheduled._next_frame())["id"] for _ in range(3)] == [0, 1, 2]
    assert [decoder.accept(scheduled._next_frame()) for _ in range(2)] == [{}, {}]
    assert scheduled._next_frame()[0] == 0


def test_silent_peer_watchdog_stops_emitter():
    class Socket:
        auth_header = "test"
        auth_expires_at = time.monotonic() + 30
        closed = False

        def send(self, payload):
            pytest.fail("Expired silent peer must not receive more frames")

        def close(self):
            self.closed = True

    socket = Socket()
    scheduled = ScheduledSocket(socket, {"WS_PENDING_BYTES": 4096, "WS_PENDING_LIMIT": 3})
    scheduled.last_received = time.monotonic() - 11
    scheduled.start()
    scheduled.worker.join(timeout=1)
    assert scheduled.stopped.is_set() and socket.closed


def test_allowlist_matches_all_group_and_prekey_routes():
    from flask import Flask
    from src.cover_transport import ALLOWED_ENDPOINTS
    from src.groups import api as group_api
    from src.prekeys import api as prekey_api

    app = Flask(__name__)
    app.register_blueprint(group_api)
    app.register_blueprint(prekey_api)
    endpoints = {rule.endpoint for rule in app.url_map.iter_rules()
                 if rule.endpoint.startswith(("groups.", "prekeys."))}
    assert endpoints <= ALLOWED_ENDPOINTS
    assert {"GET", "POST"} <= next(rule.methods for rule in app.url_map.iter_rules()
                                   if rule.endpoint == "groups.messages")
