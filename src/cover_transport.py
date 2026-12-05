"""Fixed-size scheduled records for the opt-in authenticated relay transport."""
from collections import deque
import json
import re
import secrets
from threading import Event, Lock, Thread
import time
from urllib.parse import urlsplit

from werkzeug.test import EnvironBuilder

from src.security import checked_json

PROTOCOL = "carriex-cover-v1"
FRAME_BYTES = 1024
CHUNK_BYTES = 1021
MAX_RECORD_BYTES = 2 * 1024 * 1024
INTERVAL = 0.2
ALLOWED_ENDPOINTS = frozenset({
    "api.send_message", "api.get_messages", "api.inbox_policy", "api.ack_messages",
    "api.read_messages", "api.get_statuses", "prekeys.publish", "prekeys.status", "prekeys.claim",
    "groups.list_groups", "groups.change_state", "groups.events", "groups.join_proposal",
    "groups.decline_proposal", "groups.publish_admissions", "groups.sender_keys",
    "groups.messages", "groups.acknowledge", "groups.statuses",
})


def frame(kind=0, payload=b""):
    padding = secrets.token_bytes(CHUNK_BYTES)
    return bytes([kind]) + len(payload).to_bytes(2, "big") + payload + padding[len(payload):]


class Decoder:
    def __init__(self):
        self.pending = bytearray()

    def accept(self, value):
        if not isinstance(value, bytes) or len(value) != FRAME_BYTES:
            raise ValueError("Expected a 1024-byte binary frame")
        kind, size = value[0], int.from_bytes(value[1:3], "big")
        if kind == 0 and size == 0:
            return None
        if not (kind == 1 and size == CHUNK_BYTES or kind == 2 and 1 <= size <= CHUNK_BYTES):
            raise ValueError("Invalid protected frame header")
        if len(self.pending) + size > MAX_RECORD_BYTES:
            raise ValueError("Protected record exceeds limit")
        self.pending.extend(value[3:3 + size])
        if kind == 2:
            raw = bytes(self.pending)
            self.pending.clear()
            record = checked_json(raw)
            if not isinstance(record, dict):
                raise ValueError("Protected record must be an object")
            return record
        return None


def dispatch(app, authorization, remote_addr, scheme, host, record):
    """Match the allowlist first, then execute all normal Flask security hooks."""
    identity = record.get("id") if isinstance(record, dict) else None
    if not isinstance(identity, str) or re.fullmatch(r"[0-9a-f]{32}", identity) is None:
        raise ValueError("Invalid request ID")

    def error(status, message):
        return {"type": "response", "id": identity, "status": status,
                "body": json.dumps({"error": message})}

    method, path, body = record.get("method"), record.get("path"), record.get("body")
    if (record.get("type") != "request" or method not in ("GET", "POST")
            or not isinstance(path, str) or len(path) > 8192 or not path.startswith("/")
            or path.startswith("//") or "\\" in path or any(ord(c) < 32 for c in path)
            or body is not None and not isinstance(body, str)):
        return error(400, "Invalid protected request")
    parsed = urlsplit(path)
    if parsed.scheme or parsed.netloc or parsed.fragment:
        return error(400, "Invalid request path")
    builder = EnvironBuilder(path=path, method=method, base_url=f"{scheme}://{host}/",
                             headers={"Authorization": authorization, "Content-Type": "application/json"},
                             data=body.encode("utf-8") if body is not None else None,
                             environ_overrides={"REMOTE_ADDR": remote_addr})
    try:
        # A distinct app context is essential: nested requests must not inherit
        # socket admission g fields or the authenticated identity of their caller.
        with app.app_context(), app.request_context(builder.get_environ()):
            from flask import request
            if request.endpoint not in ALLOWED_ENDPOINTS:
                return error(403, "Endpoint is unavailable on protected transport")
            response = app.full_dispatch_request()
            try:
                result = {"type": "response", "id": identity, "status": response.status_code,
                          "body": response.get_data(as_text=True)}
                if "Retry-After" in response.headers:
                    result["retry_after"] = response.headers["Retry-After"]
                if len(json.dumps(result, ensure_ascii=False).encode("utf-8")) > MAX_RECORD_BYTES:
                    return error(413, "Response exceeds protected transport limit")
                return result
            finally:
                response.close()
    finally:
        builder.close()


class ScheduledSocket:
    """Store-facing socket adapter; only the emitter writes application frames."""
    def __init__(self, socket, limits):
        self.socket = socket
        self.auth_header = socket.auth_header
        self.auth_expires_at = socket.auth_expires_at
        self.queue = deque()
        self.lock = Lock()
        self.queued_bytes = 0
        self.response_bytes = 0
        self.response_count = 0
        self.event_count = 0
        self.last_received = time.monotonic()
        self.maximum_bytes = limits["WS_PENDING_BYTES"]
        self.maximum_count = limits["WS_PENDING_LIMIT"]
        self.stopped = Event()
        self.worker = Thread(target=self._emit, daemon=True)

    def start(self):
        self.worker.start()

    def send(self, value):
        return self._enqueue(value, False)

    def send_response(self, value):
        return self._enqueue(value, True)

    def _enqueue(self, value, response):
        payload = value.encode("utf-8")
        if not payload or len(payload) > MAX_RECORD_BYTES:
            if response:
                raise OverflowError("Protected output record exceeds limit")
            return False
        with self.lock:
            if self.stopped.is_set():
                raise OverflowError("Protected socket is closed")
            if not response and (self.event_count >= self.maximum_count
                                 or self.queued_bytes + len(payload) > self.maximum_bytes):
                # Durable inbox/status/group polling recovers dropped pushes.
                return False
            if response and (self.response_count >= self.maximum_count
                             or self.response_bytes + len(payload) > self.maximum_bytes):
                self.stopped.set()
                raise OverflowError("Protected response queue is full")
            item = (payload, 0, response)
            if response:
                # Complete the active record, then responses precede unstarted
                # pushes. Each class has a separately bounded reserved budget.
                index = 1 if self.queue and self.queue[0][1] else 0
                while index < len(self.queue) and self.queue[index][2]:
                    index += 1
                self.queue.insert(index, item)
                self.response_bytes += len(payload)
                self.response_count += 1
            else:
                self.queue.append(item)
                self.queued_bytes += len(payload)
                self.event_count += 1
            return True

    def _next_frame(self):
        with self.lock:
            if not self.queue:
                return frame()
            payload, offset, response = self.queue[0]
            chunk = payload[offset:offset + CHUNK_BYTES]
            offset += len(chunk)
            last = offset == len(payload)
            if last:
                self.queue.popleft()
                if response:
                    self.response_bytes -= len(payload)
                    self.response_count -= 1
                else:
                    self.queued_bytes -= len(payload)
                    self.event_count -= 1
            else:
                self.queue[0] = (payload, offset, response)
            return frame(2 if last else 1, chunk)

    def _emit(self):
        deadline = time.monotonic() + INTERVAL
        try:
            while not self.stopped.wait(max(0, deadline - time.monotonic())):
                if (time.monotonic() >= self.auth_expires_at
                        or time.monotonic() - self.last_received >= 10):
                    break
                self.socket.send(self._next_frame())
                # Never replay missed slots as a burst after a slow write.
                deadline = time.monotonic() + INTERVAL
        except Exception:
            pass
        finally:
            self.stopped.set()
            try:
                self.socket.close()
            except Exception:
                pass

    def close(self):
        self.stopped.set()
        # The emitter owns closing too, including when the peer closed first.
        self.worker.join(timeout=6)


def run(app, socket, user_id, environ):
    from src.auth import store as auth_store
    from src.store import add_websocket, remove_websocket
    adapter, decoder = ScheduledSocket(socket, app.config), Decoder()
    adapter.start()
    add_websocket(user_id, adapter)
    try:
        while not adapter.stopped.is_set():
            if time.monotonic() >= socket.auth_expires_at or auth_store().session(socket.auth_header) is None:
                break
            value = socket.receive(timeout=1)
            if value is None:
                continue
            record = decoder.accept(value)
            adapter.last_received = time.monotonic()
            if record is not None:
                response = dispatch(app, socket.auth_header, environ.get("REMOTE_ADDR"),
                                    environ["wsgi.url_scheme"], environ["HTTP_HOST"], record)
                adapter.send_response(json.dumps(response, ensure_ascii=False))
    except Exception:
        pass
    finally:
        remove_websocket(user_id, adapter)
        adapter.close()
