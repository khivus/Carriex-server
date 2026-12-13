"""What a read-only observer of the relay queue and its statistics can see."""

import json
import sqlite3

from auth_client import user_id
from conftest import HTTPClient
from test_prekeys import headers
from test_statistics import cli


def test_relay_queue_exposes_routing_data_and_retires_opaque_payload(server_factory, tmp_path):
    directory = tmp_path / "relay"
    server = server_factory(MESSAGE_DATA_DIR=str(directory), STATISTICS_ENABLED=True)
    client = HTTPClient(server.port)
    sender, recipient = user_id("visibility-sender"), user_id("visibility-recipient")
    sending, receiving = headers(client, sender), headers(client, recipient)
    message_id = "e" * 32
    # The relay fixture models the wire contract. Android encryption is tested separately.
    opaque_payload = "opaque-visibility-fixture"
    message = dict(id=message_id, sender=sender, recipient=recipient, ciphertext=opaque_payload)
    assert client.post("/send", json=message, headers=sending).status_code == 201

    database = directory / "messages.sqlite3"
    with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as observer:
        query = "SELECT sender, recipient, created_at, state, ciphertext FROM messages WHERE id = ?"
        actual_sender, actual_recipient, created_at, state, payload = observer.execute(
            query, (message_id,)
        ).fetchone()
        assert (actual_sender, actual_recipient) == (sender, recipient)
        assert created_at
        assert (state, payload) == ("queued", opaque_payload)

        response = client.post(f"/messages/{recipient}/ack", headers=receiving, json={"ids": [message_id]})
        assert response.status_code == 200
        assert response.json()["acknowledged"] == 1
        assert observer.execute(query, (message_id,)).fetchone() == (
            sender, recipient, created_at, "received", None
        )

    statistics = cli(directory, "export")
    metrics = json.loads(statistics)["metrics"]
    assert metrics["messages.accepted"]["total"] == 1
    assert metrics["messages.acknowledged"]["total"] == 1
    for private_value in (sender, recipient, message_id, opaque_payload, sending["Authorization"]):
        assert private_value not in statistics


def test_hidden_delivery_receipt_does_not_hide_processing_from_relay(server_factory, tmp_path):
    directory = tmp_path / "relay"
    server = server_factory(MESSAGE_DATA_DIR=str(directory))
    client = HTTPClient(server.port)
    sender, recipient = user_id("hidden-sender"), user_id("hidden-recipient")
    sending, receiving = headers(client, sender), headers(client, recipient)
    message_id = "f" * 32
    message = dict(id=message_id, sender=sender, recipient=recipient, ciphertext="opaque")
    assert client.post("/send", json=message, headers=sending).status_code == 201
    ack = client.post(f"/messages/{recipient}/ack", headers=receiving,
                      json={"ids": [message_id], "report_delivery": False})
    assert ack.status_code == 200
    assert ack.json()["acknowledged"] == 1

    statuses = client.get(f"/statuses/{sender}", headers=sending)
    assert statuses.status_code == 200
    assert statuses.json()["statuses"] == [{"id": message_id, "state": "sent"}]
    database = directory / "messages.sqlite3"
    with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as observer:
        row = observer.execute(
            "SELECT state, receipt_visible, ciphertext FROM messages WHERE id = ?", (message_id,)
        ).fetchone()
    assert row == ("received", 0, None)
