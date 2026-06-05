from __future__ import annotations

import unittest

from fastapi.testclient import TestClient

from benchmark.gateway import GatewayConfig, OpenAICompatibleGateway


class GatewayTests(unittest.TestCase):
    def test_health_and_sessions(self) -> None:
        gateway = OpenAICompatibleGateway(GatewayConfig())
        client = TestClient(gateway.app)

        health = client.get("/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json(), {"status": "ok"})

        created = client.post("/sessions", json={"metadata": {"env": "test"}})
        self.assertEqual(created.status_code, 201)
        payload = created.json()
        self.assertIn("session_id", payload)
        session_id = payload["session_id"]

        session = client.get(f"/sessions/{session_id}")
        self.assertEqual(session.status_code, 200)
        self.assertEqual(session.json()["metadata"], {"env": "test"})

        message = client.post(
            f"/sessions/{session_id}/messages",
            json={"role": "user", "content": "hello"},
        )
        self.assertEqual(message.status_code, 201)

        events = client.get(f"/sessions/{session_id}/events")
        self.assertEqual(events.status_code, 200)
        events_payload = events.json()
        self.assertEqual(events_payload["session_id"], session_id)
        self.assertEqual(len(events_payload["events"]), 1)


if __name__ == "__main__":
    unittest.main()
