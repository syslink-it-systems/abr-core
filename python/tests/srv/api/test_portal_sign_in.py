# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import base64
import json
import secrets
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from python.srv.core.mongo_db_wrapper import SYSTEM_STATE, USERS
from python.srv.services import auth_service, portal_sign_in

from .test_auth import AuthApiTestCase

URL = "https://customer.example.com"
KEY = Ed25519PrivateKey.generate()


def _text(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def ticket(key: Ed25519PrivateKey = KEY, context: bytes = portal_sign_in.CONTEXT, **changes) -> str:
    now = int(time.time())
    claims = {
        "aud": URL, "sub": "u1", "email": "max@partner.example", "name": "Max Muster, Partner GmbH",
        "iat": now, "exp": now + 60, "jti": secrets.token_urlsafe(16), **changes,
    }
    payload = json.dumps(claims).encode()
    return f"{_text(payload)}.{_text(key.sign(context + payload))}"


class PortalSignInTests(AuthApiTestCase):
    def setUp(self) -> None:
        super().setUp()
        SYSTEM_STATE.pop("portal_tickets", None)
        public = KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self._settings = patch.dict("os.environ", {
            "ABR_EDITION": "cloud", "ABR_PUBLIC_URL": URL,
            "ABR_PORTAL_PUBLIC_KEY": base64.b64encode(public).decode(),
        })
        self._settings.start()

    def tearDown(self) -> None:
        self._settings.stop()
        SYSTEM_STATE.pop("portal_tickets", None)
        super().tearDown()

    def _open(self, value: str):
        return self.client.post("/api/v1/auth/portal", json={"ticket": value}, headers={"X-Client-Type": "web"})

    def _assert_refused(self, value: str) -> None:
        response = self._open(value)
        self.assertEqual((response.status_code, response.json()["error"]["code"]), (401, "invalid_portal_ticket"))

    def test_the_first_ticket_makes_the_user_and_later_ones_find_it(self) -> None:
        first = self._open(ticket())
        self.assertEqual(first.status_code, 200, first.text)
        user = first.json()["user"]
        self.assertEqual(user["name"], "portal.max-partner.example")
        self.assertEqual((user["fullName"], user["role"]), ("Max Muster, Partner GmbH", "administrator"))
        me = self.client.get("/api/v1/auth/me", headers=self._auth_headers(first.json()["token"]))
        self.assertEqual(me.json()["user"]["id"], user["id"])
        again = self._open(ticket(email="new@partner.example", name="Max Neu")).json()["user"]
        self.assertEqual((again["id"], again["name"], again["fullName"]), (user["id"], user["name"], "Max Neu"))
        other = self._open(ticket(sub="u2")).json()["user"]
        self.assertEqual(other["name"], "portal.max-partner.example-2")

    def test_no_password_signs_that_user_in(self) -> None:
        name = self._open(ticket()).json()["user"]["name"]
        for password in ("", "None", "portal"):
            self.assertEqual(self._login(name, password).status_code, 401)

    def test_a_ticket_works_once(self) -> None:
        value = ticket()
        self.assertEqual(self._open(value).status_code, 200)
        self._assert_refused(value)

    def test_the_customer_decides_about_the_user(self) -> None:
        user_id = self._open(ticket()).json()["user"]["id"]
        USERS[user_id] = {**USERS[user_id], "role": "auditor"}
        self.assertEqual(self._open(ticket()).json()["user"]["role"], "auditor")
        USERS[user_id] = {**USERS[user_id], "enabled": False}
        response = self._open(ticket())
        self.assertEqual((response.status_code, response.json()["error"]["code"]), (403, "account_disabled"))

    def test_the_audit_log_names_the_user_and_the_portal(self) -> None:
        self._open(ticket())
        records = self.client.get(
            "/api/v1/audit?function_id=auth.login", headers=self._auth_headers(self._login().json()["token"])
        ).json()["items"]
        record = next(item for item in records if item["user"] == "portal.max-partner.example")
        self.assertEqual((record["result"], record["details"]), ("allowed", {"portal": True}))

    def test_what_is_not_for_this_server_or_not_from_the_portal_is_refused(self) -> None:
        now = int(time.time())
        value = ticket()
        payload, signature = value.split(".")
        for name, refused in {
            "another instance": ticket(aud="https://other.example.com"),
            "another key": ticket(Ed25519PrivateKey.generate()),
            "another purpose": ticket(context=b""),
            "expired": ticket(iat=now - 61, exp=now - 1),
            "too long": ticket(exp=now + 3600),
            "from the future": ticket(iat=now + 40, exp=now + 90),
            "no number": ticket(jti=None),
            "a truth as a time": ticket(iat=True),
            "no user": ticket(sub=""),
            "changed": f"{_text(base64.urlsafe_b64decode(payload + '==') + b' ')}.{signature}",
            "no signature": payload,
            "not base64": "ü.ü",
            "empty": "",
        }.items():
            with self.subTest(name):
                self._assert_refused(refused)
        self.assertEqual(len(USERS), 1)

    def test_no_first_user_is_made_with_the_default_password(self) -> None:
        USERS.clear()
        auth_service.bootstrap_admin_if_needed()
        self.assertEqual(len(USERS), 0)

    def test_a_server_without_a_portal_takes_no_ticket(self) -> None:
        with patch.dict("os.environ", {"ABR_PORTAL_PUBLIC_KEY": ""}):
            self.assertEqual(self._open(ticket()).status_code, 404)

    def test_the_key_is_checked_at_the_start(self) -> None:
        for settings in ({"ABR_PORTAL_PUBLIC_KEY": "abc"}, {"ABR_EDITION": "appliance"}):
            with self.subTest(settings), patch.dict("os.environ", settings), self.assertRaises(RuntimeError):
                portal_sign_in.public_key()


if __name__ == "__main__":
    unittest.main()
