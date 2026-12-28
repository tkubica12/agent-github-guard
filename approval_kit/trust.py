"""First registration is pinned in the consumer's private, conditionally updated store."""

import re
import secrets
import time

from .proof import (
    NONCE, TTL, SlowDown, digest, enrollment_nonce, google_claims, identifier,
    login_nonce, registered, require, site_origin,
)


class Trust:
    def __init__(self, store, *, origin, audience, app_id, owner, client_id, email):
        self.store = store
        self.origin = site_origin(origin)
        self.audience = identifier(audience)
        self.app_id = identifier(app_id)
        self.owner = identifier(owner)
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,200}", client_id) or not re.fullmatch(r"[^@\s]+@[^@\s]+", email):
            raise ValueError("Missing owner configuration")
        self.client_id = client_id
        self.email = email.lower()
        self.binding = [origin, audience, app_id, owner]
        self.key = "trust-" + digest(self.binding)

    def _check(self, record):
        require(record and record["settings"] == digest([self.client_id, self.email]))
        return record

    def anchor(self):
        return self._check(self.store.read(self.key)).get("credential")

    def sync(self, challenge, id_token, registration=None):
        """Call only on a separately authenticated, enrollment-only endpoint."""
        require(isinstance(challenge, str) and re.fullmatch(NONCE, challenge))

        def charge(current):
            now = int(time.time())
            recent = [t for t in current if now - t < 60]
            if len(recent) >= 20:
                raise SlowDown()
            return recent + [now]

        self.store.update("rate-" + self.key, charge, [])
        initial = {"issuer": secrets.token_urlsafe(32), "settings": digest([self.client_id, self.email])}
        if registration is None:
            nonce = login_nonce(self.origin, challenge)
            credential = None
        else:
            record = self._check(self.store.read(self.key))
            credential = registered(registration, challenge, self.origin)
            nonce = enrollment_nonce(self.binding, record["issuer"], credential, challenge)
        claims = google_claims(id_token, self.client_id, nonce)
        require(claims["email"] == self.email)
        identity = [claims["iss"], claims["sub"]]

        def transition(current):
            self._check(current)
            now = int(time.time())
            require(now < claims["expires"] and current.get("identity", identity) == identity)
            if "credential" in current:
                require(credential is None or current["credential"] == credential)
                return current
            pending = current.get("pending", {})
            if credential is None:
                if pending.get("login") == nonce and now < pending["expires"]:
                    return current
                pending = dict(login=nonce, challenge=secrets.token_urlsafe(32), expires=now + TTL)
                return dict(current, identity=identity, pending=pending)
            require(current["issuer"] == record["issuer"] and pending.get("challenge") == challenge
                    and now < pending["expires"])
            return dict(issuer=current["issuer"], settings=current["settings"], identity=identity, credential=credential)

        saved = self.store.update(self.key, transition, initial)
        if "credential" in saved:
            return dict(issuer=saved["issuer"], **saved["credential"])
        return dict(issuer=saved["issuer"], challenge=saved["pending"]["challenge"], expires=saved["pending"]["expires"])
