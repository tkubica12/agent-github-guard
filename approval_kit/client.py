"""AuthZEN enforcement point. Neither a task status nor a remote decision is sufficient."""

import json
import re
import secrets
import time

from .proof import (
    ID, TTL, Busy, SlowDown, digest, fetch, identifier, require, service_url, timestamp, verify_proof,
)

EVALUATE = "/access/v1/evaluation"
REQUESTS = "/access/v1/requests"
INTERVAL = 5


class Client:
    def __init__(self, trust, *, token, resource_type, resource_id, base_url=None):
        self.trust = trust
        self.token = token
        if not callable(token) and not (isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token)):
            raise ValueError("Invalid backend credential")
        self.base = service_url(base_url if base_url is not None else trust.origin, local=not callable(token))
        self.resource = {"type": identifier(resource_type), "id": identifier(resource_id)}
        self.key = "request-" + digest([trust.binding, self.resource])

    def _call(self, path, body=None, *, key=None):
        token = self.token() if callable(self.token) else self.token
        require(isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9_.-]{32,16384}", token))
        headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body, allow_nan=False).encode()
        if key:
            headers["Idempotency-Key"] = key
        return fetch(self.base + path, data=data, headers=headers, status=202 if key else 200)

    def _task(self, reply, request_id, expires):
        task = reply.get("task")
        require(isinstance(task, dict) and task.get("id") == request_id)
        require(task.get("status_endpoint") == self.trust.origin + REQUESTS + "/" + request_id)
        require(task.get("expires_at") == timestamp(expires))
        return task

    def prepare(self, caller, scope, *, operation, purpose):
        require(caller and isinstance(scope, dict))
        # Freeze the consumer's own snapshot before sending anything to the Kit.
        scope = json.loads(json.dumps(scope, allow_nan=False))
        subject = {"type": "principal", "id": digest(caller)}
        detail = {"type": identifier(operation), "parameters": scope}
        context = dict(app_id=self.trust.app_id, audience=self.trust.audience, owner=self.trust.owner,
                       purpose=identifier(purpose), authorization_details=[detail])
        proposal = dict(subject=subject, action={"name": operation}, resource=self.resource, context=context)
        fingerprint = digest(proposal)

        def issue(current):
            now = int(time.time())
            if "evaluation" in current and now < current["expires"]:
                if current["fingerprint"] != fingerprint:
                    raise Busy()
                return current
            recent = [t for t in current.get("issued", []) if now - t < 900]
            if len(recent) >= 3:
                raise SlowDown()
            request_id = secrets.token_urlsafe(24)
            ctx = dict(context, request_id=request_id, expires=now + TTL)
            return dict(evaluation=dict(proposal, context=ctx), fingerprint=fingerprint,
                        id=request_id, expires=ctx["expires"], issued=recent + [now])

        item = self.trust.store.update(self.key, issue, {})
        evaluation = item["evaluation"]
        key, expires = item["id"], item["expires"]
        result = self._call(EVALUATE, evaluation)
        ctx = result.get("context")
        require(result.get("decision") is False and isinstance(ctx, dict))
        hint = ctx.get("access_request")
        require(isinstance(hint, dict) and hint.get("expires_at") == timestamp(expires))
        require(hint.get("endpoint") == self.trust.origin + REQUESTS and ctx.get("reason") == "approval_required")
        denial = dict(evaluation_id=ctx.get("evaluation_id"), reason=ctx["reason"], expires_at=hint["expires_at"])
        require(isinstance(denial["evaluation_id"], str) and re.fullmatch(ID, denial["evaluation_id"]))
        reply = self._call(REQUESTS, dict(evaluation, denial=denial), key=key)
        task = self._task(reply, key, expires)
        require(task.get("status") in ("pending", "approved") and time.time() < expires)
        display = task.get("display")
        require(isinstance(display, dict) and isinstance(display.get("user_code"), str))
        code = display["user_code"]
        require(re.fullmatch(r"[A-Z2-9]{4}-[A-Z2-9]{4}", code))
        return dict(status="pending", request_id=key, user_code=code, verification_uri=self.trust.origin + "/",
                    expires_at=timestamp(expires), interval=INTERVAL)

    def claim(self, caller, request_id, *, operation, purpose):
        require(caller and isinstance(request_id, str) and re.fullmatch(ID, request_id))
        binding = digest([digest(caller), operation, purpose])

        def finish(current, status):
            return dict(id=request_id, status=status, binding=binding, issued=current["issued"])

        def poll(current):
            require(current.get("id") == request_id)
            if "status" in current:
                require(current["binding"] == binding)
                return current
            evaluation = current["evaluation"]
            ctx = evaluation["context"]
            require(evaluation["subject"]["id"] == digest(caller) and evaluation["action"]["name"] == operation
                    and ctx["purpose"] == purpose)
            now = int(time.time())
            if now >= current["expires"]:
                return finish(current, "expired")
            if now < current.get("next_poll", 0):
                raise SlowDown()
            return dict(current, next_poll=now + INTERVAL)

        item = self.trust.store.update(self.key, poll, {})
        if "status" in item:
            return item["status"], None
        evaluation, expires = item["evaluation"], item["expires"]
        reply = self._call(REQUESTS + "/" + request_id)
        task = self._task(reply, request_id, expires)
        status = task.get("status")
        if status == "pending":
            return "pending", None
        require(status in ("approved", "denied", "expired"))
        if status == "approved":
            result = reply.get("result")
            require(isinstance(result, dict) and result.get("mode") == "reevaluate")
            approval = result.get("approval")
            require(isinstance(approval, dict) and approval.get("approved_until") == timestamp(expires))
            require(isinstance(approval.get("id"), str) and re.fullmatch(ID, approval["id"]))
            new_context = dict(evaluation["context"], approval=approval)
            decision = self._call(EVALUATE, dict(evaluation, context=new_context))
            require(decision.get("decision") is True and isinstance(decision.get("context"), dict))
            verify_proof(self.trust.origin, evaluation, decision["context"].get("proof"), self.trust.anchor())

        def consume(current):
            # On a CAS retry a winner may already have erased this snapshot.
            require(current.get("id") == request_id and digest(current.get("evaluation")) == digest(evaluation))
            require(time.time() < expires)
            return finish(current, "consumed" if status == "approved" else status)

        self.trust.store.update(self.key, consume, {})
        if status == "approved":
            require(time.time() < expires)
            return evaluation["context"]["authorization_details"][0]["parameters"], expires
        return status, None
