import json
import os
import urllib.request

from webhooks.signing import WebhookSigner

signer = WebhookSigner(bytes.fromhex(os.environ["WEBHOOK_KEY_HEX"]))


def send(url: str, event: dict) -> int:
    body = json.dumps(event).encode()
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("X-Signature", signer.header_for(body))
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status
