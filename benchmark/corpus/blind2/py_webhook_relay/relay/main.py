import os

import httpx
from fastapi import FastAPI, Request

from relay.signing import sign

app = FastAPI()
SECRET = os.environ["WEBHOOK_SECRET"].encode()


@app.post("/events/{partner}")
async def forward(partner: str, request: Request):
    body = await request.body()
    async with httpx.AsyncClient(timeout=5) as client:
        r = await client.post(os.environ[f"PARTNER_{partner.upper()}_URL"], content=body,
                              headers={"X-Relay-Signature": sign(SECRET, body)})
    return {"status": r.status_code}
