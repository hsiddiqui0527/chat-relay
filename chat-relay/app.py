import os, requests
from fastapi import FastAPI, Request, HTTPException

CHAT_WEBHOOK_URL = os.environ["CHAT_WEBHOOK_URL"]  # Google Chat Incoming Webhook URL
VERIFY_TOKEN = os.getenv("VERIFY_TOKEN")           # optional header for simple auth

app = FastAPI()

@app.get("/healthz")
def health():
    return {"status": "ok"}

@app.post("/")
async def relay(req: Request):
    if VERIFY_TOKEN and req.headers.get("x-verify-token") != VERIFY_TOKEN:
        raise HTTPException(status_code=401, detail="unauthorized")

    payload = await req.json() or {}
    incident = payload.get("incident", {})
    summary  = incident.get("summary", "Monitoring alert")
    url      = incident.get("url", "")
    state    = incident.get("state", "open")
    policy   = incident.get("policy_name", "Alerting policy")
    resource = incident.get("resource_name", "")

    msg = {
        "text": (
            f"⚠️ *{policy}* ({state})\n"
            f"• {summary}\n"
            f"• Resource: `{resource}`\n"
            f"<{url}|View in Cloud Monitoring>"
        )
    }

    r = requests.post(CHAT_WEBHOOK_URL, json=msg, timeout=10)
    r.raise_for_status()
    return {"ok": True}
