"""Patchwright web console on http://127.0.0.1:8112 (loopback only)."""

import os
import secrets
import threading
import time
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parent
os.chdir(ROOT)
from patchwright import engine  # noqa: E402

JOBS = {}
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
app.mount("/static", StaticFiles(directory="static"))


@app.middleware("http")
async def guard(request: Request, call_next):
    h = request.headers
    if h.get("sec-fetch-site") in {"cross-site", "same-site"} or (
        "origin" in h and h["origin"] != "http://" + h["host"]
    ):
        return PlainTextResponse("Only same-origin requests are accepted.", 403)
    r = await call_next(request)
    r.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
    )
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Referrer-Policy"] = "no-referrer"
    return r


class Req(BaseModel):
    target: str
    ai: bool = False


def start(fn):
    jid = secrets.token_urlsafe(8)
    JOBS[jid] = {"state": "running", "log": [], "t": time.time()}

    def go():
        try:
            JOBS[jid]["result"] = fn(JOBS[jid]["log"].append)
            JOBS[jid]["state"] = "done"
        except Exception as e:
            JOBS[jid]["state"] = "error"
            JOBS[jid]["error"] = str(e)[:500]

    threading.Thread(target=go, daemon=True).start()
    return jid


@app.get("/", response_class=HTMLResponse)
def index():
    return (ROOT / "pages" / "index.html").read_text(encoding="utf-8")


@app.post("/api/scan")
def run(r: Req):
    t = r.target.strip()
    if t == "sample":
        t = str(ROOT / "samples" / "flaskshop")
    return {"job": start(lambda log: engine.run(t, r.ai, log))}


@app.get("/api/status")
def status():
    return {"ai": bool(os.environ.get("PATCHWRIGHT_AI_KEY"))}


@app.get("/api/job/{jid}")
def job(jid: str):
    j = JOBS.get(jid)
    if not j:
        raise HTTPException(404)
    return j


if __name__ == "__main__":
    print("Patchwright → http://127.0.0.1:8112")
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=int(os.environ.get("PATCHWRIGHT_PORT", "8112")),
        log_level="warning",
    )
