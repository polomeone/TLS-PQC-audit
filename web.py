#!/usr/bin/env python3
import ipaddress
import re
import socket
import threading
import time
from collections import defaultdict
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
import uvicorn

from pqc_audit import check_domain

app = FastAPI(title="TLS PQC, P-256 & ECH Auditor")

RATE_LIMIT = 15
request_log = defaultdict(list)

MAX_CONCURRENT_SCANS = 3
scan_semaphore = threading.BoundedSemaphore(MAX_CONCURRENT_SCANS)

DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?::\d{1,5})?$")


def get_client_ip(request: Request) -> str:
    xff = request.headers.get("X-Forwarded-For")
    if xff:
        return xff.split(",")[0].strip()
    return request.headers.get("X-Real-IP") or (request.client.host if request.client else "unknown")


def check_rate_limit(ip: str):
    now = time.time()
    recent = [t for t in request_log.get(ip, []) if now - t < 60]
    if not recent:
        request_log.pop(ip, None)
    if len(recent) >= RATE_LIMIT:
        raise HTTPException(status_code=429, detail="Rate limit exceeded. Please wait a minute.")
    recent.append(now)
    request_log[ip] = recent


def validate_public_host(clean_target: str):
    host = clean_target.split(":")[0]
    if host in ("localhost", "ip6-localhost") or host.endswith((".local", ".internal", ".localhost")):
        raise HTTPException(status_code=400, detail="Local and private addresses are not allowed")
    try:
        addr_info = socket.getaddrinfo(host, None)
        for item in addr_info:
            ip = ipaddress.ip_address(item[4][0])
            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_reserved
                or ip.is_multicast
                or ip.is_unspecified
            ):
                raise HTTPException(status_code=400, detail="Local and private IP addresses are not allowed")
    except socket.gaierror:
        raise HTTPException(status_code=400, detail="Domain not found (DNS resolution failed)")


HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>TLS Post-Quantum, P-256 & ECH Auditor</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace; background: #0d1117; color: #c9d1d9; margin: 0; padding: 2rem; display: flex; justify-content: center; }
  .box { max-width: 820px; width: 100%; }
  .header { display: flex; justify-content: space-between; align-items: baseline; gap: 1rem; flex-wrap: wrap; }
  h1 { color: #58a6ff; font-size: 1.5rem; margin-bottom: 0.3rem; }
  .gh-link { color: #8b949e; text-decoration: none; font-size: 0.9rem; border: 1px solid #30363d; padding: 4px 10px; border-radius: 6px; }
  .gh-link:hover { color: #fff; border-color: #58a6ff; }
  p.sub { color: #8b949e; font-size: 0.9rem; margin-top: 0.2rem; }
  .form { display: flex; gap: 10px; margin: 1.5rem 0; }
  input { flex: 1; padding: 12px 16px; border-radius: 6px; border: 1px solid #30363d; background: #161b22; color: #fff; font-size: 1rem; outline: none; }
  input:focus { border-color: #58a6ff; }
  button { padding: 12px 24px; border-radius: 6px; border: none; background: #238636; color: #fff; font-weight: bold; font-size: 1rem; cursor: pointer; }
  button:hover { background: #2ea043; }
  button:disabled { background: #30363d; cursor: wait; }
  .presets { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 1.5rem; }
  .chip { background: #21262d; border: 1px solid #30363d; color: #8b949e; padding: 4px 10px; border-radius: 12px; font-size: 0.8rem; cursor: pointer; }
  .chip:hover { color: #fff; border-color: #58a6ff; }
  .card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 1.5rem; display: none; }
  .row { display: flex; justify-content: space-between; padding: 10px 0; border-bottom: 1px solid #21262d; gap: 1rem; }
  .row:last-child { border-bottom: none; }
  .label { color: #8b949e; }
  .val { font-weight: bold; text-align: right; }
  .ok { color: #3fb950; }
  .warn { color: #d29922; }
  .crit { color: #f85149; }
</style>
</head>
<body>
<div class="box">
  <div class="header">
    <h1>TLS Post-Quantum, P-256 & ECH Auditor</h1>
    <a class="gh-link" href="https://github.com/polomeone/TSL-PQC-audit" target="_blank" rel="noopener">GitHub / CLI ↗</a>
  </div>
  <p class="sub">Check ML-KEM-768 post-quantum key exchange, legacy ECDSA P-256 certificates (March 2027 deadline), and Encrypted Client Hello.</p>

  <div class="form">
    <input type="text" id="domain" placeholder="e.g. crypto.cloudflare.com" onkeydown="if(event.key==='Enter') scan()">
    <button id="btn" onclick="scan()">Scan</button>
  </div>

  <div class="presets">
    <span class="chip" onclick="quick('crypto.cloudflare.com')">crypto.cloudflare.com</span>
    <span class="chip" onclick="quick('google.com')">google.com</span>
    <span class="chip" onclick="quick('github.com')">github.com</span>
    <span class="chip" onclick="quick('sberbank.ru')">sberbank.ru</span>
    <span class="chip" onclick="quick('yandex.ru')">yandex.ru</span>
  </div>

  <div class="card" id="result"></div>
</div>

<script>
function quick(d) {
  document.getElementById('domain').value = d;
  scan();
}

async function scan() {
  const input = document.getElementById('domain');
  const btn = document.getElementById('btn');
  const card = document.getElementById('result');
  const domain = input.value.trim().replace(/^https?:\/\//, '').split('/')[0];
  if (!domain) return;

  btn.disabled = true;
  btn.textContent = 'Scanning...';
  card.style.display = 'none';

  try {
    const res = await fetch('/api/scan?domain=' + encodeURIComponent(domain));
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Request failed');

    const pqcClass = data.pqc_ready ? 'ok' : 'crit';
    const p256Class = data.has_p256 ? 'warn' : 'ok';
    const vClass = data.verdict.startsWith('READY') ? 'ok' : (data.verdict.startsWith('WARN') ? 'warn' : 'crit');
    const chain = (data.chain_certs && data.chain_certs.length) ? ' → ' + data.chain_certs.join(', ') : '';

    card.innerHTML = `
      <div class="row"><span class="label">Target</span><span class="val">${data.target} (${data.tls_version})</span></div>
      <div class="row"><span class="label">Key Exchange (KEX)</span><span class="val ${pqcClass}">${data.key_exchange}</span></div>
      <div class="row"><span class="label">Post-Quantum Protection (PQC)</span><span class="val ${pqcClass}">${data.pqc_ready ? 'YES (ML-KEM)' : 'NO'}</span></div>
      <div class="row"><span class="label">Certificates (Leaf → Chain)</span><span class="val ${p256Class}">${data.leaf_cert}${chain}</span></div>
      <div class="row"><span class="label">Chain Size (MTU Risk)</span><span class="val ${data.mtu_warning ? 'warn' : ''}">${data.chain_bytes} B ${data.mtu_warning ? '(!)' : ''}</span></div>
      <div class="row"><span class="label">ECH (Encrypted Client Hello)</span><span class="val">${data.ech_status}</span></div>
      <div class="row"><span class="label">Verdict</span><span class="val ${vClass}">${data.verdict}</span></div>
    `;
    card.style.display = 'block';
  } catch (e) {
    card.innerHTML = `<div class="row"><span class="crit">${e.message}</span></div>`;
    card.style.display = 'block';
  } finally {
    btn.disabled = false;
    btn.textContent = 'Scan';
  }
}
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    ua = request.headers.get("User-Agent", "-")
    print(f"[VISIT] {get_client_ip(request)} | {ua}", flush=True)
    return HTML_PAGE


@app.get("/api/scan")
def api_scan(domain: str, request: Request):
    client_ip = get_client_ip(request)
    check_rate_limit(client_ip)

    clean = domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    if not DOMAIN_RE.match(clean):
        raise HTTPException(status_code=400, detail="Invalid domain name")

    validate_public_host(clean)

    if not scan_semaphore.acquire(timeout=5):
        raise HTTPException(status_code=503, detail="Server is busy with other scans, please try again in a few seconds.")
    try:
        print(f"[SCAN] {client_ip} -> {clean}", flush=True)
        return check_domain(clean, check_ech=True)
    finally:
        scan_semaphore.release()


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8080)
