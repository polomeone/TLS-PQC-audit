#!/usr/bin/env python3
import re
import time
from collections import defaultdict
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
import uvicorn

# Импортируем твою готовую функцию проверки из pqc_audit.py
from pqc_audit import check_domain

app = FastAPI(title="TLS PQC & ECH Auditor")

# Простейший антиспам: макс 15 запросов в минуту с одного IP
RATE_LIMIT = 15
request_log = defaultdict(list)

DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?::\d{1,5})?$")


def check_rate_limit(ip: str):
    now = time.time()
    request_log[ip] = [t for t in request_log[ip] if now - t < 60]
    if len(request_log[ip]) >= RATE_LIMIT:
        raise HTTPException(status_code=429, detail="Слишком много запросов. Подожди минуту.")
    request_log[ip].append(now)


HTML_PAGE = """<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>TLS Post-Quantum, P-256 & ECH Auditor</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace; background: #0d1117; color: #c9d1d9; margin: 0; padding: 2rem; display: flex; justify-content: center; }
  .box { max-width: 820px; width: 100%; }
  h1 { color: #58a6ff; font-size: 1.5rem; margin-bottom: 0.3rem; }
  p.sub { color: #8b949e; font-size: 0.9rem; margin-top: 0; }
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
  .row { display: flex; justify-content: space-between; padding: 10px 0; border-bottom: 1px solid #21262d; }
  .row:last-child { border-bottom: none; }
  .label { color: #8b949e; }
  .val { font-weight: bold; }
  .ok { color: #3fb950; }
  .warn { color: #d29922; }
  .crit { color: #f85149; }
</style>
</head>
<body>
<div class="box">
  <h1>TLS Post-Quantum, P-256 & ECH Auditor</h1>
  <p class="sub">Проверка поддержки ML-KEM-768, уязвимых сертификатов ECDSA P-256 (дедлайн март 2027) и Encrypted Client Hello.</p>

  <div class="form">
    <input type="text" id="domain" placeholder="Например: crypto.cloudflare.com" onkeydown="if(event.key==='Enter') scan()">
    <button id="btn" onclick="scan()">Проверить</button>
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
  const domain = input.value.trim().replace(/^https?:\\/\\//, '').split('/')[0];
  if (!domain) return;

  btn.disabled = true;
  btn.textContent = 'Сканирую...';
  card.style.display = 'none';

  try {
    const res = await fetch('/api/scan?domain=' + encodeURIComponent(domain));
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Ошибка запроса');

    const pqcClass = data.pqc_ready ? 'ok' : 'crit';
    const p256Class = data.has_p256 ? 'warn' : 'ok';
    const vClass = data.verdict.startsWith('READY') ? 'ok' : (data.verdict.startsWith('WARN') ? 'warn' : 'crit');
    const chain = (data.chain_certs && data.chain_certs.length) ? ' → ' + data.chain_certs.join(', ') : '';

    card.innerHTML = `
      <div class="row"><span class="label">Цель</span><span class="val">${data.target} (${data.tls_version})</span></div>
      <div class="row"><span class="label">Обмен ключами (KEX)</span><span class="val ${pqcClass}">${data.key_exchange}</span></div>
      <div class="row"><span class="label">Постквантовая защита (PQC)</span><span class="val ${pqcClass}">${data.pqc_ready ? 'ДА (ML-KEM)' : 'НЕТ'}</span></div>
      <div class="row"><span class="label">Сертификаты (Leaf → Chain)</span><span class="val ${p256Class}">${data.leaf_cert}${chain}</span></div>
      <div class="row"><span class="label">Размер цепочки (MTU риск)</span><span class="val ${data.mtu_warning ? 'warn' : ''}">${data.chain_bytes} B ${data.mtu_warning ? '(!)' : ''}</span></div>
      <div class="row"><span class="label">ECH (Encrypted Client Hello)</span><span class="val">${data.ech_status}</span></div>
      <div class="row"><span class="label">Вердикт</span><span class="val ${vClass}">${data.verdict}</span></div>
    `;
    card.style.display = 'block';
  } catch (e) {
    card.innerHTML = `<div class="row"><span class="crit">${e.message}</span></div>`;
    card.style.display = 'block';
  } finally {
    btn.disabled = false;
    btn.textContent = 'Проверить';
  }
}
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return HTML_PAGE


@app.get("/api/scan")
def api_scan(domain: str, request: Request):
    client_ip = request.headers.get("X-Real-IP") or request.client.host
    check_rate_limit(client_ip)

    clean = domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    if not DOMAIN_RE.match(clean):
        raise HTTPException(status_code=400, detail="Некорректное имя домена")

    return check_domain(clean, check_ech=True)


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8080)
