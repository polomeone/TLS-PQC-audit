# TLS Post-Quantum (PQC), ECDSA P-256 & ECH Auditor

[English](#english) | [Русский](#русский)

---

## English

A lightweight CLI and web auditing tool to inspect TLS 1.3 configurations for **Post-Quantum Cryptography (ML-KEM)** readiness, legacy **ECDSA P-256** certificates (ahead of the March 2027 deprecation deadline), certificate chain MTU overhead, and **Encrypted Client Hello (ECH)** support.

🔗 **Live Site:** [https://pqc.polome.top](https://pqc.polome.top)

### Features

* **Post-Quantum Key Exchange (KEX) Check:** Detects hybrid post-quantum key exchange groups such as `X25519MLKEM768` vs classical `X25519` / `secp256r1`.
* **Certificate Curve Audit:** Inspects the full certificate chain (`Leaf → Intermediate → Root`) to flag `ECDSA P-256` keys and verify migration to `P-384` / `RSA`.
* **Handshake MTU Risk Analysis:** Calculates total certificate chain size in bytes to warn about potential initial congestion window (`initcwnd`) fragmentation overhead.
* **Encrypted Client Hello (ECH) Probe:** Queries DNS `HTTPS` (Type 65) records for `ech` / `echconfig` parameters and tests TLS ECH / GREASE acceptance.
* **Flexible CLI Modes:** Supports interactive mode, single/multiple targets, file input (`-f`), stdin pipes, and automatic subdomain discovery via `crt.sh` (`-s`).
* **Hardened Web UI & API:** Includes SSRF protection (blocks private/loopback IP ranges), per-IP rate limiting, and concurrency semaphores.

### Local Setup (Without Docker)

Requires Python 3.10+ and `openssl` 3.2+ (for hybrid ML-KEM support).

```bash
git clone [https://github.com/polomeone/TSL-PQC-audit.git](https://github.com/polomeone/TSL-PQC-audit.git)
cd TSL-PQC-audit

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### CLI Usage

```bash
# Interactive mode (menu selection)
python3 pqc_audit.py

# Single or multiple domains
python3 pqc_audit.py crypto.cloudflare.com
python3 pqc_audit.py google.com github.com cloudflare.com

# Batch scan from a text file (one domain per line) or stdin pipe
python3 pqc_audit.py -f domains.txt
cat domains.txt | python3 pqc_audit.py

# Discover and audit subdomains via crt.sh
python3 pqc_audit.py -s example.com

# Save JSON report to a custom path and skip ECH probe for faster scanning
python3 pqc_audit.py -f domains.txt -o report.json --no-ech
```

### Running Web UI Locally

```bash
python3 web.py
```

The web interface will be available at `http://127.0.0.1:8080`.

### Self-Hosting with Docker

```bash
git clone [https://github.com/polomeone/TSL-PQC-audit.git](https://github.com/polomeone/TSL-PQC-audit.git)
cd TSL-PQC-audit
docker build -t pqc-audit .
docker run -d --name pqc-web --restart unless-stopped -p 127.0.0.1:8080:8080 pqc-audit
```

The FastAPI service listens on `127.0.0.1:8080` and can be placed behind Caddy or Nginx with TLS 1.3 and `P-384` certificates.

---

## Русский

Лёгкий CLI-инструмент и веб-сервис для аудита конфигураций TLS 1.3: проверка готовности к **постквантовой криптографии (ML-KEM)**, поиск устаревающих сертификатов **ECDSA P-256** (к дедлайну отказа в марте 2027 года), оценка размера цепочки сертификатов (риск фрагментации MTU) и проверка поддержки **Encrypted Client Hello (ECH)**.

🔗 **Демо-сайт:** [https://pqc.polome.top](https://pqc.polome.top)

### Возможности

* **Проверка постквантового обмена ключами (KEX):** определяет гибридные постквантовые группы вроде `X25519MLKEM768` в сравнении с классическими `X25519` / `secp256r1`.
* **Аудит кривых сертификатов:** проверяет всю цепочку (`Leaf → Intermediate → Root`) на наличие ключей `ECDSA P-256` и подтверждает переход на `P-384` / `RSA`.
* **Анализ риска MTU при рукопожатии:** подсчитывает общий вес цепочки сертификатов в байтах и предупреждает о возможном выходе за пределы начального окна передачи (`initcwnd`).
* **Проверка Encrypted Client Hello (ECH):** запрашивает DNS-записи типа `HTTPS` (Type 65) на наличие параметров `ech` / `echconfig` и проверяет поддержку ECH / GREASE со стороны сервера.
* **Гибкие режимы CLI:** интерактивное меню, проверка одного или нескольких доменов, загрузка списком из файла (`-f`), чтение из `stdin` и поиск поддоменов через `crt.sh` (`-s`).
* **Защищённый веб-интерфейс и API:** встроенная защита от SSRF (блокировка локальных и приватных IP-диапазонов), ограничение частоты запросов по IP (rate limit) и семафор на одновременные проверки.

### Локальная установка (без Docker)

Требуется Python 3.10+ и `openssl` версии 3.2 или новее (для поддержки гибридного ML-KEM).

```bash
git clone [https://github.com/polomeone/TSL-PQC-audit.git](https://github.com/polomeone/TSL-PQC-audit.git)
cd TSL-PQC-audit

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Запуск из командной строки (CLI)

```bash
# Интерактивный режим (выбор режима в меню)
python3 pqc_audit.py

# Проверка одного или нескольких доменов
python3 pqc_audit.py crypto.cloudflare.com
python3 pqc_audit.py google.com github.com cloudflare.com

# Массовая проверка списком из файла или через pipe
python3 pqc_audit.py -f domains.txt
cat domains.txt | python3 pqc_audit.py

# Поиск и проверка поддоменов через crt.sh
python3 pqc_audit.py -s example.com

# Сохранение JSON-отчёта в указанный файл и быстрый скан без проверки ECH
python3 pqc_audit.py -f domains.txt -o report.json --no-ech
```

### Локальный запуск веб-интерфейса

```bash
python3 web.py
```

Веб-интерфейс откроется по адресу `http://127.0.0.1:8080`.

### Развёртывание через Docker

```bash
git clone [https://github.com/polomeone/TSL-PQC-audit.git](https://github.com/polomeone/TSL-PQC-audit.git)
cd TSL-PQC-audit
docker build -t pqc-audit .
docker run -d --name pqc-web --restart unless-stopped -p 127.0.0.1:8080:8080 pqc-audit
```

Сервис FastAPI слушает порт `127.0.0.1:8080` и легко закрывается реверс-прокси (Caddy или Nginx) с TLS 1.3 и сертификатами `P-384`.
