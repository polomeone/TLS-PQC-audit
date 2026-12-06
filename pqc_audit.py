#!/usr/bin/env python3
import argparse
import concurrent.futures
import json
import re
import subprocess
import sys
import urllib.request
import socket
import struct
from pathlib import Path
from rich.console import Console
from rich.prompt import Prompt
from rich.table import Table

console = Console()

CURVE_ALIASES = {
    "prime256v1": "P-256",
    "secp256r1": "P-256",
    "P-256": "P-256",
    "secp384r1": "P-384",
    "P-384": "P-384",
    "secp521r1": "P-521",
    "P-521": "P-521",
    "secp256k1": "secp256k1",
}

def check_dns_ech(domain: str) -> str:
    """Точно проверяет наличие SvcParam ECH (key=5) в DNS HTTPS-записи (тип 65)."""
    # Формируем стандартный бинарный DNS-запрос типа HTTPS (65)
    tx_id = b"\x12\x34"
    flags = b"\x01\x00"  # Standard query, recursion desired
    counts = b"\x00\x01\x00\x00\x00\x00\x00\x00"
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    qtype_qclass = struct.pack("!HH", 65, 1)  # TYPE=HTTPS (65), CLASS=IN (1)
    dns_query = tx_id + flags + counts + qname + qtype_qclass

    doh_urls = [
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/dns-query",
    ]

    for url in doh_urls:
        try:
            req = urllib.request.Request(
                url,
                data=dns_query,
                headers={
                    "Content-Type": "application/dns-message",
                    "Accept": "application/dns-message",
                    "User-Agent": "pqc-audit/0.5",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=4) as resp:
                wire = resp.read()
                if len(wire) < 12:
                    continue
                ancount = struct.unpack("!H", wire[6:8])[0]
                if ancount == 0:
                    return "NONE"

                # Пропускаем секцию Question
                offset = 12
                while offset < len(wire) and wire[offset] != 0:
                    if (wire[offset] & 0xC0) == 0xC0:
                        offset += 2
                        break
                    offset += wire[offset] + 1
                else:
                    offset += 1
                offset += 4  # QTYPE + QCLASS

                # Читаем секцию Answer
                for _ in range(ancount):
                    if offset >= len(wire):
                        break
                    # Имя ответа (обычно указатель 0xC00C)
                    if (wire[offset] & 0xC0) == 0xC0:
                        offset += 2
                    else:
                        while offset < len(wire) and wire[offset] != 0:
                            offset += wire[offset] + 1
                        offset += 1

                    if offset + 10 > len(wire):
                        break
                    rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", wire[offset : offset + 10])
                    offset += 10
                    rdata = wire[offset : offset + rdlength]
                    offset += rdlength

                    if rtype == 65 and len(rdata) > 3:
                        # Внутри HTTPS RDATA: 2 байта SvcPriority + TargetName (0x00 если корень)
                        pos = 2
                        while pos < len(rdata) and rdata[pos] != 0:
                            pos += rdata[pos] + 1
                        pos += 1  # пропускаем завершающий 0x00 TargetName

                        # Читаем SvcParams: [Key (2B)][Len (2B)][Val (Len B)]
                        while pos + 4 <= len(rdata):
                            pkey, plen = struct.unpack("!HH", rdata[pos : pos + 4])
                            if pkey == 5:  # Key 5 = ech (RFC 9460)
                                return "PUBLISHED"
                            pos += 4 + plen
                return "NONE"
        except Exception:
            continue

    return "DNS_ERR"


def _build_ech_grease_client_hello(domain: str) -> bytes:
    """Собирает минимальный TLS 1.3 ClientHello с расширением ECH GREASE (0xfe0d)."""
    sni_bytes = domain.encode("ascii")
    # SNI extension (0x0000)
    sni_entry = b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
    sni_ext_data = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = b"\x00\x00" + struct.pack("!H", len(sni_ext_data)) + sni_ext_data

    # Supported Versions extension (0x002b): TLS 1.3 (0x0304)
    sv_ext = b"\x00\x2b\x00\x03\x02\x03\x04"

    # ECH GREASE extension (0xfe0d): client_hello_type=0 (outer), cipher_suite=0x0001/0x0001, config_id=0x42, enc(32B), payload(64B)
    ech_body = (
        b"\x00"
        + b"\x00\x01\x00\x01"
        + b"\x42"
        + struct.pack("!H", 32) + (b"\x11" * 32)
        + struct.pack("!H", 64) + (b"\x22" * 64)
    )
    ech_ext = b"\xfe\x0d" + struct.pack("!H", len(ech_body)) + ech_body

    extensions = sni_ext + sv_ext + ech_ext
    # ClientHello body: TLS 1.2 legacy (0x0303) + 32B random + 0B session_id + 1 cipher (TLS_AES_128_GCM_SHA256) + 1 comp + exts
    ch_body = (
        b"\x03\x03"
        + (b"\xaa" * 32)
        + b"\x00"
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + len(ch_body).to_bytes(3, "big") + ch_body
    # TLS Record header: Handshake (0x16), Legacy TLS 1.0 (0x0301)
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def test_ech_handshake(domain: str, port: int) -> str:
    """Отправляет сырой TLS 1.3 ClientHello с расширением 0xfe0d и смотрит, режет ли его DPI."""
    payload = _build_ech_grease_client_hello(domain)
    try:
        with socket.create_connection((domain, port), timeout=4) as sock:
            sock.settimeout(4)
            sock.sendall(payload)
            resp = sock.recv(64)
            if not resp:
                return "RST/DROPPED"
            # Первый байт 0x16 (ServerHello) или 0x15 (TLS Alert) означает, что пакет дошел до сервера
            if resp[0] in (0x16, 0x15):
                return "PASS"
            return "UNKNOWN_RESP"
    except socket.timeout:
        return "DPI_BLOCK/TIMEOUT"
    except ConnectionResetError:
        return "DPI_RST"
    except Exception:
        return "ERR"

def parse_cert_algo(pem: str) -> str:
    """Извлекает читаемое имя алгоритма/кривой из одного PEM-сертификата."""
    proc = subprocess.run(
        ["openssl", "x509", "-noout", "-text"],
        input=pem.encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    text = proc.stdout.decode("utf-8", errors="ignore")

    if "rsaEncryption" in text:
        bits_match = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", text)
        bits = bits_match.group(1) if bits_match else ""
        return f"RSA-{bits}" if bits else "RSA"

    curve_matches = re.findall(r"(?:ASN1 OID|NIST CURVE):\s*(\S+)", text)
    for c in curve_matches:
        if c in CURVE_ALIASES:
            return CURVE_ALIASES[c]
    if curve_matches:
        return curve_matches[0]

    if "ML-DSA" in text or "Dilithium" in text:
        return "ML-DSA (PQC)"

    return "Other"


def check_domain(target: str, check_ech: bool = True) -> dict:
    """Полная проверка одного домена: PQC KEX, цепочка сертификатов, MTU и ECH."""
    raw = target.strip().replace("https://", "").replace("http://", "").split("/")[0]
    port = 443
    if ":" in raw:
        domain, port_str = raw.split(":", 1)
        port = int(port_str)
    else:
        domain = raw

    result = {
        "target": f"{domain}:{port}",
        "status": "ERROR",
        "tls_version": "-",
        "key_exchange": "-",
        "pqc_ready": False,
        "leaf_cert": "-",
        "chain_certs": [],
        "has_p256": False,
        "chain_bytes": 0,
        "mtu_warning": False,
        "ech_status": "-",
        "verdict": "Connection failed",
    }

    # 1. Основной запрос с приоритетом X25519MLKEM768 и классическим фолбэком
    cmd = [
        "openssl",
        "s_client",
        "-connect",
        f"{domain}:{port}",
        "-servername",
        domain,
        "-groups",
        "X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1:secp384r1",
        "-showcerts",
        "-tlsextdebug",
    ]

    try:
        proc = subprocess.run(
            cmd,
            input=b"",
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=8,
        )
        output = proc.stdout.decode("utf-8", errors="ignore")
    except subprocess.TimeoutExpired:
        result["verdict"] = "Timeout (DPI/Firewall drop)"
        return result
    except FileNotFoundError:
        console.print("[bold red]Ошибка: openssl не найден в системе![/bold red]")
        sys.exit(1)

    if "CONNECTED" not in output or "Protocol" not in output:
        return result

    result["status"] = "OK"

    # Версия TLS
    tls_match = re.search(r"Protocol\s*:\s*(\S+)", output)
    if tls_match:
        result["tls_version"] = tls_match.group(1)

    # Определяем группу обмена ключами (учитываем все форматы вывода OpenSSL 3.x)
    kex_match = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", output)
    if not kex_match:
        kex_match = re.search(r"Server Temp Key:\s*([^\n]+)", output)
    if not kex_match:
        # Ищем в TLS-расширении key_share (код 0x0033 / 51) при -tlsextdebug
        ks_match = re.search(
            r"extension \"key_share\".*?group:\s*(\S+)", output, re.DOTALL | re.IGNORECASE
        )
        if ks_match:
            kex_match = ks_match

    if kex_match:
        kex = kex_match.group(1).strip().rstrip(",")
        # Нормализуем названия классических групп
        kex = kex.replace("ECDH, prime256v1, 256 bits", "P-256")
        kex = kex.replace("X25519, 253 bits", "X25519")
        result["key_exchange"] = kex
        if "MLKEM" in kex.upper() or "KYBER" in kex.upper():
            result["pqc_ready"] = True
    else:
        # Если TLS 1.3 есть, но OpenSSL скрыл имя классической группы без расширенного дебага
        if result["tls_version"] == "TLSv1.3":
            result["key_exchange"] = "X25519/Classical"

    # Разбираем сертификаты: первый в списке — Leaf, остальные — Intermediate/Chain
    pems = re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        output,
        re.DOTALL,
    )

    total_bytes = 0
    parsed_algos = []
    for pem in pems:
        total_bytes += len(pem.encode("utf-8"))
        parsed_algos.append(parse_cert_algo(pem))

    result["chain_bytes"] = total_bytes
    if total_bytes > 4000:
        result["mtu_warning"] = True

    if parsed_algos:
        result["leaf_cert"] = parsed_algos[0]
        # Уникальные алгоритмы промежуточных сертификатов с сохранением порядка
        chain_unique = list(dict.fromkeys(parsed_algos[1:]))
        result["chain_certs"] = chain_unique

    if "P-256" in parsed_algos:
        result["has_p256"] = True

    # 2. Проверка ECH (DNS + сетевой тест)
    if check_ech:
        dns_ech = check_dns_ech(domain)
        net_ech = test_ech_handshake(domain, port)
        if net_ech == "DPI_BLOCK/TIMEOUT":
            result["ech_status"] = f"{dns_ech} / DPI BLOCKED"
        elif dns_ech == "PUBLISHED" and net_ech == "PASS":
            result["ech_status"] = "ACTIVE (DNS+TLS)"
        elif dns_ech == "NONE" and net_ech == "PASS":
            result["ech_status"] = "GREASE OK (No DNS)"
        else:
            result["ech_status"] = f"{dns_ech} ({net_ech})"

    # Итоговый вердикт
    if result["pqc_ready"] and not result["has_p256"]:
        result["verdict"] = "READY (PQC + Safe Certs)"
    elif result["pqc_ready"] and result["has_p256"]:
        result["verdict"] = "WARN: PQC OK, P-256 in chain"
    elif not result["pqc_ready"] and result["has_p256"]:
        result["verdict"] = "CRITICAL: No PQC + P-256 cert"
    else:
        result["verdict"] = "LEGACY: No PQC (Harvest risk)"

    return result


def fetch_subdomains(root_domain: str, limit: int = 25) -> list[str]:
    """Вытаскивает уникальные поддомены из публичных логов crt.sh."""
    console.print(f"[cyan]Ищем поддомены для {root_domain} через crt.sh...[/cyan]")
    url = f"https://crt.sh/?q=%25.{root_domain}&output=json"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "pqc-audit/0.2"})
        with urllib.request.urlopen(req, timeout=12) as resp:
            entries = json.loads(resp.read().decode("utf-8"))
            subs = set()
            for item in entries:
                names = item.get("name_value", "").splitlines()
                for n in names:
                    n = n.strip().lower()
                    if n and "*" not in n and n.endswith(root_domain.lower()):
                        subs.add(n)
            sorted_subs = sorted(list(subs))[:limit]
            console.print(f"[green]Найдено {len(sorted_subs)} целей для проверки.[/green]\n")
            return sorted_subs
    except Exception as e:
        console.print(f"[yellow]Не удалось получить поддомены из crt.sh: {e}[/yellow]")
        return [root_domain]


def interactive_select() -> list[str]:
    """Интерактивное меню, если скрипт запущен без аргументов."""
    console.print("\n[bold cyan]=== TLS Post-Quantum, P-256 & ECH Auditor ===[/bold cyan]")
    console.print("1. Проверить один домен (ввести вручную)")
    console.print("2. Загрузить список доменов из .txt файла")
    console.print("3. Найти и проверить поддомены домена (через crt.sh)")
    console.print("4. Прогнать быстрый демо-список (Cloudflare, Google, GitHub, Sber, Yandex)\n")

    choice = Prompt.ask("Выберите режим", choices=["1", "2", "3", "4"], default="1")

    if choice == "1":
        d = Prompt.ask("Введите домен (например, cloudflare.com)")
        return [d.strip()]
    elif choice == "2":
        path_str = Prompt.ask("Укажите путь к .txt файлу", default="domains.txt")
        p = Path(path_str.strip())
        if not p.is_file():
            console.print(f"[red]Файл {p} не найден![/red]")
            sys.exit(1)
        return [
            line.strip()
            for line in p.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        ]
    elif choice == "3":
        root = Prompt.ask("Введите корневой домен (например, yandex.ru)")
        return fetch_subdomains(root.strip())
    else:
        return ["crypto.cloudflare.com", "google.com", "github.com", "sberbank.ru", "yandex.ru"]


def main():
    parser = argparse.ArgumentParser(
        description="CLI-аудитор готовности TLS к постквантовой криптографии (ML-KEM), дедлайну P-256 и ECH."
    )
    parser.add_argument("domains", nargs="*", help="Один или несколько доменов для проверки")
    parser.add_argument("-f", "--file", help="Путь к текстовому файлу со списком доменов (по одному на строку)")
    parser.add_argument("-s", "--subdomains", help="Найти поддомены через crt.sh и просканировать их")
    parser.add_argument("-w", "--workers", type=int, default=8, help="Количество потоков (по умолчанию 8)")
    parser.add_argument("-o", "--output", default="audit_report.json", help="Путь для сохранения JSON-отчета")
    parser.add_argument("--no-ech", action="store_true", help="Отключить проверку ECH (ускоряет скан)")

    args = parser.parse_args()

    targets = []
    if args.file:
        p = Path(args.file)
        if not p.is_file():
            console.print(f"[red]Файл {p} не найден![/red]")
            sys.exit(1)
        targets.extend(
            line.strip()
            for line in p.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        )
    if args.subdomains:
        targets.extend(fetch_subdomains(args.subdomains))
    if args.domains:
        targets.extend(args.domains)

    # Поддержка pipe (cat domains.txt | python pqc_audit.py)
    if not targets and not sys.stdin.isatty():
        targets.extend(
            line.strip()
            for line in sys.stdin.read().splitlines()
            if line.strip() and not line.startswith("#")
        )

    # Если аргументов вообще не передали — открываем удобный выбор
    if not targets:
        targets = interactive_select()

    # Убираем дубликаты, сохраняя порядок
    targets = list(dict.fromkeys(targets))

    results = []
    with console.status(f"[bold green]Сканируем {len(targets)} целей ({args.workers} потоков)...[/bold green]"):
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
            future_to_target = {
                executor.submit(check_domain, t, not args.no_ech): t for t in targets
            }
            # Сохраняем исходный порядок доменов в таблице
            ordered_futures = [
                next(f for f, tgt in future_to_target.items() if tgt == t) for t in targets
            ]
            for fut in ordered_futures:
                results.append(fut.result())

    table = Table(title="TLS Post-Quantum, P-256 & ECH Readiness Audit")
    table.add_column("Target", style="cyan", no_wrap=True)
    table.add_column("TLS", style="magenta")
    table.add_column("Key Exchange", style="bold")
    table.add_column("PQC", justify="center")
    table.add_column("Leaf / Chain Certs")
    table.add_column("Chain Size", justify="right")
    if not args.no_ech:
        table.add_column("ECH Status")
    table.add_column("Verdict")

    for res in results:
        pqc_badge = "[green]YES[/green]" if res["pqc_ready"] else "[red]NO[/red]"

        chain_str = ", ".join(res["chain_certs"]) if res["chain_certs"] else "-"
        certs_display = f"[bold]{res['leaf_cert']}[/bold] → {chain_str}"
        if res["has_p256"]:
            certs_display = certs_display.replace("P-256", "[yellow]P-256[/yellow]")

        size_str = f"{res['chain_bytes']} B"
        if res["mtu_warning"]:
            size_str = f"[yellow]{size_str} (!)[/yellow]"

        verdict = res["verdict"]
        if verdict.startswith("READY"):
            verdict = f"[green]{verdict}[/green]"
        elif verdict.startswith("WARN"):
            verdict = f"[yellow]{verdict}[/yellow]"
        else:
            verdict = f"[red]{verdict}[/red]"

        row = [
            res["target"],
            res["tls_version"],
            res["key_exchange"],
            pqc_badge,
            certs_display,
            size_str,
        ]
        if not args.no_ech:
            ech_val = res["ech_status"]
            if "BLOCKED" in ech_val:
                ech_val = f"[red]{ech_val}[/red]"
            elif "ACTIVE" in ech_val:
                ech_val = f"[green]{ech_val}[/green]"
            row.append(ech_val)
        row.append(verdict)

        table.add_row(*row)

    console.print(table)
    console.print("[dim](!) Chain Size > 4000 B повышает риск лишнего RTT и фрагментации пакетов.[/dim]")

    out_file = Path(args.output)
    out_file.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    console.print(f"[dim]JSON-отчет сохранен в {out_file.resolve()}[/dim]")


if __name__ == "__main__":
    main()
