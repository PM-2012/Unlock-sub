#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unlock Sub Generator for Incy / Happ.
Собирает компактную подписку Xray JSON:
- два автоподбора: белые списки и обычные серверы;
- только VLESS / VMess / Shadowsocks (Trojan намеренно исключён);
- удаление дублей и мёртвых TCP endpoint;
- геолокация IP и флаги стран;
- отбор по TCP latency и разнообразию источников;
- Xray burstObservatory + leastPing для runtime-автоподбора.
Важно: TCP latency — предварительный фильтр, не гарантия VPN-handshake.
"""

import base64
import concurrent.futures
import ipaddress
import json
import os
import re
import socket
import sys
import tempfile
import time
import urllib.parse as urlparse
import urllib.request

# ----------------------------- SOURCES -----------------------------
# Сначала источники с внешней проверкой работоспособности.
# Все источники публичные, бесплатные GitHub raw feeds.
SOURCES = {
    "radikal_verified": (
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt",
        False,
    ),
    "mehrtat_live": (
        "https://raw.githubusercontent.com/mehrtat/vless-collector/main/sub.txt",
        False,
    ),
    "patterniha_checked": (
        "https://raw.githubusercontent.com/patterniha/Free-Configs/main/configs.txt",
        False,
    ),
    "igareck_reality_wl": (
        "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
        True,
    ),
    "igareck_cidr_wl": (
        "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/WHITE-CIDR-RU-checked.txt",
        True,
    ),
    "hussaroff_wl": (
        "https://raw.githubusercontent.com/hussaroff/lte-universal-checked/refs/heads/main/whitelist.txt",
        True,
    ),
    "hardvpn_wl": (
        "https://raw.githubusercontent.com/ksenkovsolo/HardVPN-bypass-WhiteLists-/refs/heads/main/vpn-lte/WHITELIST-ALL.txt",
        True,
    ),
    "zieng_wl": (
        "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
        True,
    ),
    "morph_best": (
        "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt",
        False,
    ),
    "v2ray_tester": (
        "https://raw.githubusercontent.com/funykaly/V2ray-Tester/refs/heads/main/configs/all_secure.txt",
        False,
    ),
}

SOURCE_ORDER = list(SOURCES)
AUTO_SIZE = 20             # узлов в каждом автоподборе
LIST_SIZE = 50             # максимум отдельных серверов
CONNECT_TIMEOUT = 2.8
MAX_WORKERS = 48
FETCH_TIMEOUT = 20
MAX_SOURCE_BYTES = 8 * 1024 * 1024
OUTPUT_FILE = "unlock-incy-sub.json"
SUBSCRIPTION_NAME = "UnlockVPN | Incy / Happ"
SUBSCRIPTION_DESCRIPTION = (
    "Бесплатная подписка с автоматическим выбором доступных узлов. "
    "Включает отдельный автоподбор для белых списков и обычного подключения. "
    "В каталог попадают только защищённые TLS/REALITY или шифрованные профили."
)
PROBE_URL = "https://www.gstatic.com/generate_204"

SCHEMES = ("vless://", "vmess://", "ss://")
BLOCKED_NAMES = (
    "segaro", "seg aro", "сегаро", "эщкерия",
    "subscription not working", "подписка не работает",
)
OK_SS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305",
    "chacha20-ietf-poly1305", "xchacha20-poly1305",
    "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    "none",
}

# ----------------------------- COUNTRIES -----------------------------
COUNTRIES = {
    "DE": ("Германия", "🇩🇪"), "NL": ("Нидерланды", "🇳🇱"),
    "US": ("США", "🇺🇸"), "GB": ("Великобритания", "🇬🇧"),
    "FR": ("Франция", "🇫🇷"), "FI": ("Финляндия", "🇫🇮"),
    "SE": ("Швеция", "🇸🇪"), "NO": ("Норвегия", "🇳🇴"),
    "PL": ("Польша", "🇵🇱"), "CZ": ("Чехия", "🇨🇿"),
    "CH": ("Швейцария", "🇨🇭"), "AT": ("Австрия", "🇦🇹"),
    "BE": ("Бельгия", "🇧🇪"), "ES": ("Испания", "🇪🇸"),
    "IT": ("Италия", "🇮🇹"), "PT": ("Португалия", "🇵🇹"),
    "TR": ("Турция", "🇹🇷"), "JP": ("Япония", "🇯🇵"),
    "SG": ("Сингапур", "🇸🇬"), "HK": ("Гонконг", "🇭🇰"),
    "KR": ("Южная Корея", "🇰🇷"), "IN": ("Индия", "🇮🇳"),
    "CA": ("Канада", "🇨🇦"), "AU": ("Австралия", "🇦🇺"),
    "BR": ("Бразилия", "🇧🇷"), "RU": ("Россия", "🇷🇺"),
    "KZ": ("Казахстан", "🇰🇿"), "UA": ("Украина", "🇺🇦"),
    "RO": ("Румыния", "🇷🇴"), "BG": ("Болгария", "🇧🇬"),
    "GR": ("Греция", "🇬🇷"), "IE": ("Ирландия", "🇮🇪"),
    "IS": ("Исландия", "🇮🇸"), "LV": ("Латвия", "🇱🇻"),
    "LT": ("Литва", "🇱🇹"), "EE": ("Эстония", "🇪🇪"),
    "GE": ("Грузия", "🇬🇪"), "AM": ("Армения", "🇦🇲"),
    "AZ": ("Азербайджан", "🇦🇿"), "AE": ("ОАЭ", "🇦🇪"),
    "ID": ("Индонезия", "🇮🇩"), "TH": ("Таиланд", "🇹🇭"),
    "VN": ("Вьетнам", "🇻🇳"), "MY": ("Малайзия", "🇲🇾"),
    "MX": ("Мексика", "🇲🇽"), "AR": ("Аргентина", "🇦🇷"),
    "CL": ("Чили", "🇨🇱"), "ZA": ("ЮАР", "🇿🇦"),
    "CY": ("Кипр", "🇨🇾"), "LU": ("Люксембург", "🇱🇺"),
    "DK": ("Дания", "🇩🇰"), "HR": ("Хорватия", "🇭🇷"),
    "RS": ("Сербия", "🇷🇸"), "SK": ("Словакия", "🇸🇰"),
    "SI": ("Словения", "🇸🇮"), "HU": ("Венгрия", "🇭🇺"),
    "IL": ("Израиль", "🇮🇱"), "CN": ("Китай", "🇨🇳"),
    "TW": ("Тайвань", "🇹🇼"), "MD": ("Молдова", "🇲🇩"),
}
ALIASES = {
    "germany": "DE", "deutschland": "DE", "netherlands": "NL",
    "holland": "NL", "united states": "US", "usa": "US",
    "america": "US", "united kingdom": "GB", "england": "GB",
    "france": "FR", "finland": "FI", "sweden": "SE", "norway": "NO",
    "poland": "PL", "czech": "CZ", "switzerland": "CH", "austria": "AT",
    "belgium": "BE", "spain": "ES", "italy": "IT", "portugal": "PT",
    "turkey": "TR", "japan": "JP", "singapore": "SG", "canada": "CA",
    "australia": "AU", "russia": "RU", "kazakhstan": "KZ",
    "ukraine": "UA", "romania": "RO", "bulgaria": "BG", "ireland": "IE",
    "latvia": "LV", "lithuania": "LT", "estonia": "EE", "georgia": "GE",
    "uae": "AE", "thailand": "TH", "vietnam": "VN", "malaysia": "MY",
    "hong kong": "HK", "south korea": "KR", "korea": "KR",
    "china": "CN", "taiwan": "TW",
}
FLAG_RE = re.compile(r"([\U0001F1E6-\U0001F1FF]{2})")

def clean(value):
    return str(value or "").replace("\ufeff", "").replace("\u200b", "").strip()

def blocked_name(name):
    value = re.sub(r"[\s_-]+", "", clean(name).casefold())
    return any(re.sub(r"[\s_-]+", "", x.casefold()) in value for x in BLOCKED_NAMES)

def country_code_from_name(name):
    text = clean(name).casefold()
    m = FLAG_RE.search(text)
    if m:
        code = "".join(chr(ord(c) - 0x1F1E6 + ord("A")) for c in m.group(1))
        if code in COUNTRIES:
            return code
    for alias, code in ALIASES.items():
        if alias in text:
            return code
    for code in COUNTRIES:
        if re.search(r"(?<![a-z])" + code.casefold() + r"(?![a-z])", text):
            return code
    return None

def flag_for(code):
    return COUNTRIES.get(code or "", ("Неизвестно", "🌐"))

# ----------------------------- DOWNLOAD / BASE64 -----------------------------
def b64decode_text(value):
    value = clean(value).replace("-", "+").replace("_", "/")
    value += "=" * (-len(value) % 4)
    return base64.b64decode(value).decode("utf-8", "ignore")

def fetch(url):
    req = urllib.request.Request(
        url, headers={"User-Agent": "UnlockSubGenerator/2.0"}
    )
    with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as response:
        raw = response.read(MAX_SOURCE_BYTES + 1)
    if len(raw) > MAX_SOURCE_BYTES:
        raise ValueError("источник больше 8 МБ")
    return raw.decode("utf-8", "ignore")

def extract_links(raw):
    text = clean(raw)
    if not any(s in text for s in SCHEMES):
        try:
            decoded = b64decode_text(text)
            if any(s in decoded for s in SCHEMES):
                text = decoded
        except Exception:
            pass
    result = []
    for line in text.replace("\r", "\n").split("\n"):
        line = line.strip()
        if line.startswith(SCHEMES):
            result.append(line)
    return result

# ----------------------------- PARSING -----------------------------
def parse_link(link):
    try:
        if link.startswith("vmess://"):
            payload = json.loads(b64decode_text(link[8:]))
            host = str(payload["add"]).strip()
            port = int(payload["port"])
            return {
                "proto": "vmess", "host": host, "port": port,
                "id": str(payload["id"]), "vmess": payload,
                "q": {}, "name": clean(payload.get("ps", "")),
            }

        parsed = urlparse.urlsplit(link)
        query = {k: v[0] for k, v in urlparse.parse_qs(parsed.query).items()}
        name = clean(urlparse.unquote(parsed.fragment))

        if parsed.scheme.lower() == "ss":
            body = link[5:].split("#", 1)[0]
            if "@" in body:
                userinfo, endpoint = body.rsplit("@", 1)
                try:
                    decoded = b64decode_text(userinfo)
                except Exception:
                    decoded = urlparse.unquote(userinfo)
            else:
                decoded_all = b64decode_text(body.split("?", 1)[0])
                decoded, endpoint = decoded_all.rsplit("@", 1)
            method, password = decoded.split(":", 1)
            endpoint = endpoint.split("?", 1)[0]
            if endpoint.startswith("["):
                host, port = endpoint[1:].split("]", 1)
                port = port.lstrip(":")
            else:
                host, port = endpoint.rsplit(":", 1)
            method = method.lower()
            if method not in OK_SS:
                return None
            return {
                "proto": "ss", "host": host, "port": int(port),
                "method": method, "password": password,
                "q": query, "name": name,
            }

        if parsed.scheme.lower() != "vless" or not parsed.hostname or not parsed.port:
            return None
        return {
            "proto": "vless", "host": parsed.hostname,
            "port": int(parsed.port),
            "id": urlparse.unquote(parsed.username or ""),
            "q": query, "name": name,
        }
    except Exception:
        return None

def valid_server(server):
    if not server or server.get("proto") not in ("vless", "vmess", "ss"):
        return False
    if not server.get("host") or blocked_name(server.get("name")):
        return False
    try:
        port = int(server.get("port", 0))
        if not 1 <= port <= 65535:
            return False
    except (TypeError, ValueError):
        return False
    if server["proto"] in ("vless", "vmess") and not server.get("id"):
        return False
    if server["proto"] == "ss" and not server.get("password"):
        return False
    q = server.get("q", {})
    proto = server["proto"]

    # Incy/Happ: обычный VLESS без TLS/REALITY не включаем.
    # encryption=none является штатным значением VLESS; защиту канала
    # обеспечивает именно TLS или REALITY в streamSettings.
    if proto == "vless":
        security = (q.get("security") or "none").lower()
        if security not in ("tls", "reality"):
            return False
        if security == "tls":
            # TLS должен иметь SNI. Если он не указан явно, допустим
            # hostname узла, который будет подставлен в stream_settings().
            sni = q.get("sni") or (server["host"] if not re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", server["host"]) else "")
            if not sni:
                return False
        if security == "reality":
            if not q.get("pbk") or not q.get("sni"):
                return False
            if len(q.get("sid", "")) % 2 != 0:
                return False

    # VMess принимаем только с TLS, чтобы не добавлять открытые профили.
    if proto == "vmess":
        payload = server.get("vmess", {})
        if str(payload.get("tls", "")).lower() not in ("tls", "true", "1"):
            return False

    # Shadowsocks должен использовать реальный шифр, не "none".
    if proto == "ss":
        if server.get("method", "").lower() == "none":
            return False
    return True

def server_key(server):
    q = server.get("q", {})
    return (
        server["proto"], server["host"].lower(), int(server["port"]),
        server.get("id") or server.get("password"),
        q.get("security", ""), q.get("sni", ""), q.get("pbk", ""),
        q.get("sid", ""), q.get("type", ""), q.get("path", ""),
    )

# ----------------------------- COLLECT -----------------------------
def collect():
    unique = {}
    for source_name, (url, whitelist) in SOURCES.items():
        print(f"[SOURCE] {source_name}", file=sys.stderr)
        try:
            links = extract_links(fetch(url))
        except Exception as exc:
            print(f"  источник пропущен: {exc}", file=sys.stderr)
            continue
        accepted = 0
        for link in links:
            server = parse_link(link)
            if not valid_server(server):
                continue
            key = server_key(server)
            if key in unique:
                unique[key]["sources"].add(source_name)
                unique[key]["wl"] = unique[key]["wl"] or whitelist
            else:
                server["sources"] = {source_name}
                server["wl"] = bool(whitelist)
                unique[key] = server
                accepted += 1
        print(f"  подходящих ссылок: {accepted}", file=sys.stderr)
    nodes = list(unique.values())
    print(f"[COLLECT] уникальных узлов: {len(nodes)}", file=sys.stderr)
    return nodes

# ----------------------------- TCP CHECK / LATENCY -----------------------------
def resolve_host(host):
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        try:
            return socket.gethostbyname(host)
        except OSError:
            return None

def tcp_probe(server):
    host, port = server["host"], int(server["port"])
    started = time.perf_counter()
    try:
        addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return None
    best = None
    for family, socktype, proto, _, address in addresses:
        sock = None
        try:
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(CONNECT_TIMEOUT)
            if sock.connect_ex(address) == 0:
                ms = (time.perf_counter() - started) * 1000
                best = ms if best is None else min(best, ms)
                break
        except OSError:
            pass
        finally:
            if sock:
                sock.close()
    if best is None:
        return None
    server["_tcp_ms"] = round(best, 1)
    server["_ip"] = resolve_host(host)
    return server

def filter_reachable(nodes):
    print(f"[CHECK] проверяю TCP-доступность {len(nodes)} узлов", file=sys.stderr)
    good = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futures = [pool.submit(tcp_probe, node) for node in nodes]
        for index, future in enumerate(concurrent.futures.as_completed(futures), 1):
            try:
                result = future.result()
                if result:
                    good.append(result)
            except Exception:
                pass
            if index % 50 == 0:
                print(f"  проверено {index}/{len(nodes)}", file=sys.stderr)
    good.sort(key=lambda x: x.get("_tcp_ms", 999999))
    print(f"[CHECK] доступно {len(good)} из {len(nodes)}", file=sys.stderr)
    return good

# ----------------------------- GEOIP / FLAGS -----------------------------
def enrich_countries(nodes):
    # Сначала берём страну из имени узла, затем определяем её по публичному IP.
    unknown_ips = []
    for node in nodes:
        code = country_code_from_name(node.get("name", ""))
        node["country_code"] = code
        if not code and node.get("_ip"):
            unknown_ips.append(node["_ip"])
    unique_ips = list(dict.fromkeys(unknown_ips))
    # ip-api batch: максимум 100 адресов на запрос. Если сервис недоступен,
    # сервер остаётся с нейтральным флагом 🌐, без выдуманной страны.
    for offset in range(0, len(unique_ips), 100):
        batch = unique_ips[offset:offset + 100]
        payload = json.dumps([
            {"query": ip, "fields": "status,countryCode,query"}
            for ip in batch
        ]).encode("utf-8")
        request = urllib.request.Request(
            "http://ip-api.com/batch",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "UnlockSubGenerator/2.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=12) as response:
                rows = json.loads(response.read().decode("utf-8", "ignore"))
            by_ip = {
                row.get("query"): row.get("countryCode")
                for row in rows
                if row.get("status") == "success" and row.get("countryCode") in COUNTRIES
            }
            for node in nodes:
                if not node.get("country_code") and node.get("_ip") in by_ip:
                    node["country_code"] = by_ip[node["_ip"]]
        except Exception as exc:
            print(f"[GEO] геолокация недоступна, использую названия: {exc}", file=sys.stderr)
            break
    for node in nodes:
        node["country_code"] = node.get("country_code") or "UN"
    return nodes

# ----------------------------- SELECTION -----------------------------
def source_priority(server):
    indexes = [SOURCE_ORDER.index(s) for s in server.get("sources", ()) if s in SOURCE_ORDER]
    return min(indexes) if indexes else len(SOURCE_ORDER)

def choose(nodes, size):
    # Сортировка по latency, при равенстве — предпочтение проверенных источников.
    eligible = [n for n in nodes if valid_server(n)]
    eligible.sort(key=lambda n: (
        n.get("_tcp_ms", 999999),
        source_priority(n),
        0 if n["proto"] == "vless" and n.get("q", {}).get("security") == "reality" else 1,
    ))
    # Сохраняем разнообразие источников: не более 5 узлов от одного feed,
    # пока есть альтернативы. Потом добираем лучшие оставшиеся.
    result, used = [], set()
    counts = {}
    for node in eligible:
        if len(result) >= size:
            break
        src = min(node.get("sources", {"unknown"}), key=lambda s: SOURCE_ORDER.index(s) if s in SOURCE_ORDER else 999)
        if counts.get(src, 0) >= 5:
            continue
        key = server_key(node)
        if key not in used:
            result.append(node)
            used.add(key)
            counts[src] = counts.get(src, 0) + 1
    if len(result) < size:
        for node in eligible:
            if len(result) >= size:
                break
            key = server_key(node)
            if key not in used:
                result.append(node)
                used.add(key)
    return result

# ----------------------------- Xray CONFIG BUILD -----------------------------
PRIVATE_NETWORKS = [
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
]

def stream_settings(server):
    q = server.get("q", {})
    network = q.get("type", "tcp") or "tcp"
    network = {"raw": "tcp", "h2": "http", "splithttp": "xhttp"}.get(network, network)
    security = q.get("security", "none") or "none"
    result = {"network": network, "security": security}
    if security == "tls":
        tls = {
            "serverName": q.get("sni") or q.get("host") or server["host"],
            "allowInsecure": q.get("allowInsecure") in ("1", "true") or q.get("insecure") in ("1", "true"),
        }
        if q.get("fp"):
            tls["fingerprint"] = q["fp"]
        if q.get("alpn"):
            tls["alpn"] = urlparse.unquote(q["alpn"]).split(",")
        result["tlsSettings"] = tls
    elif security == "reality":
        result["realitySettings"] = {
            "serverName": q.get("sni", ""),
            "fingerprint": q.get("fp", "chrome"),
            "publicKey": q.get("pbk", ""),
            "shortId": q.get("sid", ""),
            "spiderX": urlparse.unquote(q.get("spx", "")),
        }
    if network == "ws":
        result["wsSettings"] = {
            "path": urlparse.unquote(q.get("path", "/")),
            "headers": {"Host": q["host"]} if q.get("host") else {},
        }
    elif network == "grpc":
        result["grpcSettings"] = {
            "serviceName": urlparse.unquote(q.get("serviceName", "")),
            "multiMode": q.get("mode") == "multi",
        }
    elif network == "xhttp":
        result["xhttpSettings"] = {
            "path": urlparse.unquote(q.get("path", "/")),
            "host": q.get("host", ""),
            "mode": q.get("mode", "auto"),
        }
    elif network == "httpupgrade":
        result["httpupgradeSettings"] = {
            "path": urlparse.unquote(q.get("path", "/")),
            "host": q.get("host", ""),
        }
    return result

def make_outbound(server, tag):
    proto, q = server["proto"], server.get("q", {})
    if proto == "vless":
        user = {"id": server["id"], "encryption": q.get("encryption", "none") or "none"}
        if q.get("flow"):
            user["flow"] = q["flow"]
        return {
            "tag": tag, "protocol": "vless",
            "settings": {"vnext": [{
                "address": server["host"], "port": int(server["port"]), "users": [user],
            }]},
            "streamSettings": stream_settings(server),
        }
    if proto == "vmess":
        data = server["vmess"]
        vmq = {
            "type": data.get("net", "tcp"),
            "security": "tls" if data.get("tls") in ("tls", True) else "none",
            "sni": data.get("sni") or data.get("host", ""),
            "host": data.get("host", ""),
            "path": data.get("path", "/"),
            "serviceName": data.get("path", ""),
        }
        if data.get("alpn"):
            vmq["alpn"] = data["alpn"]
        if data.get("fp"):
            vmq["fp"] = data["fp"]
        return {
            "tag": tag, "protocol": "vmess",
            "settings": {"vnext": [{
                "address": server["host"], "port": int(server["port"]),
                "users": [{
                    "id": server["id"],
                    "alterId": int(data.get("aid", 0) or 0),
                    "security": data.get("scy", "auto") or "auto",
                }],
            }]},
            "streamSettings": stream_settings(dict(server, q=vmq)),
        }
    if proto == "ss":
        return {
            "tag": tag, "protocol": "shadowsocks",
            "settings": {"servers": [{
                "address": server["host"], "port": int(server["port"]),
                "method": server["method"], "password": server["password"],
            }]},
        }
    raise ValueError("unsupported protocol")

def make_inbounds():
    return [
        {
            "tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1",
            "port": 10808, "settings": {"udp": True},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
        },
        {"tag": "http-in", "protocol": "http", "listen": "127.0.0.1", "port": 10809},
    ]

def auto_config(title, group):
    if not group:
        raise ValueError("Пустая группа автоподбора: " + title)
    tags = [f"node-{i:03d}" for i in range(1, len(group) + 1)]
    outbounds = [make_outbound(node, tag) for node, tag in zip(group, tags)]
    outbounds.extend([
        {"tag": "direct", "protocol": "freedom"},
        {"tag": "block", "protocol": "blackhole"},
    ])
    return {
        "remarks": title,
        "description": SUBSCRIPTION_DESCRIPTION,
        "log": {"loglevel": "warning"},
        "inbounds": make_inbounds(),
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "ip": PRIVATE_NETWORKS, "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "balancerTag": "auto"},
            ],
            "balancers": [{
                "tag": "auto", "selector": tags,
                "strategy": {"type": "leastPing"},
            }],
        },
        "burstObservatory": {
            "subjectSelector": tags,
            "pingConfig": {
                "destination": PROBE_URL,
                "connectivity": PROBE_URL,
                "interval": "1m",
                "sampling": 3,
                "timeout": "5s",
            },
        },
        "stats": {},
    }

def single_config(title, server):
    return {
        "remarks": title,
        "description": SUBSCRIPTION_DESCRIPTION,
        "log": {"loglevel": "warning"},
        "inbounds": make_inbounds(),
        "outbounds": [
            make_outbound(server, "proxy"),
            {"tag": "direct", "protocol": "freedom"},
        ],
        "routing": {
            "rules": [
                {"type": "field", "ip": PRIVATE_NETWORKS, "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"},
            ],
        },
    }

# ----------------------------- TITLES / OUTPUT -----------------------------
def server_title(server, counters):
    code = server.get("country_code", "UN")
    country, flag = flag_for(code)
    wl = bool(server.get("wl"))
    key = (code, wl)
    counters[key] = counters.get(key, 0) + 1
    title = f"UnlockVPN • {flag} {country}-{counters[key]}"
    if wl:
        title += " - 🏳️ Белые списки"
    return title

def validate_output(configs):
    if len(configs) < 3:
        raise RuntimeError("Слишком мало конфигураций, старый файл не заменён")
    if "белые списки" not in configs[0]["remarks"].casefold():
        raise RuntimeError("Первым должен идти автоподбор белых списков")
    if "обычный" not in configs[1]["remarks"].casefold():
        raise RuntimeError("Вторым должен идти обычный автоподбор")
    for config in configs:
        if blocked_name(config.get("remarks", "")):
            raise RuntimeError("Найдено запрещённое имя в выдаче")
        for outbound in config.get("outbounds", []):
            if outbound.get("protocol") not in (
                "vless", "vmess", "shadowsocks", "freedom", "blackhole"
            ):
                raise RuntimeError("Недопустимый протокол в результате")

def save_output(configs):
    content = json.dumps(configs, ensure_ascii=False, separators=(",", ":"))
    json.loads(content)
    folder = os.path.dirname(OUTPUT_FILE) or "."
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix=".tmp",
            prefix="unlock-sub-", dir=folder, delete=False,
        ) as file:
            file.write(content)
            temp_path = file.name
        os.replace(temp_path, OUTPUT_FILE)
        temp_path = None
    finally:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)

# ----------------------------- MAIN -----------------------------
def main():
    started = time.time()
    print("=== UNLOCK SUB GENERATOR 2.0 ===", file=sys.stderr)
    nodes = collect()
    if not nodes:
        raise RuntimeError("Не удалось загрузить конфигурации")
    reachable = filter_reachable(nodes)
    if not reachable:
        raise RuntimeError("Нет доступных TCP-узлов. Предыдущая подписка сохранена.")
    reachable = enrich_countries(reachable)

    white = [node for node in reachable if node.get("wl")]
    ordinary = [node for node in reachable if not node.get("wl")]
    white_group = choose(white, AUTO_SIZE)
    ordinary_group = choose(ordinary, AUTO_SIZE)
    if not white_group:
        raise RuntimeError("Нет доступных серверов белых списков. Старый файл сохранён.")
    if not ordinary_group:
        raise RuntimeError("Нет доступных обычных серверов. Старый файл сохранён.")

    print(f"[AUTO] whitelist={len(white_group)}, ordinary={len(ordinary_group)}", file=sys.stderr)
    output = [
        auto_config(f"UnlockVPN • Автоподбор белые списки ({len(white_group)})", white_group),
        auto_config(f"UnlockVPN • Автоподбор обычный ({len(ordinary_group)})", ordinary_group),
    ]

    selected, selected_keys = [], set()
    for node in white_group + ordinary_group:
        key = server_key(node)
        if key not in selected_keys:
            selected_keys.add(key)
            selected.append(node)
    remaining = [node for node in reachable if server_key(node) not in selected_keys]
    for node in choose(remaining, LIST_SIZE):
        if len(selected) >= LIST_SIZE:
            break
        key = server_key(node)
        if key not in selected_keys:
            selected_keys.add(key)
            selected.append(node)

    counters = {}
    for node in selected:
        output.append(single_config(server_title(node, counters), node))

    validate_output(output)
    save_output(output)
    with open("subscription-info.txt", "w", encoding="utf-8") as info:
        info.write(
            "UnlockVPN | Подписка для Incy / Happ\n"
            "Описание: подбор проверенных бесплатных узлов с TLS/REALITY "
            "и автоматическим выбором по задержке.\n"
            "В подписке два профиля автоподбора: белые списки и обычные серверы.\n"
            "Публичные бесплатные узлы могут временно становиться недоступными.\n"
        )
    print(
        f"[DONE] профилей={len(output)}; отдельных={len(selected)}; "
        f"время={time.time() - started:.1f}s; файл={OUTPUT_FILE}",
        file=sys.stderr,
    )

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Сборка отменена", file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        print(f"ОШИБКА СБОРКИ: {error}", file=sys.stderr)
        sys.exit(1)
