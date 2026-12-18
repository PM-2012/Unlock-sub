#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Subscription builder for Incy / Happ.
Builds Xray JSON profiles from public feeds, verifies each candidate by running
Xray and making HTTPS requests through its local SOCKS5 inbound.

IMPORTANT:
GitHub Actions verifies from GitHub's network, NOT from Beeline.
A successful CI check is not a guarantee of availability on a mobile operator.
"""

import base64
import concurrent.futures
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse as urlparse
import urllib.request

# -------------------- SETTINGS --------------------

SOURCES = {
    "radikal": ("https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt", False),
    "mehrtat": ("https://raw.githubusercontent.com/mehrtat/vless-collector/main/sub.txt", False),
    "patterniha": ("https://raw.githubusercontent.com/patterniha/Free-Configs/main/configs.txt", False),
    "igareck_reality_wl": ("https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/Vless-Reality-White-Lists-Rus-Mobile.txt", True),
    "igareck_cidr_wl": ("https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/WHITE-CIDR-RU-checked.txt", True),
    "hussaroff_wl": ("https://raw.githubusercontent.com/hussaroff/lte-universal-checked/refs/heads/main/whitelist.txt", True),
    "hardvpn_wl": ("https://raw.githubusercontent.com/ksenkovsolo/HardVPN-bypass-WhiteLists-/refs/heads/main/vpn-lte/WHITELIST-ALL.txt", True),
    "zieng_wl": ("https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt", True),
    "morpheus": ("https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt", False),
    "v2ray_tester": ("https://raw.githubusercontent.com/funykaly/V2ray-Tester/refs/heads/main/configs/all_secure.txt", False),
}

SUBSCRIPTION_NAME = "Subscription"
SUBSCRIPTION_DESCRIPTION = "Subscription"
OUTPUT_FILE = "unlock-incy-sub.json"
INFO_FILE = "subscription-info.txt"

AUTO_SIZE = 20
MAX_SINGLE_PROFILES = 50
MAX_CANDIDATES_PER_GROUP = 60
MAX_WORKERS = 48
FETCH_TIMEOUT = 18
CONNECT_TIMEOUT = 3
XRAY_TIMEOUT = 12
E2E_TIMEOUT = 5
XRAY_BIN = os.environ.get("XRAY_BIN", "xray")
PROBES = (
    ("www.gstatic.com", "/generate_204"),
    ("cp.cloudflare.com", "/generate_204"),
)

SCHEMES = ("vless://", "vmess://", "ss://")
BLOCKED_WORDS = ("segaro", "seg aro", "эщкерия")
SS_METHODS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305",
    "chacha20-ietf-poly1305", "xchacha20-poly1305",
    "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
}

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
    "LV": ("Латвия", "🇱🇻"), "LT": ("Литва", "🇱🇹"),
    "EE": ("Эстония", "🇪🇪"), "GE": ("Грузия", "🇬🇪"),
    "AM": ("Армения", "🇦🇲"), "AE": ("ОАЭ", "🇦🇪"),
    "TH": ("Таиланд", "🇹🇭"), "VN": ("Вьетнам", "🇻🇳"),
    "MY": ("Малайзия", "🇲🇾"), "CY": ("Кипр", "🇨🇾"),
    "DK": ("Дания", "🇩🇰"), "RS": ("Сербия", "🇷🇸"),
    "IL": ("Израиль", "🇮🇱"), "TW": ("Тайвань", "🇹🇼"),
}
ALIASES = {
    "germany": "DE", "deutschland": "DE", "netherlands": "NL",
    "holland": "NL", "united states": "US", "usa": "US",
    "united kingdom": "GB", "england": "GB", "france": "FR",
    "finland": "FI", "sweden": "SE", "norway": "NO",
    "poland": "PL", "czech": "CZ", "switzerland": "CH",
    "austria": "AT", "belgium": "BE", "spain": "ES", "italy": "IT",
    "portugal": "PT", "turkey": "TR", "japan": "JP",
    "singapore": "SG", "canada": "CA", "australia": "AU",
    "russia": "RU", "kazakhstan": "KZ", "ukraine": "UA",
    "romania": "RO", "bulgaria": "BG", "ireland": "IE",
    "latvia": "LV", "lithuania": "LT", "estonia": "EE",
    "georgia": "GE", "uae": "AE", "thailand": "TH",
    "vietnam": "VN", "malaysia": "MY", "hong kong": "HK",
    "south korea": "KR", "china": "CN", "taiwan": "TW",
}
FLAG_RE = re.compile(r"([\U0001F1E6-\U0001F1FF]{2})")


# -------------------- HELPERS / PARSING --------------------

def log(message):
    print(message, file=sys.stderr, flush=True)


def decode_b64(value):
    value = value.strip().replace("-", "+").replace("_", "/")
    value += "=" * (-len(value) % 4)
    return base64.b64decode(value).decode("utf-8", "ignore")


def fetch_text(url):
    request = urllib.request.Request(
        url, headers={"User-Agent": "Subscription-Builder/1.0"}
    )
    with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT) as response:
        raw = response.read(8 * 1024 * 1024 + 1)
    if len(raw) > 8 * 1024 * 1024:
        raise ValueError("source exceeds 8 MiB")
    return raw.decode("utf-8", "ignore")


def extract_links(text):
    text = text.replace("\ufeff", "").strip()
    if not any(s in text for s in SCHEMES):
        try:
            decoded = decode_b64(text)
            if any(s in decoded for s in SCHEMES):
                text = decoded
        except Exception:
            pass
    return [
        line.strip() for line in text.replace("\r", "\n").split("\n")
        if line.strip().startswith(SCHEMES)
    ]


def parse_link(link):
    try:
        if link.startswith("vmess://"):
            payload = json.loads(decode_b64(link[8:]))
            host = str(payload["add"]).strip()
            port = int(payload["port"])
            return {
                "protocol": "vmess", "host": host, "port": port,
                "id": str(payload["id"]), "vmess": payload,
                "query": {}, "source_name": str(payload.get("ps", "")),
            }

        parsed = urlparse.urlsplit(link)
        query = {k: v[-1] for k, v in urlparse.parse_qs(parsed.query).items()}
        name = urlparse.unquote(parsed.fragment or "")

        if parsed.scheme.lower() == "vless":
            if not parsed.hostname or not parsed.port or not parsed.username:
                return None
            return {
                "protocol": "vless", "host": parsed.hostname,
                "port": int(parsed.port), "id": urlparse.unquote(parsed.username),
                "query": query, "source_name": name,
            }

        if parsed.scheme.lower() == "ss":
            body = link[5:].split("#", 1)[0]
            body = body.split("?", 1)[0]
            if "@" in body:
                user, endpoint = body.rsplit("@", 1)
                try:
                    decoded_user = decode_b64(user)
                except Exception:
                    decoded_user = urlparse.unquote(user)
            else:
                decoded = decode_b64(body)
                decoded_user, endpoint = decoded.rsplit("@", 1)
            method, password = decoded_user.split(":", 1)
            if endpoint.startswith("["):
                host, rest = endpoint[1:].split("]", 1)
                port = int(rest.lstrip(":"))
            else:
                host, port_text = endpoint.rsplit(":", 1)
                port = int(port_text)
            method = method.lower()
            if method not in SS_METHODS:
                return None
            return {
                "protocol": "shadowsocks", "host": host, "port": port,
                "method": method, "password": password,
                "query": query, "source_name": name,
            }
    except Exception:
        return None
    return None


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def valid_node(node):
    if not node or node.get("protocol") not in ("vless", "vmess", "shadowsocks"):
        return False
    if not node.get("host") or not (1 <= int(node.get("port", 0)) <= 65535):
        return False
    name = node.get("source_name", "").casefold()
    if any(word in name for word in BLOCKED_WORDS):
        return False

    proto = node["protocol"]
    query = node.get("query", {})
    if proto == "vless":
        security = query.get("security", "none").lower()
        if security not in ("tls", "reality") or not node.get("id"):
            return False
        if security == "tls":
            if not query.get("sni") and is_ip(node["host"]):
                return False
        if security == "reality":
            if not query.get("pbk") or not query.get("sni"):
                return False
            if len(query.get("sid", "")) % 2:
                return False
    elif proto == "vmess":
        payload = node.get("vmess", {})
        if str(payload.get("tls", "")).lower() not in ("tls", "true", "1"):
            return False
        if not node.get("id"):
            return False
    elif proto == "shadowsocks":
        if not node.get("password") or node.get("method") not in SS_METHODS:
            return False
    return True


def node_key(node):
    q = node.get("query", {})
    return (
        node["protocol"], node["host"].lower(), node["port"],
        node.get("id") or node.get("password"), q.get("security"),
        q.get("sni"), q.get("pbk"), q.get("sid"), q.get("type"),
        q.get("path"), q.get("serviceName"),
    )


# -------------------- COLLECT / TCP PRE-FILTER --------------------

def collect_nodes():
    unique = {}
    for source, (url, whitelist) in SOURCES.items():
        log(f"[SOURCE] {source}")
        try:
            links = extract_links(fetch_text(url))
        except Exception as exc:
            log(f"  skipped: {exc}")
            continue
        count = 0
        for link in links:
            node = parse_link(link)
            if not valid_node(node):
                continue
            key = node_key(node)
            if key not in unique:
                node["sources"] = set()
                node["whitelist"] = False
                unique[key] = node
                count += 1
            unique[key]["sources"].add(source)
            unique[key]["whitelist"] |= whitelist
        log(f"  accepted: {count}")
    log(f"[COLLECT] unique nodes: {len(unique)}")
    return list(unique.values())


def tcp_check(node):
    started = time.monotonic()
    try:
        addresses = socket.getaddrinfo(
            node["host"], node["port"], type=socket.SOCK_STREAM
        )
        for family, socktype, proto, _, address in addresses:
            with socket.socket(family, socktype, proto) as sock:
                sock.settimeout(CONNECT_TIMEOUT)
                if sock.connect_ex(address) == 0:
                    node["tcp_ms"] = round((time.monotonic() - started) * 1000, 1)
                    return node
    except OSError:
        pass
    return None


def tcp_filter(nodes):
    log(f"[TCP] checking {len(nodes)} candidates")
    good = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futures = [pool.submit(tcp_check, n) for n in nodes]
        for future in concurrent.futures.as_completed(futures):
            try:
                result = future.result()
                if result:
                    good.append(result)
            except Exception:
                pass
    good.sort(key=lambda n: n.get("tcp_ms", 999999))
    log(f"[TCP] reachable: {len(good)}")
    return good


# -------------------- COUNTRY FLAGS --------------------

def country_from_name(name):
    match = FLAG_RE.search(name or "")
    if match:
        code = "".join(chr(ord(c) - 0x1F1E6 + 65) for c in match.group(1))
        if code in COUNTRIES:
            return code
    low = (name or "").casefold()
    for alias, code in ALIASES.items():
        if alias in low:
            return code
    for code in COUNTRIES:
        if re.search(r"(?<![A-Z])" + code + r"(?![A-Z])", (name or "").upper()):
            return code
    return None


def enrich_geo(nodes):
    unknown = []
    for node in nodes:
        code = country_from_name(node.get("source_name", ""))
        node["country_code"] = code
        if not code:
            try:
                node["ip"] = socket.gethostbyname(node["host"])
                unknown.append(node["ip"])
            except OSError:
                node["ip"] = None
    ips = list(dict.fromkeys(ip for ip in unknown if ip))
    for offset in range(0, len(ips), 100):
        batch = ips[offset:offset + 100]
        payload = json.dumps([
            {"query": ip, "fields": "status,countryCode,query"} for ip in batch
        ]).encode()
        request = urllib.request.Request(
            "http://ip-api.com/batch", data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                rows = json.loads(response.read().decode())
            mapping = {
                row["query"]: row["countryCode"]
                for row in rows
                if row.get("status") == "success"
                and row.get("countryCode") in COUNTRIES
            }
            for node in nodes:
                if not node.get("country_code"):
                    node["country_code"] = mapping.get(node.get("ip"))
        except Exception as exc:
            log(f"[GEO] lookup unavailable: {exc}")
            break
    for node in nodes:
        node["country_code"] = node.get("country_code") or "UN"
    return nodes


# -------------------- XRAY PROFILE GENERATION --------------------

PRIVATE_IPS = [
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
]


def stream_settings(node):
    q = node.get("query", {})
    network = q.get("type", "tcp") or "tcp"
    network = {"raw": "tcp", "h2": "http", "splithttp": "xhttp"}.get(network, network)
    security = q.get("security", "none") or "none"
    result = {"network": network, "security": security}

    if security == "tls":
        tls = {
            "serverName": q.get("sni") or q.get("host") or node["host"],
            "allowInsecure": q.get("allowInsecure") in ("1", "true"),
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
            "serviceName": urlparse.unquote(q.get("serviceName", q.get("path", ""))),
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


def make_outbound(node, tag):
    proto = node["protocol"]
    q = node.get("query", {})
    if proto == "vless":
        user = {"id": node["id"], "encryption": q.get("encryption", "none") or "none"}
        if q.get("flow"):
            user["flow"] = q["flow"]
        return {
            "tag": tag, "protocol": "vless",
            "settings": {"vnext": [{
                "address": node["host"], "port": node["port"], "users": [user],
            }]},
            "streamSettings": stream_settings(node),
        }
    if proto == "vmess":
        data = node["vmess"]
        vmq = {
            "type": data.get("net", "tcp"),
            "security": "tls",
            "sni": data.get("sni") or data.get("host", ""),
            "host": data.get("host", ""),
            "path": data.get("path", "/"),
            "serviceName": data.get("path", ""),
            "fp": data.get("fp", ""),
        }
        return {
            "tag": tag, "protocol": "vmess",
            "settings": {"vnext": [{
                "address": node["host"], "port": node["port"],
                "users": [{
                    "id": node["id"],
                    "alterId": int(data.get("aid", 0) or 0),
                    "security": data.get("scy", "auto") or "auto",
                }],
            }]},
            "streamSettings": stream_settings(dict(node, query=vmq)),
        }
    if proto == "shadowsocks":
        return {
            "tag": tag, "protocol": "shadowsocks",
            "settings": {"servers": [{
                "address": node["host"], "port": node["port"],
                "method": node["method"], "password": node["password"],
            }]},
        }
    raise ValueError("unsupported protocol: " + proto)


def base_config(remarks, outbounds, route_tag):
    return {
        "remarks": remarks,
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "probe-socks",
            "listen": "127.0.0.1",
            "port": 10808,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
        }],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{
                "type": "field", "inboundTag": ["probe-socks"],
                "outboundTag": route_tag,
            }],
        },
    }


def auto_config(remarks, nodes):
    if not nodes:
        raise RuntimeError("empty auto group: " + remarks)
    tags = [f"node-{i:03d}" for i in range(len(nodes))]
    outbounds = [make_outbound(n, tag) for n, tag in zip(nodes, tags)]
    outbounds.extend([
        {"tag": "direct", "protocol": "freedom"},
        {"tag": "block", "protocol": "blackhole"},
    ])
    config = {
        "remarks": remarks,
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1",
            "port": 10808, "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
        }],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "ip": PRIVATE_IPS, "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "balancerTag": "auto"},
            ],
            "balancers": [{
                "tag": "auto", "selector": tags,
                "strategy": {"type": "leastPing"},
            }],
        },
        "observatory": {
            "subjectSelector": tags,
            "probeURL": "https://www.gstatic.com/generate_204",
            "probeInterval": "1m",
            "enableConcurrency": True,
        },
    }
    return config


def single_config(remarks, node):
    outbounds = [
        make_outbound(node, "proxy"),
        {"tag": "direct", "protocol": "freedom"},
    ]
    config = base_config(remarks, outbounds, "proxy")
    config["routing"]["rules"].insert(
        0, {"type": "field", "ip": PRIVATE_IPS, "outboundTag": "direct"}
    )
    config["inbounds"][0]["port"] = 10808
    return config


# -------------------- END-TO-END CHECK --------------------

def recv_exact(sock, count):
    data = b""
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part:
            raise OSError("SOCKS connection closed")
        data += part
    return data


def https_through_socks(port, host, path):
    raw = socket.create_connection(("127.0.0.1", port), timeout=E2E_TIMEOUT)
    try:
        raw.settimeout(E2E_TIMEOUT)
        raw.sendall(b"\x05\x01\x00")
        if recv_exact(raw, 2) != b"\x05\x00":
            return False
        host_bytes = host.encode("idna")
        raw.sendall(
            b"\x05\x01\x00\x03" + bytes([len(host_bytes)])
            + host_bytes + (443).to_bytes(2, "big")
        )
        reply = recv_exact(raw, 4)
        if reply[1] != 0:
            return False
        if reply[3] == 1:
            recv_exact(raw, 4)
        elif reply[3] == 3:
            recv_exact(raw, recv_exact(raw, 1)[0])
        elif reply[3] == 4:
            recv_exact(raw, 16)
        else:
            return False
        recv_exact(raw, 2)
        context = ssl.create_default_context()
        with context.wrap_socket(raw, server_hostname=host) as tls:
            request = (
                f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                "User-Agent: Subscription-Health-Check/1.0\r\n"
                "Connection: close\r\n\r\n"
            )
            tls.sendall(request.encode("ascii"))
            status = tls.recv(512).split(b"\r\n", 1)[0]
            return b" 200 " in status or b" 204 " in status
    except (OSError, ssl.SSLError, ValueError):
        return False
    finally:
        try:
            raw.close()
        except OSError:
            pass


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def xray_path():
    path = shutil.which(XRAY_BIN) if os.path.sep not in XRAY_BIN else XRAY_BIN
    if not path or not os.path.isfile(path):
        raise RuntimeError(
            "Xray Core не найден. Установи Xray в GitHub Actions; "
            "публиковать узлы после одной TCP-проверки нельзя."
        )
    return path


def test_node(node):
    binary = xray_path()
    port = free_port()
    config = base_config(
        "single-node-test",
        [make_outbound(node, "proxy"), {"tag": "direct", "protocol": "freedom"}],
        "proxy",
    )
    config["inbounds"][0]["port"] = port
    config["routing"]["rules"].insert(
        0, {"type": "field", "ip": PRIVATE_IPS, "outboundTag": "direct"}
    )

    config_file = None
    process = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix=".json", delete=False
        ) as file:
            json.dump(config, file)
            config_file = file.name
        process = subprocess.Popen(
            [binary, "run", "-c", config_file],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if process.poll() is not None:
                return False
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            return False

        # Два независимых HTTPS endpoint. Достаточно одного успешного ответа.
        for host, path in PROBES:
            if https_through_socks(port, host, path):
                return True
        return False
    except (OSError, subprocess.SubprocessError, ValueError):
        return False
    finally:
        if process:
            process.terminate()
            try:
                process.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=1)
        if config_file and os.path.exists(config_file):
            os.remove(config_file)


def validate_json_with_xray(configs):
    binary = xray_path()
    for index, config in enumerate(configs, 1):
        path = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", suffix=".json", delete=False
            ) as file:
                json.dump(config, file)
                path = file.name
            result = subprocess.run(
                [binary, "run", "-test", "-c", path],
                capture_output=True, text=True, timeout=XRAY_TIMEOUT,
            )
            if result.returncode:
                message = (result.stderr or result.stdout)[-1500:]
                raise RuntimeError(f"Xray rejected profile {index}: {message}")
        finally:
            if path and os.path.exists(path):
                os.remove(path)


def e2e_filter(nodes, label):
    xray_path()
    candidates = sorted(nodes, key=lambda n: n.get("tcp_ms", 999999))
    candidates = candidates[:MAX_CANDIDATES_PER_GROUP]
    log(f"[E2E] {label}: testing {len(candidates)} nodes through Xray")
    good = []
    for index, node in enumerate(candidates, 1):
        if test_node(node):
            node["e2e_ok"] = True
            good.append(node)
            log(f"  [OK] {index}/{len(candidates)} {node['host']}:{node['port']}")
        else:
            log(f"  [FAIL] {index}/{len(candidates)} {node['host']}:{node['port']}")
    log(f"[E2E] {label}: {len(good)} passed")
    return good


# -------------------- SELECTION / TITLES / OUTPUT --------------------

def choose(nodes, limit):
    nodes = sorted(
        nodes,
        key=lambda n: (
            n.get("tcp_ms", 999999),
            0 if n["protocol"] == "vless"
            and n.get("query", {}).get("security") == "reality" else 1,
        ),
    )
    chosen = []
    source_counts = {}
    used = set()
    for node in nodes:
        if len(chosen) >= limit:
            break
        source = sorted(node.get("sources", []))[0] if node.get("sources") else "unknown"
        if source_counts.get(source, 0) >= 5:
            continue
        key = node_key(node)
        if key not in used:
            chosen.append(node)
            used.add(key)
            source_counts[source] = source_counts.get(source, 0) + 1
    for node in nodes:
        if len(chosen) >= limit:
            break
        key = node_key(node)
        if key not in used:
            chosen.append(node)
            used.add(key)
    return chosen


def flag_and_country(node):
    code = node.get("country_code", "UN")
    return COUNTRIES.get(code, ("Неизвестно", "🌐"))


def single_title(node, counters):
    country, flag = flag_and_country(node)
    key = (node.get("country_code", "UN"), node.get("whitelist", False))
    counters[key] = counters.get(key, 0) + 1
    title = f"{flag} {country}-{counters[key]}"
    if node.get("whitelist"):
        title += " - 🏳️ Белые списки"
    return title


def validate_output(configs):
    if len(configs) < 3:
        raise RuntimeError("Слишком мало профилей; старый файл не будет заменён")
    if "белые списки" not in configs[0]["remarks"].casefold():
        raise RuntimeError("Первый профиль должен быть автоподбором белых списков")
    if "обычный" not in configs[1]["remarks"].casefold():
        raise RuntimeError("Второй профиль должен быть обычным автоподбором")
    for config in configs:
        for outbound in config.get("outbounds", []):
            if outbound.get("protocol") not in (
                "vless", "vmess", "shadowsocks", "freedom", "blackhole"
            ):
                raise RuntimeError("Запрещённый протокол в результирующем JSON")


def atomic_write(path, content):
    folder = os.path.dirname(path) or "."
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=folder,
            prefix=".subscription-", suffix=".tmp", delete=False,
        ) as file:
            file.write(content)
            temp_path = file.name
        os.replace(temp_path, path)
        temp_path = None
    finally:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)


# -------------------- MAIN --------------------

def main():
    started = time.time()
    log("=== SUBSCRIPTION BUILDER ===")
    nodes = collect_nodes()
    if not nodes:
        raise RuntimeError("Источники не вернули подходящих серверов")

    reachable = tcp_filter(nodes)
    if not reachable:
        raise RuntimeError("Нет TCP-доступных узлов. Старый JSON сохранён")

    whitelist_candidates = [n for n in reachable if n["whitelist"]]
    ordinary_candidates = [n for n in reachable if not n["whitelist"]]

    whitelist_good = e2e_filter(whitelist_candidates, "whitelist")
    ordinary_good = e2e_filter(ordinary_candidates, "ordinary")

    if not whitelist_good:
        raise RuntimeError(
            "Нет ни одного узла белых списков, прошедшего Xray + HTTPS. "
            "Публикация отменена, старый файл сохранён."
        )
    if not ordinary_good:
        raise RuntimeError(
            "Нет ни одного обычного узла, прошедшего Xray + HTTPS. "
            "Публикация отменена, старый файл сохранён."
        )

    all_good = enrich_geo(whitelist_good + ordinary_good)
    whitelist_good = [n for n in all_good if n["whitelist"]]
    ordinary_good = [n for n in all_good if not n["whitelist"]]

    whitelist_group = choose(whitelist_good, AUTO_SIZE)
    ordinary_group = choose(ordinary_good, AUTO_SIZE)
    if not whitelist_group or not ordinary_group:
        raise RuntimeError("Недостаточно проверенных серверов для двух автоподборов")

    output = [
        auto_config(
            f"Автоподбор - Белые списки ({len(whitelist_group)})",
            whitelist_group,
        ),
        auto_config(
            f"Автоподбор - Обычный ({len(ordinary_group)})",
            ordinary_group,
        ),
    ]

    selected = []
    used = set()
    for node in whitelist_group + ordinary_group:
        key = node_key(node)
        if key not in used:
            selected.append(node)
            used.add(key)

    extras = [
        n for n in all_good
        if node_key(n) not in used
    ]
    for node in choose(extras, MAX_SINGLE_PROFILES):
        if len(selected) >= MAX_SINGLE_PROFILES:
            break
        selected.append(node)
        used.add(node_key(node))

    counters = {}
    for node in selected:
        output.append(single_config(single_title(node, counters), node))

    validate_output(output)
    validate_json_with_xray(output)

    serialized = json.dumps(output, ensure_ascii=False, separators=(",", ":"))
    json.loads(serialized)
    atomic_write(OUTPUT_FILE, serialized)
    atomic_write(INFO_FILE, SUBSCRIPTION_NAME + "\n" + SUBSCRIPTION_DESCRIPTION + "\n")

    log(
        f"[DONE] profiles={len(output)}, single={len(selected)}, "
        f"whitelist_ok={len(whitelist_good)}, ordinary_ok={len(ordinary_good)}, "
        f"elapsed={time.time() - started:.1f}s"
    )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log("Build cancelled")
        sys.exit(1)
    except Exception as exc:
        log(f"BUILD ERROR: {exc}")
        sys.exit(1)
