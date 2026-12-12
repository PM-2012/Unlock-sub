

#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Unlock Sub Generator
Генератор подписки Unlock для Inci / HAPP.
"""

import base64
import concurrent.futures
import json
import os
import re
import socket
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.parse as up
import urllib.request


# ============================================================
# ИСТОЧНИКИ
# ============================================================

SOURCES = {
    'aetris_black': (
        'https://raw.githubusercontent.com/flaafix/AetrisVPN-black-list/refs/heads/main/configs.txt',
        False
    ),
    'aetris_white': (
        'https://raw.githubusercontent.com/flaafix/AetrisVPN-white-list-lite/refs/heads/main/AetrisVPN.txt',
        True
    ),
    'apex_alive': (
        'https://raw.githubusercontent.com/Diversan313/apex-parser/main/subs/main/alive_full.txt',
        False
    ),
    'hardvpn_wl': (
        'https://raw.githubusercontent.com/ksenkovsolo/HardVPN-bypass-WhiteLists-/refs/heads/main/vpn-lte/WHITELIST-ALL.txt',
        True
    ),
    'harvester_nonru': (
        'https://raw.githubusercontent.com/luxxuria/harvester/refs/heads/main/non_ru.txt',
        False
    ),
    'hussaroff_wl': (
        'https://raw.githubusercontent.com/hussaroff/lte-universal-checked/refs/heads/main/whitelist.txt',
        True
    ),
    'igareck_black': (
        'https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt',
        False
    ),
    'igareck_reality_wl': (
        'https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/Vless-Reality-White-Lists-Rus-Mobile.txt',
        True
    ),
    'igareck_cidr': (
        'https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/WHITE-CIDR-RU-checked.txt',
        True
    ),
    'kizyak': (
        'https://raw.githubusercontent.com/Maskkost93/kizyak-vpn-4.0/refs/heads/main/kizyakbeta7.txt',
        False
    ),
    'lime_black': (
        'https://raw.githubusercontent.com/LimeHi/LimeVPN/refs/heads/main/blacklist.txt',
        False
    ),
    'lime_white': (
        'https://raw.githubusercontent.com/LimeHi/LimeVPN/refs/heads/main/whitelist.txt',
        True
    ),
    'radikal': (
        'https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt',
        False
    ),
    'rkp_black': (
        'https://raw.githubusercontent.com/RKPchannel/RKP_bypass_configs/refs/heads/main/blacklist.txt',
        False
    ),
    'rkp_white': (
        'https://raw.githubusercontent.com/RKPchannel/RKP_bypass_configs/refs/heads/main/whitelist.txt',
        True
    ),
    'v2tester': (
        'https://raw.githubusercontent.com/funykaly/V2ray-Tester/refs/heads/main/configs/all_secure.txt',
        False
    ),
    'morph_best': (
        'https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt',
        False
    ),
    'morph_lite': (
        'https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/lite.txt',
        False
    ),
    'zieng_wl': (
        'https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt',
        True
    ),
}


QUALITY = [
    'igareck_cidr',
    'igareck_reality_wl',
    'hussaroff_wl',
    'lime_white',
    'zieng_wl',
    'hardvpn_wl',
    'aetris_white',
    'rkp_white',
    'igareck_black',
    'morph_lite',
    'radikal',
    'kizyak',
    'lime_black',
    'rkp_black',
    'harvester_nonru',
    'aetris_black',
    'apex_alive',
    'morph_best',
    'v2tester'
]


# ============================================================
# НАСТРОЙКИ
# ============================================================

AUTO_SIZE = 50
LIST_SIZE = 200

CONNECT_TIMEOUT = 3.5
MAX_WORKERS = 64

PROBE_URL = 'https://www.gstatic.com/generate_204'
OUTPUT_FILE = 'unlock-incy-sub.json'

SCHEMES = (
    'vless://',
    'vmess://',
    'trojan://',
    'ss://'
)

OK_SS = {
    'aes-128-gcm',
    'aes-256-gcm',
    'chacha20-poly1305',
    'chacha20-ietf-poly1305',
    'xchacha20-poly1305',
    'xchacha20-ietf-poly1305',
    '2022-blake3-aes-128-gcm',
    '2022-blake3-aes-256-gcm',
    '2022-blake3-chacha20-poly1305',
    'none'
}


# ============================================================
# ФИЛЬТРАЦИЯ НАЗВАНИЙ
# ============================================================

BLOCKED_NAMES = (
    'segaro',
    'seg aro',
    'сегаро',
    'эщкерия',
    'подписка не работает',
    'subscription not working',
    'subscription does not work',
)

AD_RE = re.compile(
    r'(AetrisVPN|LimeVPN|LimeHi|@\w+|HardVPN|RKP|Kizyak|'
    r'Morph|V2ray|AutoAiVPN|getmyvpn|'
    r'\[BL\]|\[WL\]|FREE|VPN|channel|bypass|configs?)',
    re.I
)

FLAG_RE = re.compile(
    r'([\U0001F1E6-\U0001F1FF]{2})'
)


def normalize_text(value):
    value = unicodedata.normalize(
        'NFKC',
        str(value or '')
    )

    value = value.replace('\u200b', '')
    value = value.replace('\ufeff', '')

    return value.strip()


def is_blocked_name(name):
    normalized = normalize_text(name).casefold()

    compact = re.sub(
        r'[\s_\-]+',
        '',
        normalized
    )

    for blocked in BLOCKED_NAMES:
        blocked = normalize_text(blocked).casefold()

        blocked_compact = re.sub(
            r'[\s_\-]+',
            '',
            blocked
        )

        if blocked in normalized:
            return True

        if blocked_compact in compact:
            return True

    return False


# ============================================================
# СТРАНЫ И ФЛАГИ
# ============================================================

COUNTRIES = {
    'DE': 'Германия',
    'NL': 'Нидерланды',
    'US': 'США',
    'GB': 'Великобритания',
    'UK': 'Великобритания',
    'FR': 'Франция',
    'FI': 'Финляндия',
    'SE': 'Швеция',
    'NO': 'Норвегия',
    'PL': 'Польша',
    'CZ': 'Чехия',
    'CH': 'Швейцария',
    'AT': 'Австрия',
    'BE': 'Бельгия',
    'ES': 'Испания',
    'IT': 'Италия',
    'PT': 'Португалия',
    'TR': 'Турция',
    'JP': 'Япония',
    'SG': 'Сингапур',
    'HK': 'Гонконг',
    'KR': 'Южная Корея',
    'IN': 'Индия',
    'CA': 'Канада',
    'AU': 'Австралия',
    'BR': 'Бразилия',
    'RU': 'Россия',
    'KZ': 'Казахстан',
    'UA': 'Украина',
    'RO': 'Румыния',
    'BG': 'Болгария',
    'GR': 'Греция',
    'IE': 'Ирландия',
    'IS': 'Исландия',
    'LV': 'Латвия',
    'LT': 'Литва',
    'EE': 'Эстония',
    'MD': 'Молдова',
    'GE': 'Грузия',
    'AM': 'Армения',
    'AZ': 'Азербайджан',
    'AE': 'ОАЭ',
    'ID': 'Индонезия',
    'TH': 'Таиланд',
    'VN': 'Вьетнам',
    'MY': 'Малайзия',
    'MX': 'Мексика',
    'AR': 'Аргентина',
    'CL': 'Чили',
    'ZA': 'ЮАР',
    'CY': 'Кипр',
    'LU': 'Люксембург',
    'DK': 'Дания',
    'HR': 'Хорватия',
    'RS': 'Сербия',
    'SK': 'Словакия',
    'SI': 'Словения',
    'HU': 'Венгрия',
    'IL': 'Израиль',
    'CN': 'Китай',
    'TW': 'Тайвань',
}

COUNTRY_ALIASES = {
    'germany': 'Германия',
    'deutschland': 'Германия',
    'netherlands': 'Нидерланды',
    'holland': 'Нидерланды',
    'united states': 'США',
    'usa': 'США',
    'america': 'США',
    'united kingdom': 'Великобритания',
    'england': 'Великобритания',
    'france': 'Франция',
    'finland': 'Финляндия',
    'sweden': 'Швеция',
    'norway': 'Норвегия',
    'poland': 'Польша',
    'czech': 'Чехия',
    'switzerland': 'Швейцария',
    'austria': 'Австрия',
    'belgium': 'Бельгия',
    'spain': 'Испания',
    'italy': 'Италия',
    'portugal': 'Португалия',
    'turkey': 'Турция',
    'japan': 'Япония',
    'singapore': 'Сингапур',
    'canada': 'Канада',
    'australia': 'Австралия',
    'russia': 'Россия',
    'kazakhstan': 'Казахстан',
    'ukraine': 'Украина',
    'romania': 'Румыния',
    'bulgaria': 'Болгария',
    'ireland': 'Ирландия',
    'latvia': 'Латвия',
    'lithuania': 'Литва',
    'estonia': 'Эстония',
    'georgia': 'Грузия',
    'uae': 'ОАЭ',
    'thailand': 'Таиланд',
    'vietnam': 'Вьетнам',
    'malaysia': 'Малайзия',
    'hong kong': 'Гонконг',
    'south korea': 'Южная Корея',
    'korea': 'Южная Корея',
    'china': 'Китай',
    'taiwan': 'Тайвань',
}


def flag_to_country(flag):
    if not flag or len(flag) != 2:
        return None

    try:
        code = ''.join(
            chr(ord(char) - 0x1F1E6 + ord('A'))
            for char in flag
        )

        return COUNTRIES.get(code)

    except Exception:
        return None


def country_from_name(name):
    normalized = normalize_text(name).casefold()

    match = FLAG_RE.search(normalized)

    if match:
        country = flag_to_country(match.group(1))

        if country:
            return country

    for alias, country in COUNTRY_ALIASES.items():
        if alias in normalized:
            return country

    for code, country in COUNTRIES.items():
        if re.search(
            r'(?<![a-z])' + re.escape(code.casefold()) + r'(?![a-z])',
            normalized
        ):
            return country

    return None


def server_title(server, counters):
    raw = normalize_text(server.get('name', ''))

    country = country_from_name(raw)

    if not country:
        country = 'Сервер'

    whitelist = bool(server.get('wl'))

    key = (country, whitelist)

    counters[key] = counters.get(key, 0) + 1

    title = f'{country}-{counters[key]}'

    if whitelist:
        title += ' - 🏳Белые списки'

    return title


# ============================================================
# ЗАГРУЗКА И BASE64
# ============================================================

def b64dec(value):
    value = value.strip()
    value = value.replace('-', '+').replace('_', '/')
    value += '=' * (-len(value) % 4)

    return base64.b64decode(
        value
    ).decode(
        'utf-8',
        'ignore'
    )


def fetch(url):
    request = urllib.request.Request(
        url,
        headers={
            'User-Agent': 'Mozilla/5.0 Unlock-Subscription'
        }
    )

    with urllib.request.urlopen(
        request,
        timeout=45
    ) as response:
        return response.read().decode(
            'utf-8',
            'ignore'
        )


def links_from(raw):
    text = raw.strip()

    if not any(
        scheme in text
        for scheme in SCHEMES
    ):
        try:
            decoded = b64dec(text)

            if any(
                scheme in decoded
                for scheme in SCHEMES
            ):
                text = decoded

        except Exception:
            pass

    result = []

    for line in text.replace('\r', '').split('\n'):
        line = line.strip()

        if line.startswith(SCHEMES):
            result.append(line)

    return result


# ============================================================
# РАЗБОР КОНФИГУРАЦИЙ
# ============================================================

def parse(link):
    try:
        if link.startswith('vmess://'):
            data = json.loads(
                b64dec(link[len('vmess://'):])
            )

            return {
                'proto': 'vmess',
                'host': data['add'],
                'port': int(data['port']),
                'id': data['id'],
                'j': data,
                'q': {},
                'name': normalize_text(data.get('ps', ''))
            }

        parsed = up.urlsplit(link)

        query = {
            key: values[0]
            for key, values in up.parse_qs(
                parsed.query
            ).items()
        }

        name = normalize_text(
            up.unquote(parsed.fragment)
        )

        if parsed.scheme.lower() == 'ss':
            body = link[len('ss://'):].split('#')[0]

            if '@' in body:
                user_info, host_port = body.rsplit('@', 1)

                try:
                    decoded = b64dec(user_info)
                except Exception:
                    decoded = up.unquote(user_info)

            else:
                decoded_all = b64dec(
                    body.split('?')[0]
                )

                decoded, host_port = decoded_all.rsplit('@', 1)

            method, password = decoded.split(':', 1)

            host_part = host_port.split('?')[0]
            host, port = host_part.rsplit(':', 1)

            if method.lower() not in OK_SS:
                return None

            return {
                'proto': 'ss',
                'host': host.strip('[]'),
                'port': int(port),
                'method': method.lower(),
                'pw': password,
                'q': query,
                'name': name
            }

        if not parsed.hostname or not parsed.port:
            return None

        return {
            'proto': parsed.scheme.lower(),
            'host': parsed.hostname,
            'port': parsed.port,
            'id': up.unquote(parsed.username or ''),
            'q': query,
            'name': name
        }

    except Exception:
        return None


# ============================================================
# ПРОВЕРКА КОНФИГУРАЦИЙ
# ============================================================

def valid_server(server):
    if not server:
        return False

    if server.get('proto') == 'trojan':
        return False

    if server.get('proto') not in (
        'vless',
        'vmess',
        'ss'
    ):
        return False

    if not server.get('host'):
        return False

    try:
        port = int(server.get('port', 0))
    except (TypeError, ValueError):
        return False

    if not 1 <= port <= 65535:
        return False

    if is_blocked_name(server.get('name', '')):
        return False

    if server['proto'] in ('vless', 'vmess'):
        if not server.get('id'):
            return False

    if server['proto'] == 'ss':
        if not server.get('pw'):
            return False

    return True


# ============================================================
# ПРОВЕРКА ДОСТУПНОСТИ TCP
# ============================================================

def tcp_check(server):
    """
    Проверяет, отвечает ли сервер на TCP-соединение.
    Это не полноценная проверка VPN-handshake.
    """

    host = server['host']
    port = int(server['port'])

    try:
        addresses = socket.getaddrinfo(
            host,
            port,
            type=socket.SOCK_STREAM
        )

    except OSError:
        return False

    for family, socktype, proto, _, address in addresses:
        sock = None

        try:
            sock = socket.socket(
                family,
                socktype,
                proto
            )

            sock.settimeout(CONNECT_TIMEOUT)

            if sock.connect_ex(address) == 0:
                return True

        except OSError:
            pass

        finally:
            if sock:
                sock.close()

    return False


def filter_reachable(nodes):
    print(
        f'Проверяю доступность {len(nodes)} серверов...',
        file=sys.stderr
    )

    good = []
    completed = 0

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=MAX_WORKERS
    ) as executor:

        futures = {
            executor.submit(tcp_check, server): server
            for server in nodes
        }

        for future in concurrent.futures.as_completed(futures):
            completed += 1
            server = futures[future]

            try:
                if future.result():
                    good.append(server)

            except Exception:
                pass

            if completed % 50 == 0:
                print(
                    f'Проверено: {completed}/{len(nodes)}',
                    file=sys.stderr
                )

    print(
        f'Доступных TCP-серверов: {len(good)} из {len(nodes)}',
        file=sys.stderr
    )

    return good


# ============================================================
# STREAM SETTINGS
# ============================================================

def stream_settings(server):
    query = server.get('q', {})

    network = query.get('type', 'tcp') or 'tcp'

    network = {
        'raw': 'tcp',
        'h2': 'http'
    }.get(network, network)

    security = query.get('security', 'none') or 'none'

    result = {
        'network': network,
        'security': security
    }

    if security == 'tls':
        tls = {
            'serverName': (
                query.get('sni')
                or query.get('host')
                or server['host']
            ),
            'allowInsecure': (
                query.get('allowInsecure') in ('1', 'true')
                or query.get('insecure') in ('1', 'true')
            )
        }

        if query.get('fp'):
            tls['fingerprint'] = query['fp']

        if query.get('alpn'):
            tls['alpn'] = up.unquote(
                query['alpn']
            ).split(',')

        result['tlsSettings'] = tls

    elif security == 'reality':
        result['realitySettings'] = {
            'serverName': query.get('sni', ''),
            'fingerprint': query.get('fp', 'chrome'),
            'publicKey': query.get('pbk', ''),
            'shortId': query.get('sid', ''),
            'spiderX': up.unquote(
                query.get('spx', '')
            )
        }

    if network == 'ws':
        result['wsSettings'] = {
            'path': up.unquote(
                query.get('path', '/')
            ),
            'headers': (
                {'Host': query['host']}
                if query.get('host')
                else {}
            )
        }

    elif network == 'grpc':
        result['grpcSettings'] = {
            'serviceName': up.unquote(
                query.get('serviceName', '')
            ),
            'multiMode': query.get('mode') == 'multi'
        }

    elif network in ('xhttp', 'splithttp'):
        result['network'] = 'xhttp'

        result['xhttpSettings'] = {
            'path': up.unquote(
                query.get('path', '/')
            ),
            'host': query.get('host', ''),
            'mode': query.get('mode', 'auto')
        }

    elif network == 'httpupgrade':
        result['httpupgradeSettings'] = {
            'path': up.unquote(
                query.get('path', '/')
            ),
            'host': query.get('host', '')
        }

    return result


# ============================================================
# OUTBOUND
# ============================================================

def outbound(server, tag):
    protocol = server['proto']
    query = server.get('q', {})

    if protocol == 'trojan':
        raise ValueError('Trojan запрещён')

    if protocol == 'vless':
        user = {
            'id': server['id'],
            'encryption': (
                query.get('encryption', 'none') or 'none'
            )
        }

        if query.get('flow'):
            user['flow'] = query['flow']

        return {
            'tag': tag,
            'protocol': 'vless',
            'settings': {
                'vnext': [
                    {
                        'address': server['host'],
                        'port': server['port'],
                        'users': [user]
                    }
                ]
            },
            'streamSettings': stream_settings(server)
        }

    if protocol == 'ss':
        return {
            'tag': tag,
            'protocol': 'shadowsocks',
            'settings': {
                'servers': [
                    {
                        'address': server['host'],
                        'port': server['port'],
                        'method': server['method'],
                        'password': server['pw']
                    }
                ]
            },
            'streamSettings': {
                'network': 'tcp'
            }
        }

    if protocol == 'vmess':
        data = server['j']

        vmess_query = {
            'type': data.get('net', 'tcp'),
            'security': (
                'tls'
if data.get('tls') in ('tls', True)
                else 'none'
            ),
            'sni': (
                data.get('sni')
                or data.get('host', '')
            ),
            'host': data.get('host', ''),
            'path': data.get('path', '/'),
            'serviceName': data.get('path', '')
        }

        if data.get('alpn'):
            vmess_query['alpn'] = data['alpn']

        if data.get('fp'):
            vmess_query['fp'] = data['fp']

        vmess_server = dict(
            server,
            q=vmess_query
        )

        return {
            'tag': tag,
            'protocol': 'vmess',
            'settings': {
                'vnext': [{
                        'address': server['host'],
                        'port': server['port'],
                        'users': [
                            {
                                'id': server['id'],
                                'alterId': int(
                                    data.get('aid', 0) or 0
                                ),
                                'security': (
                                    data.get('scy', 'auto')
                                    or 'auto'
                                )
                            }
                        ]
                    }
                ]
            },
            'streamSettings': stream_settings(vmess_server)
                              }
        raise ValueError(
        f'Неподдерживаемый протокол: {protocol}'
        )
        
# ============================================================
# ДЕДУПЛИКАЦИЯ
# ============================================================

def server_key(server):
    query = server.get('q', {})

    return (
        server['proto'],
        server['host'].lower(),
        server['port'],
        server.get('id') or server.get('pw'),
        query.get('sni', ''),
        query.get('pbk', ''),
        query.get('type', ''),
        query.get('path', '')
    )


# ============================================================
# СБОР СЕРВЕРОВ ИЗ ИСТОЧНИКОВ
# ============================================================

def collect():
    servers = {}

    removed_trojan = 0
    removed_names = 0
    removed_invalid = 0

    for source_name, (url, whitelist) in SOURCES.items():
        print(
            f'Загружаю источник: {source_name}',
            file=sys.stderr
        )

        try:
            raw = fetch(url)
            links = links_from(raw)

        except Exception as error:
            print(
                f'Ошибка источника {source_name}: {error}',
                file=sys.stderr
            )
            continue

        source_count = 0

        for link in links:
            server = parse(link)

            if not server:
                removed_invalid += 1
                continue

            if server.get('proto') == 'trojan':
                removed_trojan += 1
                continue

            if is_blocked_name(server.get('name', '')):
                removed_names += 1
                continue

            if not valid_server(server):
                removed_invalid += 1
                continue

            key = server_key(server)

            if key in servers:
                servers[key]['srcs'].add(source_name)

                if whitelist:
                    servers[key]['wl'] = True

            else:
                server['srcs'] = {source_name}
                server['wl'] = bool(whitelist)

                servers[key] = server

            source_count += 1

        print(
            f'  Найдено подходящих конфигураций: {source_count}',
            file=sys.stderr
        )

    result = list(servers.values())

    print(
        '',
        file=sys.stderr
    )

    print(
        f'Уникальных серверов: {len(result)}',
        file=sys.stderr
    )

    print(
        f'Удалено Trojan: {removed_trojan}',
        file=sys.stderr
    )

    print(
        f'Удалено запрещённых названий: {removed_names}',
        file=sys.stderr
    )

    print(
        f'Удалено некорректных конфигураций: {removed_invalid}',
        file=sys.stderr
    )

    return result


# ============================================================
# РАНЖИРОВАНИЕ
# ============================================================

def rank(server):
    query = server.get('q', {})

    protocol_rank = {
        'vless': 0,
        'vmess': 3,
        'ss': 4
    }.get(server['proto'], 10)

    if (
        server['proto'] == 'vless'
        and query.get('security') != 'reality'
    ):
        protocol_rank += 1

    return protocol_rank


# ============================================================
# ВЫБОР СЕРВЕРОВ ИЗ РАЗНЫХ ИСТОЧНИКОВ
# ============================================================

def pick(nodes, size):
    """
    Выбирает серверы по приоритету источников.
    Чередует источники, чтобы не получить весь список
    из одного репозитория.
    """

    buckets = {}

    for server in nodes:
        if not valid_server(server):
            continue

        sources = list(server.get('srcs', set()))

        if not sources:
            continue

        source = min(
            sources,
            key=lambda item: (
                QUALITY.index(item)
                if item in QUALITY
                else len(QUALITY)
            )
        )

        buckets.setdefault(
            source,
            []
        ).append(server)

    for bucket in buckets.values():
        bucket.sort(key=rank)

    order = [
        source
        for source in QUALITY
        if source in buckets
    ]

    result = []

    while len(result) < size:
        added = False

        for source in order:
            if buckets[source] and len(result) < size:
                result.append(
                    buckets[source].pop(0)
                )

                added = True

        if not added:
            break

    return result


# ============================================================
# INBOUNDS И ПРАВИЛА МАРШРУТИЗАЦИИ
# ============================================================

PRIVATE_NETWORKS = [
    '10.0.0.0/8',
    '172.16.0.0/12',
    '192.168.0.0/16',
    '127.0.0.0/8',
    '169.254.0.0/16',
    '::1/128',
    'fc00::/7',
    'fe80::/10'
]


def make_inbounds():
    return [
        {
            'tag': 'socks-in',
            'protocol': 'socks',
            'listen': '127.0.0.1',
            'port': 10808,
            'settings': {
                'udp': True
            },
            'sniffing': {
                'enabled': True,
                'destOverride': [
                    'http',
                    'tls',
                    'quic'
                ]
            }
        },
        {
            'tag': 'http-in',
            'protocol': 'http',
            'listen': '127.0.0.1',
            'port': 10809
        }
    ]


# ============================================================
# АВТОПОДБОР
# ============================================================

def auto_cfg(title, group):
    """
    Создаёт конфигурацию автоподбора.
    Каждый сервер получает отдельный outbound.
    Балансировщик выбирает узел с наименьшим ping.
    """

    if not group:
        raise ValueError(
            f'Пустая группа автоподбора: {title}'
        )

    for server in group:
        if not valid_server(server):
            raise ValueError(
                f'Недопустимый сервер в автоподборе: {title}'
            )

        if server.get('proto') == 'trojan':
            raise ValueError(
                'Trojan запрещён в автоподборе'
            )

    tags = [
        f'node-{index:03d}'
        for index in range(1, len(group) + 1)
    ]

    node_outbounds = [
        outbound(server, tag)
        for server, tag in zip(group, tags)
    ]

    return {
        'remarks': title,

        'log': {
            'loglevel': 'warning'
        },

        'inbounds': make_inbounds(),

        'outbounds': (
            node_outbounds
            + [
                {
                    'tag': 'direct',
                    'protocol': 'freedom'
                },
                {
                    'tag': 'block',
                    'protocol': 'blackhole'
                }
            ]
        ),

        'routing': {
            'domainStrategy': 'IPIfNonMatch',

            'rules': [
                {
                    'type': 'field',
                    'ip': PRIVATE_NETWORKS,
                    'outboundTag': 'direct'
                },
                {
                    'type': 'field',
                    'network': 'tcp,udp',
                    'balancerTag': 'auto'
                }
            ],

            'balancers': [
                {
                    'tag': 'auto',
                    'selector': tags,
                    'strategy': {
                        'type': 'leastPing'
                    }
                }
            ]
        },

        'burstObservatory': {
            'subjectSelector': tags,

            'pingConfig': {
                'destination': PROBE_URL,
                'connectivity': PROBE_URL,
                'interval': '1m',
                'sampling': 2,
                'timeout': '5s'
            }
        },

        'stats': {}
    }


# ============================================================
# ОТДЕЛЬНЫЙ СЕРВЕР
# ============================================================

def single_cfg(title, server):
    if not valid_server(server):
        raise ValueError(
            f'Недопустимый сервер: {title}'
        )

    if server.get('proto') == 'trojan':
        raise ValueError(
            'Trojan запрещён'
        )

    return {
        'remarks': title,

        'log': {
            'loglevel': 'warning'
        },

        'inbounds': make_inbounds(),

        'outbounds': [
            outbound(server, 'proxy'),
            {
                'tag': 'direct',
                'protocol': 'freedom'
            }
        ],

        'routing': {
            'rules': [
                {
                    'type': 'field',
                    'ip': PRIVATE_NETWORKS,
                    'outboundTag': 'direct'
                },
                {
                    'type': 'field',
                    'network': 'tcp,udp',
                    'outboundTag': 'proxy'
                }
            ]
        }
    }


# ============================================================
# ПРОВЕРКА ИТОГОВОЙ ПОДПИСКИ
# ============================================================

def validate_output(configs):
    if len(configs) < 3:
        raise ValueError(
            'В подписке слишком мало конфигураций'
        )

    if len(configs) < 2:
        raise ValueError(
            'Не сформированы автоподборы'
        )

    auto_names = [
        config.get('remarks', '')
        for config in configs[:2]
    ]

    if not any(
        'белые списки' in name.casefold()
        for name in auto_names
    ):
        raise ValueError(
            'Отсутствует автоподбор белых списков'
        )

    if not any(
        'обычный' in name.casefold()
        for name in auto_names
    ):
        raise ValueError(
            'Отсутствует обычный автоподбор'
        )

    for config in configs:
        title = normalize_text(
            config.get('remarks', '')
        )

        if is_blocked_name(title):
            raise ValueError(
                f'Запрещённое название: {title}'
            )

        outbounds = config.get('outbounds', [])

        if not outbounds:
            raise ValueError(
                f'Нет outbound в конфигурации: {title}'
            )

        for item in outbounds:
            protocol = item.get(
                'protocol',
                ''
            ).lower()

            if protocol == 'trojan':
                raise ValueError(
                    'Trojan обнаружен в итоговой подписке'
                )

            if protocol not in (
                'vless',
                'vmess',
                'shadowsocks',
                'freedom',
                'blackhole'
            ):
                raise ValueError(
                    f'Неизвестный протокол: {protocol}'
                )


# ============================================================
# СОХРАНЕНИЕ JSON
# ============================================================

def save_output(configs):
    serialized = json.dumps(
        configs,
        ensure_ascii=False,
        separators=(',', ':')
    )

    # Повторно проверяем JSON перед записью.
    json.loads(serialized)

    output_directory = (
        os.path.dirname(OUTPUT_FILE)
        or '.'
    )

    temporary_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode='w',
            encoding='utf-8',
            suffix='.tmp',
            prefix='unlock-sub-',
            dir=output_directory,
            delete=False
        ) as file:
            file.write(serialized)
            temporary_path = file.name

        # Старый файл заменяется только после успешной записи.
        os.replace(
            temporary_path,
            OUTPUT_FILE
        )

        temporary_path = None

    finally:
        if (
            temporary_path
            and os.path.exists(temporary_path)
        ):
            os.remove(temporary_path)


# ============================================================
# ОСНОВНАЯ ФУНКЦИЯ
# ============================================================

def main():
    started = time.time()

    print(
        '=====================================',
        file=sys.stderr
    )

    print(
        '       UNLOCK SUB GENERATOR',
        file=sys.stderr
    )

    print(
        '=====================================',
        file=sys.stderr
    )

    # 1. Загружаем источники.
    nodes = collect()

    if not nodes:
        raise RuntimeError(
            'Не удалось получить ни одного сервера'
        )

    # 2. Проверяем доступность TCP.
    reachable = filter_reachable(nodes)

    if not reachable:
        raise RuntimeError(
            'Не найдено ни одного доступного TCP-сервера. '
            'Старая подписка сохранена.'
        )

    # 3. Разделяем серверы по типу.
    whitelist_nodes = [
        server
        for server in reachable
        if server.get('wl')
    ]

    ordinary_nodes = [
        server
        for server in reachable
        if not server.get('wl')
    ]

    print(
        f'Серверов белых списков: {len(whitelist_nodes)}',
        file=sys.stderr
    )

    print(
        f'Обычных серверов: {len(ordinary_nodes)}',
        file=sys.stderr
    )

    # 4. Формируем два независимых автоподбора.
    whitelist_group = pick(
        whitelist_nodes,
        AUTO_SIZE
    )

    ordinary_group = pick(
        ordinary_nodes,
        AUTO_SIZE
    )

    if not whitelist_group:
        raise RuntimeError(
            'Нет доступных серверов для автоподбора '
            'белых списков. Старая подписка сохранена.'
        )

    if not ordinary_group:
        raise RuntimeError(
            'Нет доступных обычных серверов для автоподбора. '
            'Старая подписка сохранена.'
        )

    print(
        f'Автоподбор белых списков: {len(whitelist_group)}',
        file=sys.stderr
    )

    print(
        f'Автоподбор обычных серверов: {len(ordinary_group)}',
        file=sys.stderr
    )

    # 5. Создаём первые две конфигурации.
    output = [
        auto_cfg(
            f'Автоподбор - Белые списки ({len(whitelist_group)})',
            whitelist_group
        ),

        auto_cfg(
            f'Автоподбор - Обычный ({len(ordinary_group)})',
            ordinary_group
        )
    ]

    # 6. Добавляем отдельные серверы.
    selected = []
    selected_keys = set()

    for server in whitelist_group + ordinary_group:
        key = server_key(server)

        if key not in selected_keys:
            selected_keys.add(key)
            selected.append(server)

    # Сначала берём оставшиеся серверы.
    remaining = [
        server
        for server in reachable
        if server_key(server) not in selected_keys
    ]

    additional = pick(
        remaining,
        LIST_SIZE
    )

    for server in additional:
        if len(selected) >= LIST_SIZE:
            break

        key = server_key(server)

        if key in selected_keys:
            continue

        selected_keys.add(key)
        selected.append(server)

    # 7. Присваиваем обычные названия.
    counters = {}

    for index, server in enumerate(selected, start=1):
        title = server_title(
            server,
            counters
        )

        output.append(
            single_cfg(
                title,
                server
            )
        )

        if index % 50 == 0:
            print(
                f'Подготовлено отдельных серверов: {index}',
                file=sys.stderr
            )

    # 8. Проверяем результат.
    validate_output(output)

    # 9. Сохраняем подписку.
    save_output(output)

    elapsed = round(
        time.time() - started,
        2
    )

    print(
        '',
        file=sys.stderr
    )

    print(
        '=====================================',
        file=sys.stderr
    )

    print(
        '          СБОРКА УСПЕШНА',
        file=sys.stderr
    )

    print(
        '=====================================',
        file=sys.stderr
    )

    print(
        f'Всего конфигураций: {len(output)}',
        file=sys.stderr
    )

    print(
        f'Автоподборов: 2',
        file=sys.stderr
    )

    print(
        f'Отдельных серверов: {len(output) - 2}',
        file=sys.stderr
    )

    print(
        'Trojan: 0',
        file=sys.stderr
    )

    print(
        f'Время сборки: {elapsed} сек.',
        file=sys.stderr
    )

    print(
        f'Файл: {OUTPUT_FILE}',
        file=sys.stderr
    )


# ============================================================
# ЗАПУСК
# ============================================================

if __name__ == '__main__':
    try:
        main()

    except KeyboardInterrupt:
        print(
            'Сборка отменена пользователем.',
            file=sys.stderr
        )

        sys.exit(1)

    except Exception as error:
        print(
            f'ОШИБКА СБОРКИ: {error}',
            file=sys.stderr
        )

        sys.exit(1)
    
