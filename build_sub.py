
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Unlock Sub Generator

Собирает подписку для Incy:
- 2 группы автоподбора;
- отдельные серверы;
- без протокола Trojan;
- без некорректных и рекламных названий.

Запуск:
    python3 build_sub.py

Дополнительно:
    XRAY=/path/to/xray python3 build_sub.py
"""

import base64
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import unicodedata
import urllib.parse as up
import urllib.request


# ============================================================
# ИСТОЧНИКИ
# ============================================================

SOURCES = {
    'aetris_black': (
        'https://raw.githubusercontent.com/flaafix/AetrisVPN-black-list/refs/heads/main/configs.txt',
        0
    ),
    'aetris_white': (
        'https://raw.githubusercontent.com/flaafix/AetrisVPN-white-list-lite/refs/heads/main/AetrisVPN.txt',
        1
    ),
    'apex_alive': (
        'https://raw.githubusercontent.com/Diversan313/apex-parser/main/subs/main/alive_full.txt',
        0
    ),
    'hardvpn_wl': (
        'https://raw.githubusercontent.com/ksenkovsolo/HardVPN-bypass-WhiteLists-/refs/heads/main/vpn-lte/WHITELIST-ALL.txt',
        1
    ),
    'harvester_nonru': (
        'https://raw.githubusercontent.com/luxxuria/harvester/refs/heads/main/non_ru.txt',
        0
    ),
    'hussaroff_wl': (
        'https://raw.githubusercontent.com/hussaroff/lte-universal-checked/refs/heads/main/whitelist.txt',
        1
    ),
    'igareck_black': (
        'https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt',
        0
    ),
    'igareck_reality_wl': (
        'https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/Vless-Reality-White-Lists-Rus-Mobile.txt',
        1
    ),
    'igareck_cidr': (
        'https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/WHITE-CIDR-RU-checked.txt',
        1
    ),
    'kizyak': (
        'https://raw.githubusercontent.com/Maskkost93/kizyak-vpn-4.0/refs/heads/main/kizyakbeta7.txt',
        0
    ),
    'lime_black': (
        'https://raw.githubusercontent.com/LimeHi/LimeVPN/refs/heads/main/blacklist.txt',
        0
    ),
    'lime_white': (
        'https://raw.githubusercontent.com/LimeHi/LimeVPN/refs/heads/main/whitelist.txt',
        1
    ),
    'radikal': (
        'https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt',
        0
    ),
    'rkp_black': (
        'https://raw.githubusercontent.com/RKPchannel/RKP_bypass_configs/refs/heads/main/blacklist.txt',
        0
    ),
    'rkp_white': (
        'https://raw.githubusercontent.com/RKPchannel/RKP_bypass_configs/refs/heads/main/whitelist.txt',
        1
    ),
    'v2tester': (
        'https://raw.githubusercontent.com/funykaly/V2ray-Tester/refs/heads/main/configs/all_secure.txt',
        0
    ),
    'morph_best': (
        'https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt',
        0
    ),
    'morph_lite': (
        'https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/lite.txt',
        0
    ),
    'zieng_wl': (
        'https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt',
        1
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

PROBE_URL = 'https://www.gstatic.com/generate_204'

OUTPUT_FILE = 'unlock-incy-sub.json'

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

# Trojan оставлен здесь только для обнаружения и подсчёта.
# В подписку он никогда не попадёт.
SCHEMES = (
    'vless://',
    'vmess://',
    'trojan://',
    'ss://'
)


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
    r'(AetrisVPN|LimeVPN|LimeHi|@\w+|HardVPN|RKP|Kizyak|Morph|'
    r'V2ray|AutoAiVPN|getmyvpn|'
    r'\[BL\]|\[WL\]|FREE|free|vpn|VPN|'
    r'channel|Channel|bypass|Bypass|configs?|Configs?)',
    re.I
)

FLAG_RE = re.compile(
    r'^([\U0001F1E0-\U0001F1FF]{2})\s*'
)


def normalize_text(value):
    """
    Нормализация Unicode.
    Например, полноширинные ＳＥＧＡＲＯ превращаются в SEGARO.
    """

    value = unicodedata.normalize('NFKC', str(value or ''))
    value = value.replace('\u200b', '')
    value = value.replace('\ufeff', '')
    return value.strip()


def is_blocked_name(name):
    normalized = normalize_text(name).casefold()

    compact = re.sub(r'[\s_\-]+', '', normalized)

    for blocked in BLOCKED_NAMES:
        blocked_normalized = normalize_text(blocked).casefold()
        blocked_compact = re.sub(
            r'[\s_\-]+',
            '',
            blocked_normalized
        )

        if blocked_normalized in normalized:
            return True

        if blocked_compact and blocked_compact in compact:
            return True

    return False


# ============================================================
# BASE64 И ЗАГРУЗКА
# ============================================================

def b64dec(value):
    value = value.strip().replace('-', '+').replace('_', '/')
    value += '=' * (-len(value) % 4)

    return base64.b64decode(value).decode(
        'utf-8',
        'ignore'
    )


def fetch(url):
    request = urllib.request.Request(
        url,
        headers={
            'User-Agent': 'Mozilla/5.0'
        }
    )

    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read().decode(
            'utf-8',
            'ignore'
        )


def links_from(raw):
    text = raw.strip()

    if re.fullmatch(
        r'[A-Za-z0-9+/=_\-\s]+',
        text[:200] or ' '
    ):
        try:
            text = b64dec(text)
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
            data = json.loads(b64dec(link[8:]))

            return {
                'proto': 'vmess',
                'host': data['add'],
                'port': int(data['port']),
                'id': data['id'],
                'j': data,
                'q': {},
                'name': data.get('ps', '')
            }

        parsed_url = up.urlsplit(link)

        query = {
            key: values[0]
            for key, values in up.parse_qs(
                parsed_url.query
            ).items()
        }

        name = normalize_text(
            up.unquote(parsed_url.fragment)
        )

        if parsed_url.scheme == 'ss':
            body = link[5:].split('#')[0]

            if '@' in body:
                user_info, host_port = body.rsplit('@', 1)

                try:
                    decoded = b64dec(user_info)
                except Exception:
                    decoded = up.unquote(user_info)

            else:
                decoded, host_port = b64dec(
                    body.split('?')[0]
                ).rsplit('@', 1)

            method, password = decoded.split(':', 1)

            host, port = host_port.split('?')[0].rsplit(':', 1)

            if method not in OK_SS:
                return None

            return {
                'proto': 'ss',
                'host': host.strip('[]'),
                'port': int(port),
                'method': method,
                'pw': password,
                'q': query,
                'name': name
            }

        if not parsed_url.hostname or not parsed_url.port:
            return None

        return {
            'proto': parsed_url.scheme.lower(),
            'host': parsed_url.hostname,
            'port': parsed_url.port,
            'id': up.unquote(parsed_url.username or ''),
            'q': query,
            'name': name
        }

    except Exception:
        return None


# ============================================================
# ПРОВЕРКА И ФИЛЬТРАЦИЯ СЕРВЕРОВ
# ============================================================

def valid_server(p):
    if not p:
        return False

    # Полностью запрещаем Trojan.
    if p.get('proto') == 'trojan':
        return False

    if p.get('proto') not in ('vless', 'vmess', 'ss'):
        return False

    if not p.get('host'):
        return False

    try:
        port = int(p.get('port', 0))
    except (TypeError, ValueError):
        return False

    if not 1 <= port <= 65535:
        return False

    if is_blocked_name(p.get('name', '')):
        return False

    return True


# ============================================================
# STREAM SETTINGS
# ============================================================

def stream(p):
    query = p.get('q', {})

    network = query.get('type', 'tcp') or 'tcp'
    network = {
        'raw': 'tcp',
        'h2': 'http'
    }.get(network, network)

    security = query.get('security', 'none') or 'none'

    settings = {
        'network': network,
        'security': security
    }

    if security == 'tls':
        tls = {
            'serverName': (
                query.get('sni')
                or query.get('host')
                or p['host']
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

        settings['tlsSettings'] = tls

    elif security == 'reality':
        settings['realitySettings'] = {
            'serverName': query.get('sni', ''),
            'fingerprint': query.get('fp', 'chrome'),
            'publicKey': query.get('pbk', ''),
            'shortId': query.get('sid', ''),
            'spiderX': up.unquote(
                query.get('spx', '')
            )
        }

    if network == 'ws':
        settings['wsSettings'] = {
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
        settings['grpcSettings'] = {
            'serviceName': up.unquote(
                query.get('serviceName', '')
            ),
            'multiMode': query.get('mode') == 'multi'
        }

    elif network in ('xhttp', 'splithttp'):
        settings['network'] = 'xhttp'
        settings['xhttpSettings'] = {
            'path': up.unquote(
                query.get('path', '/')
            ),
            'host': query.get('host', ''),
            'mode': query.get('mode', 'auto')
        }

    elif network == 'httpupgrade':
        settings['httpupgradeSettings'] = {
            'path': up.unquote(
                query.get('path', '/')
            ),
            'host': query.get('host', '')
        }

    elif network == 'tcp' and query.get('headerType') == 'http':
        settings['tcpSettings'] = {
            'header': {
                'type': 'http',
                'request': {
                    'path': [
                        up.unquote(
                            query.get('path', '/')
                        )
                    ],
                    'headers': {
                        'Host': [
                            query.get('host', '')
                        ]
                    }
                }
            }
        }

    return settings


# ============================================================
# OUTBOUND
# ============================================================

def outbound(p, tag):
    protocol = p['proto']
    query = p.get('q', {})

    # Дополнительная защита от Trojan.
    if protocol == 'trojan':
        raise ValueError(
            'Trojan запрещён и не может попасть в подписку'
        )

    if protocol == 'vless':
        user = {
            'id': p['id'],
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
                        'address': p['host'],
                        'port': p['port'],
                        'users': [user]
                    }
                ]
            },
            'streamSettings': stream(p)
        }

    if protocol == 'ss':
        return {
            'tag': tag,
            'protocol': 'shadowsocks',
            'settings': {
                'servers': [
                    {
                        'address': p['host'],
                        'port': p['port'],
                        'method': p['method'],
                        'password': p['pw']
                    }
                ]
            },
            'streamSettings': {
                'network': 'tcp'
            }
        }

    if protocol == 'vmess':
        data = p['j']

        query_data = {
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
            query_data['alpn'] = data['alpn']

        if data.get('fp'):
            query_data['fp'] = data['fp']

        return {
            'tag': tag,
            'protocol': 'vmess',
            'settings': {
                'vnext': [
                    {
                        'address': p['host'],
                        'port': p['port'],
                        'users': [
                            {
                                'id': p['id'],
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
            'streamSettings': stream(
                dict(p, q=query_data)
            )
        }

    raise ValueError(
        f'Неподдерживаемый протокол: {protocol}'
    )


# ============================================================
# ДЕДУПЛИКАЦИЯ
# ============================================================

def key(p):
    query = p.get('q', {})

    return (
        p['proto'],
        p['host'].lower(),
        p['port'],
        p.get('id') or p.get('pw'),
        query.get('sni', ''),
        query.get('pbk', ''),
        query.get('type', ''),
        query.get('path', '')
    )


# ============================================================
# СБОР СЕРВЕРОВ
# ============================================================

def collect():
    seen = {}

    removed_trojan = 0
    removed_names = 0
    removed_invalid = 0

    for source_name, (url, whitelist) in SOURCES.items():

        try:
            links = links_from(fetch(url))

        except Exception as error:
            print(
                f'!! {source_name}: {error}',
                file=sys.stderr
            )
            continue

        accepted = 0

        for link in links:
            parsed = parse(link)

            if not parsed:
                removed_invalid += 1
                continue

            if parsed.get('proto') == 'trojan':
                removed_trojan += 1
                continue

            if is_blocked_name(parsed.get('name', '')):
                removed_names += 1
                continue

            if not valid_server(parsed):
                removed_invalid += 1
                continue

            accepted += 1

            server_key = key(parsed)

            if server_key in seen:
                seen[server_key]['srcs'].add(source_name)
                seen[server_key]['wl'] |= bool(whitelist)

            else:
                parsed['srcs'] = {source_name}
                parsed['wl'] = bool(whitelist)
                seen[server_key] = parsed

        print(
            f'{source_name}: {accepted} серверов',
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

    return list(seen.values())


# ============================================================
# РАНЖИРОВАНИЕ
# ============================================================

def rank(p):
    query = p.get('q', {})

    base = {
        'vless': 0,
        'vmess': 3,
        'ss': 4
    }.get(p['proto'], 10)

    if (
        p['proto'] == 'vless'
        and query.get('security') != 'reality'
    ):
        base += 1

    return base


def pick(nodes, size):
    """
    Выбирает лучшие серверы из разных источников по очереди.
    """

    buckets = {}

    for server in nodes:
        if not valid_server(server):
            continue

        source = min(
            server['srcs'],
            key=lambda item: (
                QUALITY.index(item)
                if item in QUALITY
                else len(QUALITY)
            )
        )

        buckets.setdefault(source, []).append(server)

    for bucket in buckets.values():
        bucket.sort(key=rank)

    order = [
        source
        for source in QUALITY
        if source in buckets
    ]

    result = []

    while len(result) < size and any(
        buckets[source]
        for source in order
    ):
        for source in order:
            if buckets[source] and len(result) < size:
                result.append(
                    buckets[source].pop(0)
                )

    return result


# ============================================================
# INBOUNDS И ROUTING
# ============================================================

PRIVATE = [
    '10.0.0.0/8',
    '172.16.0.0/12',
    '192.168.0.0/16',
    '127.0.0.0/8',
    '169.254.0.0/16'
]


def inbounds():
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

    if not group:
        raise ValueError(
            f'Нельзя создать пустой автоподбор: {title}'
        )

    if any(not valid_server(server) for server in group):
        raise ValueError(
            f'В автоподборе обнаружен запрещённый сервер: {title}'
        )

    tags = [
        f'p{i:03d}'
        for i in range(len(group))
    ]

    outbounds = [
        outbound(server, tag)
        for server, tag in zip(group, tags)
    ]

    return {
        'remarks': title,

        'log': {
            'loglevel': 'warning'
        },

        'inbounds': inbounds(),

        'outbounds': (
            outbounds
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
                    'ip': PRIVATE,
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
            'Попытка добавить запрещённый сервер'
        )

    return {
        'remarks': title,

        'log': {
            'loglevel': 'warning'
        },

        'inbounds': inbounds(),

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
                    'ip': PRIVATE,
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
# НАЗВАНИЯ СЕРВЕРОВ
# ============================================================

def title_of(server, index=0):

    raw = normalize_text(
        server.get('name', '')
    )

    if is_blocked_name(raw):
        raise ValueError(
            f'Запрещённое название сервера: {raw}'
        )

    flag = ''

    match = FLAG_RE.match(raw)

    if match:
        flag = match.group(1) + ' '
        raw = raw[match.end():]

    clean = AD_RE.sub(' ', raw)

    clean = re.sub(
        r'[|•·\-_/\\]+',
        ' ',
        clean
    )

    clean = re.sub(
        r'\s+',
        ' ',
        clean
    ).strip(' .,-')

    if (
        len(clean) < 3
        or clean.casefold() in (
            'server',
            'сервер',
            'node',
            'proxy',
            'unknown'
        )
    ):
        clean = f'Server {index:03d}'

    clean = clean[:28]

    prefix = '🏳' if server.get('wl') else '🏴'

    return f'{prefix} {flag}{clean}'.strip()


# ============================================================
# XRAY VALIDATION
# ============================================================

def xray_ok(configs, xray):
    """
    Проверяет конфигурации через Xray.
    Это проверка формата, а не доступности сервера.
    """

    good = []

    for config in configs:

        with tempfile.NamedTemporaryFile(
            mode='w',
            encoding='utf-8',
            suffix='.json',
            delete=False
        ) as file:
            json.dump(
                config,
                file,
                ensure_ascii=False
            )
            filename = file.name

        try:
            result = subprocess.run(
                [
                    xray,
                    'run',
                    '-test',
                    '-c',
                    filename
                ],
                capture_output=True,
                text=True,
                timeout=30
            )

            if result.returncode == 0:
                good.append(config)

            else:
                print(
                    'Xray отклонил конфигурацию:',
                    result.stderr[-500:],
                    file=sys.stderr
                )

        except Exception as error:
            print(
                f'Ошибка проверки Xray: {error}',
                file=sys.stderr
            )

        finally:
            try:
                os.unlink(filename)
            except OSError:
                pass

    return good


# ============================================================
# ПРОВЕРКА ГОТОВОЙ ПОДПИСКИ
# ============================================================

def validate_output(configs):

    if len(configs) < 3:
        raise ValueError(
            'Подписка содержит слишком мало элементов'
        )

    for config in configs:

        remarks = normalize_text(
            config.get('remarks', '')
        )

        if is_blocked_name(remarks):
            raise ValueError(
                f'Запрещённое название в подписке: {remarks}'
            )

        for item in config.get('outbounds', []):

            protocol = item.get('protocol', '').lower()

            if protocol == 'trojan':
                raise ValueError(
                    'В итоговой подписке обнаружен Trojan'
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
# ОСНОВНАЯ ФУНКЦИЯ
# ============================================================

def main():

    print(
        'Начинаю сбор серверов Unlock...',
        file=sys.stderr
    )

    nodes = collect()

    print(
        f'Уникальных серверов после фильтрации: {len(nodes)}',
        file=sys.stderr
    )

    if len(nodes) < LIST_SIZE:
        raise SystemExit(
            'Недостаточно серверов после фильтрации. '
            'Старый JSON не будет изменён.'
        )

    xray = os.environ.get('XRAY')

    def valid_with_xray(server):
        if not valid_server(server):
            return False

        if not xray:
            return True

        config = single_cfg('test', server)

        return bool(
            xray_ok([config], xray)
        )

    whitelist_nodes = [
        server
        for server in nodes
        if server.get('wl')
    ]

    ordinary_nodes = [
        server
        for server in nodes
        if not server.get('wl')
    ]

    group_whitelist = pick(
        whitelist_nodes,
        AUTO_SIZE * 2
    )

    group_ordinary = pick(
        ordinary_nodes,
        AUTO_SIZE * 2
    )

    if xray:
        group_whitelist = [
            server
            for server in group_whitelist
            if valid_with_xray(server)
        ]

        group_ordinary = [
            server
            for server in group_ordinary
            if valid_with_xray(server)
        ]

    group_whitelist = group_whitelist[:AUTO_SIZE]
    group_ordinary = group_ordinary[:AUTO_SIZE]

    if not group_whitelist:
        raise SystemExit(
            'Нет подходящих серверов для автоподбора белых списков. '
            'Старый JSON сохранён.'
        )

    if not group_ordinary:
        raise SystemExit(
            'Нет подходящих обычных серверов для автоподбора. '
            'Старый JSON сохранён.'
        )

    print(
        f'Автоподбор белых списков: {len(group_whitelist)}',
        file=sys.stderr
    )

    print(
        f'Автоподбор обычных серверов: {len(group_ordinary)}',
        file=sys.stderr
    )

    output = [
        auto_cfg(
            f'🚀 Автоподбор · белые списки ({len(group_whitelist)})',
            group_whitelist
        ),

        auto_cfg(
            f'🚀 Автоподбор · обычный ({len(group_ordinary)})',
            group_ordinary
        )
    ]

    used = {
        id(server)
        for server in (
            group_whitelist + group_ordinary
        )
    }

    listed = list(
        group_whitelist + group_ordinary
    )

    remaining = [
        server
        for server in nodes
        if id(server) not in used
    ]

    candidates = pick(
        remaining,
        LIST_SIZE * 2
    )

    for server in candidates:

        if len(listed) >= LIST_SIZE:
            break

        if valid_with_xray(server):
            listed.append(server)

    for index, server in enumerate(listed, start=1):

        output.append(
            single_cfg(
                title_of(server, index),
                server
            )
        )

    validate_output(output)

    serialized = json.dumps(
        output,
        ensure_ascii=False,
        separators=(',', ':')
    )

    # Проверяем корректность JSON.
    json.loads(serialized)

    # Сначала временный файл, затем безопасная замена.
    temporary_file = OUTPUT_FILE + '.tmp'

    try:
        with open(
            temporary_file,
            'w',
            encoding='utf-8'
        ) as file:
            file.write(serialized)

        os.replace(
            temporary_file,
            OUTPUT_FILE
        )

    finally:
        if os.path.exists(temporary_file):
            os.remove(temporary_file)

    print(
        f'Готово: {len(output)} элементов',
        file=sys.stderr
    )

    print(
        'Автоподборов: 2',
        file=sys.stderr
    )

    print(
        f'Отдельных серверов: {len(output) - 2}',
        file=sys.stderr
    )

    print(
        'Trojan в итоговой подписке: 0',
        file=sys.stderr
    )


if __name__ == '__main__':
    try:
        main()

    except KeyboardInterrupt:
        print(
            'Сборка отменена.',
            file=sys.stderr
        )
        sys.exit(1)

    except Exception as error:
        print(
            f'ОШИБКА СБОРКИ: {error}',
            file=sys.stderr
        )
        sys.exit(1)
    
