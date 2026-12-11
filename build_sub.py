
#!/usr/bin/env python3
"""
Собирает подписку для Incy из публичных списков + 2 группы автоподбора.

Запуск:
    python3 build_sub.py

Опционально:
    XRAY=/path/to/xray python3 build_sub.py

XRAY дополнительно проверяет формат конфигураций.
"""

import base64
import json
import os
import re
import subprocess
import sys
import unicodedata
import urllib.request
import urllib.parse as up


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


AUTO_SIZE = 50
LIST_SIZE = 200

PROBE_URL = 'https://www.gstatic.com/generate_204'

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

# Trojan намеренно отсутствует.
SCHEMES = (
    'vless://',
    'vmess://',
    'ss://'
)


# Реклама и мусор, которые удаляются из названий.
AD_RE = re.compile(
    r'(AetrisVPN|LimeVPN|LimeHi|@\w+|HardVPN|RKP|Kizyak|Morph|'
    r'V2ray|AutoAiVPN|getmyvpn|'
    r'\[BL\]|\[WL\]|Сервер\s*\d+|Server\s*\d+|FREE|free|vpn|VPN|'
    r'channel|Channel|bypass|Bypass|configs?|Configs?)',
    re.I
)


FLAG_RE = re.compile(
    r'^([\U0001F1E0-\U0001F1FF]{2})\s*'
)


# Нежелательные названия.
# NFKC позволяет обнаруживать в том числе полноширинные буквы.
BLOCKED_NAMES = re.compile(
    r'segaro|'
    r'trojan|'
    r'эщкерия|'
    r'подписка\s+не\s+работает',
    re.IGNORECASE
)


def normalize_server_name(name):
    """
    Нормализует Unicode и пробелы.
    Например, полноширинное ＳＥＧＡＲＯ превращается в SEGARO.
    """

    name = unicodedata.normalize('NFKC', str(name or ''))
    name = re.sub(r'\s+', ' ', name)

    return name.strip()


def is_blocked_server(p):
    """
    Проверяет протокол и название сервера.
    Trojan удаляется независимо от его названия.
    """

    if p.get('proto', '').lower() == 'trojan':
        return True

    name = normalize_server_name(p.get('name', ''))

    return bool(BLOCKED_NAMES.search(name))


def b64dec(s):
    s = s.strip().replace('-', '+').replace('_', '/')
    s += '=' * (-len(s) % 4)

    return base64.b64decode(s).decode('utf-8', 'ignore')


def fetch(url):
    req = urllib.request.Request(
        url,
        headers={'User-Agent': 'Mozilla/5.0'}
    )

    return urllib.request.urlopen(
        req,
        timeout=60
    ).read().decode('utf-8', 'ignore')


def links_from(raw):
    t = raw.strip()

    if re.fullmatch(r'[A-Za-z0-9+/=_\-\s]+', t[:200] or ' '):
        try:
            t = b64dec(t)
        except Exception:
            pass

    return [
        line.strip()
        for line in t.replace('\r', '').split('\n')
        if line.strip().startswith(SCHEMES)
    ]


def parse(link):
    try:
        if link.startswith('vmess://'):
            j = json.loads(b64dec(link[8:]))

            return {
                'proto': 'vmess',
                'host': j['add'],
                'port': int(j['port']),
                'id': j['id'],
                'j': j,
                'q': {},
                'name': j.get('ps', '')
            }

        u = up.urlsplit(link)

        q = {
            k: v[0]
            for k, v in up.parse_qs(u.query).items()
        }

        name = up.unquote(u.fragment)

        if u.scheme == 'ss':
            body = link[5:].split('#')[0]

            if '@' in body:
                ui, hp = body.rsplit('@', 1)

                try:
                    mp = b64dec(ui)
                except Exception:
                    mp = up.unquote(ui)

            else:
                mp, hp = b64dec(
                    body.split('?')[0]
                ).rsplit('@', 1)

            method, pw = mp.split(':', 1)
            host, port = hp.split('?')[0].rsplit(':', 1)

            if method not in OK_SS:
                return None

            return {
                'proto': 'ss',
                'host': host.strip('[]'),
                'port': int(port),
                'method': method,
                'pw': pw,
                'q': q,
                'name': name
            }

        if not u.hostname or not u.port:
            return None

        # Trojan здесь также не принимается.
        if u.scheme.lower() == 'trojan':
            return None

        if u.scheme.lower() not in ('vless',):
            return None

        return {
            'proto': u.scheme.lower(),
            'host': u.hostname,
            'port': u.port,
            'id': up.unquote(u.username or ''),
            'q': q,
            'name': name
        }

    except Exception:
        return None


def stream(p):
    q = p.get('q', {})

    net = q.get('type', 'tcp') or 'tcp'
    net = {
        'raw': 'tcp',
        'h2': 'http'
    }.get(net, net)

    sec = q.get('security', 'none') or 'none'

    s = {
        'network': net,
        'security': sec
    }

    if sec == 'tls':
        t = {
            'serverName': (
                q.get('sni')
                or q.get('host')
                or p['host']
            ),
            'allowInsecure': (
                q.get('allowInsecure') in ('1', 'true')
                or q.get('insecure') in ('1', 'true')
            )
        }

        if q.get('fp'):
            t['fingerprint'] = q['fp']

        if q.get('alpn'):
            t['alpn'] = up.unquote(q['alpn']).split(',')

        s['tlsSettings'] = t

    elif sec == 'reality':
        s['realitySettings'] = {
            'serverName': q.get('sni', ''),
            'fingerprint': q.get('fp', 'chrome'),
            'publicKey': q.get('pbk', ''),
            'shortId': q.get('sid', ''),
            'spiderX': up.unquote(q.get('spx', ''))
        }

    if net == 'ws':
        s['wsSettings'] = {
            'path': up.unquote(q.get('path', '/')),
            'headers': (
                {'Host': q['host']}
                if q.get('host')
                else {}
            )
        }

    elif net == 'grpc':
        s['grpcSettings'] = {
            'serviceName': up.unquote(
                q.get('serviceName', '')
            ),
            'multiMode': q.get('mode') == 'multi'
        }

    elif net in ('xhttp', 'splithttp'):
        s['network'] = 'xhttp'

        s['xhttpSettings'] = {
            'path': up.unquote(q.get('path', '/')),
            'host': q.get('host', ''),
            'mode': q.get('mode', 'auto')
        }

    elif net == 'httpupgrade':
        s['httpupgradeSettings'] = {
            'path': up.unquote(q.get('path', '/')),
            'host': q.get('host', '')
        }

    elif net == 'tcp' and q.get('headerType') == 'http':
        s['tcpSettings'] = {
            'header': {
                'type': 'http',
                'request': {
                    'path': [
                        up.unquote(q.get('path', '/'))
                    ],
                    'headers': {
                        'Host': [q.get('host', '')]
                    }
                }
            }
        }

    return s


def outbound(p, tag):
    pr = p['proto']
    q = p.get('q', {})

    if pr == 'trojan':
        raise ValueError(
            'Trojan запрещён и не должен попадать в подписку'
        )

    if pr == 'vless':
        u = {
            'id': p['id'],
            'encryption': q.get('encryption', 'none') or 'none'
        }

        if q.get('flow'):
            u['flow'] = q['flow']

        return {
            'tag': tag,
            'protocol': 'vless',
            'settings': {
                'vnext': [
                    {
                        'address': p['host'],
                        'port': p['port'],
                        'users': [u]
                    }
                ]
            },
            'streamSettings': stream(p)
        }

    if pr == 'ss':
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

    if pr == 'vmess':
        j = p['j']

        qq = {
            'type': j.get('net', 'tcp'),
            'security': (
                'tls'
                if j.get('tls') in ('tls', True)
                else 'none'
            ),
            'sni': j.get('sni') or j.get('host', ''),
            'host': j.get('host', ''),
            'path': j.get('path', '/'),
            'serviceName': j.get('path', '')
        }

        if j.get('alpn'):
            qq['alpn'] = j['alpn']

        if j.get('fp'):
            qq['fp'] = j['fp']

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
                                    j.get('aid', 0) or 0
                                ),
                                'security': (
                                    j.get('scy', 'auto') or 'auto'
                                )
                            }
                        ]
                    }
                ]
            },
            'streamSettings': stream(
                dict(p, q=qq)
            )
        }

    raise ValueError(
        f'Неподдерживаемый протокол: {pr}'
    )


def key(p):
    q = p.get('q', {})

    return (
        p['proto'],
        p['host'].lower(),
        p['port'],
        p.get('id') or p.get('pw'),
        q.get('sni', ''),
        q.get('pbk', ''),
        q.get('type', ''),
        q.get('path', '')
    )


def collect():
    """
    Собирает серверы из всех источников.
    Удаляет Trojan и нежелательные названия до дедупликации.
    """

    seen = {}

    total_trojan = 0
    total_bad_names = 0

    for name, (url, wl) in SOURCES.items():
        try:
            ls = links_from(fetch(url))

        except Exception as e:
            print(
                '!!',
                name,
                e,
                file=sys.stderr
            )
            continue

        n = 0
        removed_trojan = 0
        removed_names = 0

        for link in ls:
            p = parse(link)

            if not p:
                continue

            if p.get('proto', '').lower() == 'trojan':
                removed_trojan += 1
                total_trojan += 1
                continue

            if is_blocked_server(p):
                removed_names += 1
                total_bad_names += 1
                continue

            n += 1
            k = key(p)

            if k in seen:
                seen[k]['srcs'].add(name)
                seen[k]['wl'] |= bool(wl)

            else:
                p['srcs'] = {name}
                p['wl'] = bool(wl)

                seen[k] = p

        print(
            f'{name}: оставлено {n}, '
            f'Trojan удалено {removed_trojan}, '
            f'по названию удалено {removed_names}',
            file=sys.stderr
        )

    print(
        f'Всего удалено Trojan: {total_trojan}',
        file=sys.stderr
    )

    print(
        f'Всего удалено по названиям: {total_bad_names}',
        file=sys.stderr
    )

    return list(seen.values())


def rank(p):
    """
    Приоритет серверов:
    VLESS Reality > VLESS TLS > VMess > Shadowsocks.
    """

    q = p.get('q', {})

    base = {
        'vless': 0,
        'vmess': 2,
        'ss': 3
    }.get(p['proto'], 10)

    if (
        p['proto'] == 'vless'
        and q.get('security') != 'reality'
    ):
        base += 1

    return base


def pick(nodes, size):
    """
    Берём лучшие узлы из разных источников по кругу,
    чтобы пул не зависел от одного списка.
    """

    buckets = {}

    for p in nodes:
        src = min(
            p['srcs'],
            key=lambda s: QUALITY.index(s)
        )

        buckets.setdefault(src, []).append(p)

    for bucket in buckets.values():
        bucket.sort(key=rank)

    order = [
        s for s in QUALITY
        if s in buckets
    ]

    out = []

    while (
        len(out) < size
        and any(buckets[s] for s in order)
    ):
        for s in order:
            if buckets[s] and len(out) < size:
                out.append(buckets[s].pop(0))

    return out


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


def auto_cfg(title, group):
    """
    Создаёт конфигурацию автоподбора.
    """

    tags = [
        f'p{i:03d}'
        for i in range(len(group))
    ]

    outs = [
        outbound(p, tag)
        for p, tag in zip(group, tags)
    ]

    return {
        'remarks': title,
        'log': {
            'loglevel': 'warning'
        },
        'inbounds': inbounds(),
        'outbounds': outs + [
            {
                'tag': 'direct',
                'protocol': 'freedom'
            },
            {
                'tag': 'block',
                'protocol': 'blackhole'
            }
        ],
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


def single_cfg(title, p):
    return {
        'remarks': title,
        'log': {
            'loglevel': 'warning'
        },
        'inbounds': inbounds(),
        'outbounds': [
            outbound(p, 'proxy'),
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


def title_of(p, idx=0):
    """
    Создаёт аккуратные названия серверов.
    """

    raw = normalize_server_name(
        p.get('name', '')
    )

    flag = ''

    m = FLAG_RE.match(raw)

    if m:
        flag = m.group(1) + ' '
        raw = raw[m.end():]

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
        or clean.lower() in (
            'server',
            'сервер',
            'node',
            'proxy',
            'unknown'
        )
    ):
        clean = f'Server {idx:03d}'

    clean = clean[:28]

    prefix = '🏳' if p.get('wl') else '🏴'

    return f'{prefix} {flag}{clean}'.strip()


def xray_ok(cfgs, xray):
    """
    Выкидывает конфиги, которые Xray не принимает.
    Это проверка формата, а не доступности сервера.
    """

    good = []

    for c in cfgs:
        fn = '/tmp/_t.json'

        with open(fn, 'w', encoding='utf-8') as f:
            json.dump(c, f)

        r = subprocess.run(
            [
                xray,
                'run',
                '-test',
                '-c',
                fn
  
