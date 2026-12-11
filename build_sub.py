#!/usr/bin/env python3
"""Собирает одну подписку для Incy из публичных списков + 2 группы автоподбора.
Запуск:  python3 build_sub.py            -> unlock-incy-sub.json
Опционально: XRAY=/path/to/xray python3 build_sub.py  (отбросит конфиги, которые xray не принимает)
"""
import base64, json, os, re, subprocess, sys, urllib.request, urllib.parse as up

SOURCES = {  # имя: (url, whitelist?)
 'aetris_black': ('https://raw.githubusercontent.com/flaafix/AetrisVPN-black-list/refs/heads/main/configs.txt', 0),
 'aetris_white': ('https://raw.githubusercontent.com/flaafix/AetrisVPN-white-list-lite/refs/heads/main/AetrisVPN.txt', 1),
 'apex_alive': ('https://raw.githubusercontent.com/Diversan313/apex-parser/main/subs/main/alive_full.txt', 0),
 'hardvpn_wl': ('https://raw.githubusercontent.com/ksenkovsolo/HardVPN-bypass-WhiteLists-/refs/heads/main/vpn-lte/WHITELIST-ALL.txt', 1),
 'harvester_nonru': ('https://raw.githubusercontent.com/luxxuria/harvester/refs/heads/main/non_ru.txt', 0),
 'hussaroff_wl': ('https://raw.githubusercontent.com/hussaroff/lte-universal-checked/refs/heads/main/whitelist.txt', 1),
 'igareck_black': ('https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt', 0),
 'igareck_reality_wl': ('https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/Vless-Reality-White-Lists-Rus-Mobile.txt', 1),
 'igareck_cidr': ('https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/WHITE-CIDR-RU-checked.txt', 1),
 'kizyak': ('https://raw.githubusercontent.com/Maskkost93/kizyak-vpn-4.0/refs/heads/main/kizyakbeta7.txt', 0),
 'lime_black': ('https://raw.githubusercontent.com/LimeHi/LimeVPN/refs/heads/main/blacklist.txt', 0),
 'lime_white': ('https://raw.githubusercontent.com/LimeHi/LimeVPN/refs/heads/main/whitelist.txt', 1),
 'radikal': ('https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt', 0),
 'rkp_black': ('https://raw.githubusercontent.com/RKPchannel/RKP_bypass_configs/refs/heads/main/blacklist.txt', 0),
 'rkp_white': ('https://raw.githubusercontent.com/RKPchannel/RKP_bypass_configs/refs/heads/main/whitelist.txt', 1),
 'v2tester': ('https://raw.githubusercontent.com/funykaly/V2ray-Tester/refs/heads/main/configs/all_secure.txt', 0),
 'morph_best': ('https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt', 0),
 'morph_lite': ('https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/lite.txt', 0),
 'zieng_wl': ('https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt', 1),
}
QUALITY = ['igareck_cidr','igareck_reality_wl','hussaroff_wl','lime_white','zieng_wl','hardvpn_wl','aetris_white','rkp_white',
           'igareck_black','morph_lite','radikal','kizyak','lime_black','rkp_black','harvester_nonru','aetris_black','apex_alive','morph_best','v2tester']
AUTO_SIZE = 50        # узлов в каждой группе автоподбора (больше = тяжелее для телефона)
LIST_SIZE = 200       # сколько отдельных серверов добавить в список
PROBE_URL = 'https://www.gstatic.com/generate_204'
OK_SS = {'aes-128-gcm','aes-256-gcm','chacha20-poly1305','chacha20-ietf-poly1305','xchacha20-poly1305','xchacha20-ietf-poly1305',
         '2022-blake3-aes-128-gcm','2022-blake3-aes-256-gcm','2022-blake3-chacha20-poly1305','none'}
SCHEMES = ('vless://','vmess://','trojan://','ss://')

# Реклама и мусор, который вычищаем из названий
AD_RE = re.compile(
    r'(AetrisVPN|LimeVPN|LimeHi|@\w+|HardVPN|RKP|Kizyak|Morph|V2ray|AutoAiVPN|getmyvpn|'
    r'\[BL\]|\[WL\]|Сервер\s*\d+|Server\s*\d+|FREE|free|vpn|VPN|'
    r'channel|Channel|bypass|Bypass|configs?|Configs?)',
    re.I
)
FLAG_RE = re.compile(r'^([\U0001F1E0-\U0001F1FF]{2})\s*')

def b64dec(s):
    s = s.strip().replace('-','+').replace('_','/'); s += '='*(-len(s)%4)
    return base64.b64decode(s).decode('utf-8','ignore')

def fetch(url):
    req = urllib.request.Request(url, headers={'User-Agent':'Mozilla/5.0'})
    return urllib.request.urlopen(req, timeout=60).read().decode('utf-8','ignore')

def links_from(raw):
    t = raw.strip()
    if re.fullmatch(r'[A-Za-z0-9+/=_\-\s]+', t[:200] or ' '):
        try: t = b64dec(t)
        except Exception: pass
    return [l.strip() for l in t.replace('\r','').split('\n') if l.strip().startswith(SCHEMES)]

def parse(link):
    try:
        if link.startswith('vmess://'):
            j = json.loads(b64dec(link[8:]))
            return dict(proto='vmess', host=j['add'], port=int(j['port']), id=j['id'], j=j, q={}, name=j.get('ps',''))
        u = up.urlsplit(link); q = {k:v[0] for k,v in up.parse_qs(u.query).items()}
        name = up.unquote(u.fragment)
        if u.scheme == 'ss':
            body = link[5:].split('#')[0]
            if '@' in body:
                ui, hp = body.rsplit('@',1)
                try: mp = b64dec(ui)
                except Exception: mp = up.unquote(ui)
            else:
                mp, hp = b64dec(body.split('?')[0]).rsplit('@',1)
            method, pw = mp.split(':',1); host, port = hp.split('?')[0].rsplit(':',1)
            if method not in OK_SS: return None
            return dict(proto='ss', host=host.strip('[]'), port=int(port), method=method, pw=pw, q=q, name=name)
        if not u.hostname or not u.port: return None
        return dict(proto=u.scheme, host=u.hostname, port=u.port, id=up.unquote(u.username or ''), q=q, name=name)
    except Exception:
        return None

def stream(p):
    q = p.get('q', {}); net = q.get('type','tcp') or 'tcp'; net = {'raw':'tcp','h2':'http'}.get(net, net)
    sec = q.get('security','none') or 'none'; s = {'network':net, 'security':sec}
    if sec == 'tls':
        t = {'serverName': q.get('sni') or q.get('host') or p['host'], 'allowInsecure': q.get('allowInsecure') in ('1','true') or q.get('insecure') in ('1','true')}
        if q.get('fp'): t['fingerprint'] = q['fp']
        if q.get('alpn'): t['alpn'] = up.unquote(q['alpn']).split(',')
        s['tlsSettings'] = t
    elif sec == 'reality':
        s['realitySettings'] = {'serverName':q.get('sni',''), 'fingerprint':q.get('fp','chrome'), 'publicKey':q.get('pbk',''), 'shortId':q.get('sid',''), 'spiderX':up.unquote(q.get('spx',''))}
    if net == 'ws': s['wsSettings'] = {'path':up.unquote(q.get('path','/')), 'headers':({'Host':q['host']} if q.get('host') else {})}
    elif net == 'grpc': s['grpcSettings'] = {'serviceName':up.unquote(q.get('serviceName','')), 'multiMode':q.get('mode')=='multi'}
    elif net in ('xhttp','splithttp'): s['network']='xhttp'; s['xhttpSettings'] = {'path':up.unquote(q.get('path','/')), 'host':q.get('host',''), 'mode':q.get('mode','auto')}
    elif net == 'httpupgrade': s['httpupgradeSettings'] = {'path':up.unquote(q.get('path','/')), 'host':q.get('host','')}
    elif net == 'tcp' and q.get('headerType') == 'http':
        s['tcpSettings'] = {'header':{'type':'http','request':{'path':[up.unquote(q.get('path','/'))],'headers':{'Host':[q.get('host','')]}}}}
    return s

def outbound(p, tag):
    pr, q = p['proto'], p.get('q', {})
    if pr == 'vless':
        u = {'id':p['id'], 'encryption':q.get('encryption','none') or 'none'}
        if q.get('flow'): u['flow'] = q['flow']
        return {'tag':tag,'protocol':'vless','settings':{'vnext':[{'address':p['host'],'port':p['port'],'users':[u]}]},'streamSettings':stream(p)}
    if pr == 'trojan':
        return {'tag':tag,'protocol':'trojan','settings':{'servers':[{'address':p['host'],'port':p['port'],'password':p['id']}]},'streamSettings':stream(dict(p, q=dict(q, security=q.get('security','tls'))))}
    if pr == 'ss':
        return {'tag':tag,'protocol':'shadowsocks','settings':{'servers':[{'address':p['host'],'port':p['port'],'method':p['method'],'password':p['pw']}]},'streamSettings':{'network':'tcp'}}
    if pr == 'vmess':
        j = p['j']
        qq = {'type':j.get('net','tcp'), 'security':'tls' if j.get('tls') in ('tls',True) else 'none', 'sni':j.get('sni') or j.get('host',''), 'host':j.get('host',''), 'path':j.get('path','/'), 'serviceName':j.get('path','')}
        if j.get('alpn'): qq['alpn'] = j['alpn']
        if j.get('fp'): qq['fp'] = j['fp']
        return {'tag':tag,'protocol':'vmess','settings':{'vnext':[{'address':p['host'],'port':p['port'],'users':[{'id':p['id'],'alterId':int(j.get('aid',0) or 0),'security':j.get('scy','auto') or 'auto'}]}]},'streamSettings':stream(dict(p, q=qq))}

def key(p):
    q = p.get('q', {})
    return (p['proto'], p['host'].lower(), p['port'], p.get('id') or p.get('pw'), q.get('sni',''), q.get('pbk',''), q.get('type',''), q.get('path',''))

def collect():
    seen = {}
    for name, (url, wl) in SOURCES.items():
        try: ls = links_from(fetch(url))
        except Exception as e: print('!!', name, e, file=sys.stderr); continue
        n = 0
        for l in ls:
            p = parse(l)
            if not p: continue
            n += 1; k = key(p)
            if k in seen: seen[k]['srcs'].add(name); seen[k]['wl'] |= wl
            else: p['srcs'] = {name}; p['wl'] = bool(wl); seen[k] = p
        print(f'{name}: {n}', file=sys.stderr)
    return list(seen.values())

def rank(p):  # лучше: vless reality > vless tls > trojan > vmess > ss
    q = p.get('q', {})
    base = {'vless':0,'trojan':2,'vmess':3,'ss':4}[p['proto']]
    if p['proto'] == 'vless' and q.get('security') != 'reality': base += 1
    return base

def pick(nodes, size):
    """по кругу берём лучшие узлы из разных источников, чтобы пул не зависел от одного списка"""
    buckets = {}
    for p in nodes:
        src = min(p['srcs'], key=lambda s: QUALITY.index(s))
        buckets.setdefault(src, []).append(p)
    for b in buckets.values(): b.sort(key=rank)
    order = [s for s in QUALITY if s in buckets]; out = []
    while len(out) < size and any(buckets[s] for s in order):
        for s in order:
            if buckets[s] and len(out) < size: out.append(buckets[s].pop(0))
    return out

PRIVATE = ['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','127.0.0.0/8','169.254.0.0/16']
def inbounds():
    return [{'tag':'socks-in','protocol':'socks','listen':'127.0.0.1','port':10808,'settings':{'udp':True},'sniffing':{'enabled':True,'destOverride':['http','tls','quic']}},
            {'tag':'http-in','protocol':'http','listen':'127.0.0.1','port':10809}]

def auto_cfg(title, group):
    # Явный список тегов — Incy лучше понимает, чем короткий prefix "p"
    tags = [f'p{i:03d}' for i in range(len(group))]
    outs = [outbound(p, tag) for p, tag in zip(group, tags)]
    return {'remarks': title, 'log': {'loglevel':'warning'}, 'inbounds': inbounds(),
            'outbounds': outs + [{'tag':'direct','protocol':'freedom'}, {'tag':'block','protocol':'blackhole'}],
            'routing': {'domainStrategy':'IPIfNonMatch',
                        'rules': [{'type':'field','ip':PRIVATE,'outboundTag':'direct'},
                                  {'type':'field','network':'tcp,udp','balancerTag':'auto'}],
                        'balancers': [{'tag':'auto','selector':tags,'strategy':{'type':'leastPing'}}]},
            'burstObservatory': {'subjectSelector': tags,
                                 'pingConfig': {'destination':PROBE_URL,'connectivity':PROBE_URL,
                                                'interval':'1m','sampling':2,'timeout':'5s'}},
            'stats': {}}

def single_cfg(title, p):
    return {'remarks': title, 'log': {'loglevel':'warning'}, 'inbounds': inbounds(),
            'outbounds': [outbound(p,'proxy'), {'tag':'direct','protocol':'freedom'}],
            'routing': {'rules': [{'type':'field','ip':PRIVATE,'outboundTag':'direct'}, {'type':'field','network':'tcp,udp','outboundTag':'proxy'}]}}

def title_of(p, idx=0):
    """Чистые названия без рекламы других VPN."""
    raw = re.sub(r'\s+', ' ', (p.get('name') or '')).strip()
    flag = ''
    m = FLAG_RE.match(raw)
    if m:
        flag = m.group(1) + ' '
        raw = raw[m.end():]
    # убираем рекламу
    clean = AD_RE.sub(' ', raw)
    clean = re.sub(r'[|•·\-_/\\]+', ' ', clean)
    clean = re.sub(r'\s+', ' ', clean).strip(' .,-')
    # если почти ничего не осталось — делаем нейтральное имя
    if len(clean) < 3 or clean.lower() in ('server', 'сервер', 'node', 'proxy'):
        clean = f"Server {idx:03d}"
    else:
        clean = clean[:28]
    prefix = '🏳' if p.get('wl') else '🏴'
    return f"{prefix} {flag}{clean}".strip()

def xray_ok(cfgs, xray):
    """выкидывает конфиги, которые xray не принимает (проверка формата, не живости!)"""
    good = []
    for c in cfgs:
        fn = '/tmp/_t.json'; json.dump(c, open(fn,'w'))
        r = subprocess.run([xray,'run','-test','-c',fn], capture_output=True, text=True)
        if r.returncode == 0: good.append(c)
    return good

def main():
    nodes = collect(); print('уникальных:', len(nodes), file=sys.stderr)
    if len(nodes) < 200: sys.exit('слишком мало серверов — старый файл не трогаю')
    xray = os.environ.get('XRAY')
    def valid(p):
        if not xray: return True
        return bool(xray_ok([single_cfg('t', p)], xray))
    wl = [p for p in nodes if p['wl']]; allp = [p for p in nodes if not p['wl']]
    g_wl = pick(wl, AUTO_SIZE * 2); g_all = pick(allp, AUTO_SIZE * 2)
    if xray: g_wl = [p for p in g_wl if valid(p)]; g_all = [p for p in g_all if valid(p)]
    g_wl, g_all = g_wl[:AUTO_SIZE], g_all[:AUTO_SIZE]
    out = [auto_cfg(f'🚀 Автоподбор · белые списки ({len(g_wl)})', g_wl),
           auto_cfg(f'🚀 Автоподбор · обычный ({len(g_all)})', g_all)]
    used = {id(p) for p in g_wl + g_all}; listed = list(g_wl + g_all)
    for p in pick([p for p in nodes if id(p) not in used], LIST_SIZE * 2):
        if len(listed) >= LIST_SIZE: break
        if valid(p): listed.append(p)
    out += [single_cfg(title_of(p, i+1), p) for i, p in enumerate(listed)]
    open('unlock-incy-sub.json','w',encoding='utf-8').write(json.dumps(out, ensure_ascii=False, separators=(',',':')))
    print(f'готово: {len(out)} элементов (2 автоподбора + {len(out)-2} серверов)', file=sys.stderr)
main()
