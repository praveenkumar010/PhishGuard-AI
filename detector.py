"""Offline URL features; never connects to submitted websites."""
import ipaddress, re, math
from urllib.parse import urlsplit, unquote
WORDS={'verify','login','secure','account','update','password','wallet','urgent','confirm','reset','signin','payment','unlock','support'}
def parse(raw):
    raw=raw.strip()
    if not raw or len(raw)>4096 or any(ord(c)<33 for c in raw): raise ValueError('Invalid URL')
    if '://' not in raw: raw='https://'+raw
    p=urlsplit(raw); host=p.hostname
    if p.scheme not in ('http','https') or not host: raise ValueError('HTTP(S) only')
    port=p.port; host=host.encode('idna').decode('ascii').lower().rstrip('.')
    try: ipaddress.ip_address(host); ip=1
    except ValueError:
        ip=0
        if not re.fullmatch(r'[a-z0-9.-]+',host) or '.' not in host or any(not x or len(x)>63 or x.startswith('-') or x.endswith('-') for x in host.split('.')): raise ValueError('Invalid hostname')
    return raw,p,host,port,ip
def features(raw):
    raw,p,h,port,ip=parse(raw)
    tokens=set(re.findall('[a-z]+',unquote(raw).lower()))
    entropy=-sum((h.count(c)/len(h))*math.log2(h.count(c)/len(h)) for c in set(h))
    return [len(raw),len(h),len(p.path),h.count('.'),h.count('-'),sum(c.isdigit() for c in raw),ip,int(p.scheme=='http'),int(p.username is not None),int(port not in (None,80,443)),int('xn--' in h),raw.count('%'),len(p.query),len(WORDS&tokens),max(0,h.count('.')-1) if not ip else 0,entropy]
def assess(url,bundle):
    raw,p,h,port,ip=parse(url); x=features(url); score=float(bundle['model'].predict_proba([x])[0][1])
    flags=[msg for cond,msg in [(ip,'Numeric IP'),(p.scheme=='http','HTTP scheme'),(p.username is not None,'User information in URL'),(port not in (None,80,443),'Unusual port'),('xn--' in h,'Internationalized domain'),(x[13]>=2,'Multiple account-related words'),(x[14]>=2,'Deep subdomains'),(x[12]>80,'Long query'),(x[11]>0,'Encoded characters')] if cond]
    return {'host':h,'risk':'High' if score>=.7 else 'Review' if score>=.35 else 'Low signal','model_score':round(score*100,1),'signals':flags,'notice':'URL-only screening; not a safety verdict or calibrated probability.'}
