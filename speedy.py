"""SpeedPanel 9.1 | Run with Python 3.9+ and Windows OpenSSH. Use --demo for an offline tour.
Experimental IPv4 TCP rate limits for direct Xray clients using access logs.
Starts a temporary systemd worker and nftables rules on Apply. Remove all client caps to stop.
"""
import json, os, subprocess, threading, queue
from pathlib import Path

AGENT = r"""import os,re,time,ipaddress,signal,subprocess,json,pathlib,sys,hashlib,secrets
from collections import defaultdict
root=pathlib.Path('/run/speedpanel9')
table='sp9_'+secrets.token_hex(8)
def load(path):
    return json.loads((root/path).read_text())
def report(data):
    temp=root/'report.tmp'
    temp.write_text(json.dumps(dict(data,at=time.time())))
    temp.replace(root/'report')
def nft(lines):
    if not lines:return
    p=subprocess.run(['nft','-f','-'],input='\n'.join(lines)+'\n',text=True,capture_output=True,timeout=4)
    if p.returncode:raise RuntimeError('nft failed: '+p.stderr[:300])
def uid(port,name):
    return hashlib.sha256((str(port)+'\x00'+name).encode()).hexdigest()
def parse(line):
    # Require a direct IPv4 transport peer, an inbound tag and the authenticated email suffix.
    m=re.match(r'^(?:\d{4}[/\-]\d\d[/\-]\d\d[ T]\d\d:\d\d:\d\d(?:\.\d+)?\s+)?(?:from\s+)?(?:tcp:)?(?:\[::ffff:)?([0-9.]+)\]?:(\d+)\s+accepted\s+\S+\s+\[([^\s\]]+)(?:\s+[^\]]*)?\]\s+email:\s+([^\r\n]+)$',line.strip())
    if not m:return
    try:ip=str(ipaddress.IPv4Address(m[1]))
    except ValueError:return
    if not 0<int(m[2])<=65535:return
    return ip,int(m[2]),m[3],m[4]
def active(ports):
    result={}
    for filename in ('/proc/net/tcp','/proc/net/tcp6'):
        path=pathlib.Path(filename)
        if not path.exists():continue
        for line in path.read_text().splitlines()[1:]:
            f=line.split()
            if len(f)<10 or f[3]!='01' or f[9]=='0':continue
            port=int(f[1].split(':')[1],16)
            if port not in ports:continue
            raw,remote=f[2].split(':')
            addr=ipaddress.ip_address(b''.join(int(raw[i:i+8],16).to_bytes(4,sys.byteorder) for i in range(0,len(raw),8)))
            if addr.version==6:addr=addr.ipv4_mapped
            if not addr:continue
            key=(port,str(addr),int(remote,16))
            result[key]=f[9] if key not in result else None
    return result
def create_rules(caps,tbl):
    result=['create table ip '+tbl,'add chain ip '+tbl+' outbound { type filter hook output priority 10; policy accept; }']
    for user,v in caps.items():
        assert re.fullmatch('[a-f0-9]{64}',user)
        rate=int(v['rate'])
        port=int(v['port'])
        assert 1000<=rate<=100000 and (port==443 or 20000<=port<=29999)
        name='u'+user[:24]
        result.append(f'add set ip {tbl} {name} {{ type ipv4_addr . inet_service; flags timeout; timeout 6s; }}')
        result.append(f'add rule ip {tbl} outbound tcp sport {port} ip daddr . tcp dport @{name} counter limit rate over {rate*125} bytes/second burst {max(131072,rate*6)} bytes counter drop')
    return result
def update_sets(tbl,peers,previous,renew):
    cmds=[]
    for key,values in peers.items():
        if previous.get(key)==values and not (renew and values):continue
        name='u'+key[:24]
        cmds.append(f'flush set ip {tbl} {name}')
        if values:
            entries=', '.join(f'{ipaddress.IPv4Address(ip)} . {int(n)}' for ip,n in sorted(values))
            cmds.append(f'add element ip {tbl} {name} {{ '+entries+' }')
    return cmds
def associate(mapping,live,events,tags):
    for key in list(mapping):
        if not live.get(key) or mapping[key][0]!=live[key]:del mapping[key]
    for ip,n,tag,email in events:
        if tag not in tags:continue
        port=tags[tag]
        key=(port,ip,n)
        inode=live.get(key)
        if not inode:continue
        user=uid(port,email)
        if key in mapping and mapping[key][1]!=user:user=None
        mapping[key]=(inode,user)
def watch():
    global table
    caps={}; stream=None; previous={}; mapping={}; last=last_report=0; path=None
    try:
        while True:
            conf=load('config')
            now=time.monotonic()
            changed=caps!=conf['caps']
            if not conf['caps']:
                if caps:nft(['delete table ip '+table]);caps={}
                report({'rev':conf['rev'],'connections':{}})
                return
            target=pathlib.Path(conf['log'])
            stat=target.stat()
            if not stream or target!=path or os.fstat(stream.fileno()).st_ino!=stat.st_ino or stream.tell()>stat.st_size:
                if stream:stream.close()
                path=target
                stream=os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb')
                stream.seek(0,2)
                mapping.clear()
            if changed:
                new='sp9_'+secrets.token_hex(8)
                nft((['delete table ip '+table] if caps else [])+create_rules(conf['caps'],new))
                table=new;caps=conf['caps'];previous={}
            tags={v['tag']:int(v['port']) for v in caps.values()}
            events=[]
            for _ in range(4096):
                pos=stream.tell()
                line=stream.readline(16384)
                if not line:break
                if not line.endswith(b'\n'):
                    if len(line)<16384:stream.seek(pos)
                    break
                entry=parse(line.decode('utf8','replace'))
                if entry:events.append(entry)
            if events or mapping:
                live=active(set(tags.values()))
                associate(mapping,live,events,tags)
            peers={user:set() for user in caps}
            for (_,ip,n),(_,user) in mapping.items():
                if user in caps:peers[user].add((ip,n))
            renew=now-last>=2
            nft(update_sets(table,peers,previous,renew))
            if changed or peers!=previous or now-last_report>=1 or conf['rev']!=locals().get('rev'):
                rev=conf['rev']
                report({'rev':rev,'connections':{k:len(v) for k,v in peers.items()}})
                last_report=now
            previous=peers
            if renew:last=now
            time.sleep(.3)
    finally:
        if caps:nft(['delete table ip '+table])
if __name__=='__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM,lambda *_:sys.exit(0))
    try:watch()
    except Exception as e:
        report({'error':str(e)[:340]})
        sys.exit(1)
"""
REMOTE = "AGENT="+repr(AGENT)+"\n"+r"""
import sys, json, subprocess, pathlib, re, fcntl
import hashlib,sqlite3
mode,port,rate,expected=sys.argv[1:]
p=int(port)
if mode not in ['list','set','remove','legacy'] or not (p==443 or 20000<=p<=29999) or not re.fullmatch(r'[0-9]{3,6}',rate) or not 1000<=int(rate)<=100000:
    sys.exit('Invalid input')
lock=open('/run/speedpanel.lock','a')
fcntl.flock(lock,fcntl.LOCK_EX)
def run(*args):
    result=subprocess.run(args,text=True,capture_output=True)
    if result.returncode: sys.exit(result.stderr.strip() or 'Command failed: '+args[0])
    return result.stdout
routes=json.loads(run('ip','-j','-4','route','show','default'))
routes=[r for r in routes if r.get('dev') and r['dev']!='lo']
if not routes:sys.exit('No IPv4 default interface found.')
dev=min(routes,key=lambda r:r.get('metric',0))['dev']
addresses={a['local'] for iface in json.loads(run('ip','-j','-4','addr','show','dev',dev)) for a in iface.get('addr_info',[]) if 'local' in a}
bindings={'*','[::]','0.0.0.0'}|addresses|{'[::ffff:'+a+']' for a in addresses}
q=run('tc','qdisc','show','dev',dev)
filters=['dev',dev,'egress']
has='qdisc clsact ' in q
rules=run('tc','-s','filter','show',*filters) if has else ''
handle='0x'+format(0x5a0000+p,'x')
selector=filters+['protocol','ip','pref',port,'handle',handle,'flower']
def current(k):
    chunks=[x for x in re.split(r'(?m)^filter ',rules) if re.search(r'\bpref '+k+r'\b',x) and 'handle ' in x]
    if not chunks: return None
    h='0x'+format(0x5a0000+int(k),'x')
    entry=chunks[0]
    if 'police' not in entry or not re.search(r'\bip_proto (tcp|6)\b',entry) or len(chunks)!=1 or not re.search(r'\bhandle '+h+r'\b',entry) or not re.search(r'\bsrc_port '+k+r'\b',entry):
        return 'Other filter'
    match=re.search(r'\brate\s+([0-9.]+)\s*([kmg]?)bit\b',entry,re.I)
    if not match: return 'Check rule'
    return round(float(match[1])*{'':1e-6,'k':.001,'m':1,'g':1000}[match[2].lower()],3)
from collections import defaultdict
def settings(i):
    val=i.get('settings') or {}
    if isinstance(val,str):
        try: val=json.loads(val)
        except ValueError:return {}
    return val if isinstance(val,dict) else {}

def clientnames(i):
    return [str(c.get('email') or 'Client '+str(n+1)) for n,c in enumerate(settings(i).get('clients') or []) if isinstance(c,dict)]

warning=''
file=pathlib.Path('/usr/local/x-ui/bin/config.json')
try:
    config=json.loads(file.read_text()) if file.is_file() else {}
except (OSError,ValueError):
    config={}
    warning='Runtime file unreadable. Using panel and TCP listener checks.'
runtime=defaultdict(list)
panel=defaultdict(list)
for row in config.get('inbounds',[]):
    if str(row.get('port')).isdigit():runtime[str(row['port'])].append(row)
links=defaultdict(list)
modern=False
saved_config={}
try:
    db=sqlite3.connect('file:/etc/x-ui/x-ui.db?mode=ro',uri=True)
    db.row_factory=sqlite3.Row
    db.execute('BEGIN')
    columns={r[1] for r in db.execute('PRAGMA table_info(inbounds)')}
    fields=[x for x in ('id','port','protocol','settings','enable','remark','tag') if x in columns]
    for row in db.execute('SELECT '+','.join(fields)+' FROM inbounds'):
        if str(row['port']).isdigit():panel[str(row['port'])].append(dict(row))
    tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if {'clients','client_inbounds'}<=tables:
        for iid,email in db.execute('SELECT ci.inbound_id,c.email FROM client_inbounds ci JOIN clients c ON c.id=ci.client_id'):
            links[iid].append(str(email or 'Client'))
        modern=True
    if 'settings' in tables:
        try:
            value=db.execute("SELECT value FROM settings WHERE key='xrayTemplateConfig' LIMIT 1").fetchone()
            if value:
                parsed=json.loads(value[0])
                if isinstance(parsed,dict):saved_config=parsed
        except (sqlite3.Error,TypeError,ValueError):pass
    db.close()
except sqlite3.Error:
    warning='Could not read all 3X-UI tables. Check port scope before applying.'

xray_pids=set()
def sockets():
    result=defaultdict(list)
    for line in run('ss','-H','-lntp').splitlines():
        fields=line.split()
        if len(fields)<5:continue
        addr,_,number=fields[3].rpartition(':')
        if not number.isdigit():continue
        owners=re.findall(r'\("([^"]+)"',line)
        direct=bool(owners) and all(owner.lower().startswith('xray') for owner in owners)
        if direct:xray_pids.update(re.findall(r'pid=(\d+)',line))
        result[number].append((addr,direct))
    return result
listeners=sockets()
def listener_state(k):
    sockets_on_port=listeners.get(k,[])
    if not sockets_on_port:return 'No TCP listener'
    if not all(direct for addr,direct in sockets_on_port):return 'Not direct Xray'
    if not any(addr in bindings for addr,direct in sockets_on_port):
        return 'Local listener'
    return 'Direct'
items={}
states={}
for k in set(runtime)|set(panel):
    live=runtime.get(k,[])
    dbrows=panel.get(k,[])
    supported=('vless','vmess','trojan')
    if not any(i.get('protocol') in supported for i in live+dbrows):continue
    actual=[x for i in live for x in clientnames(i)]
    assigned=[x for i in dbrows for x in links[i.get('id')]] if modern else []
    old=[x for i in dbrows for x in clientnames(i)]
    names=assigned or actual or old
    items[k]=sorted(set(names)) or ['Xray inbound']
    state=listener_state(k)
    if k!='443' and not 20000<=int(k)<=29999:state='View only'
    elif len(live)>1 or len(dbrows)>1:state='Multiple inbounds'
    elif state=='Direct':
        if any(i.get('enable',1)==0 for i in dbrows):state='Disabled inbound'
        elif any(settings(i).get('fallbacks') for i in live+dbrows):state='Fallback traffic'
        elif any(i.get('protocol') not in supported for i in live+dbrows):state='Protocol mismatch'
        elif max(len(actual),len(assigned or old))>1:state='Shared port'
        elif len(names)==1 and (not actual or actual==names) and (assigned or (actual and not modern and (not old or old==actual))):
            state='Dedicated'
        else:state='Port only'
    states[k]=state
def state(k):return states.get(k,'No inbound')
def stamp(k):
    identity=[dev,sorted(addresses),runtime.get(k),panel.get(k),items.get(k),state(k),current(k)]
    return hashlib.sha256(json.dumps(identity,sort_keys=True,default=str).encode()).hexdigest()
import os,shutil,secrets,time,stat
root=pathlib.Path('/run/speedpanel9')
unit='speedpanel9.service'
os.umask(0o077)
if root.exists() and (root.is_symlink() or root.stat().st_uid!=0 or root.stat().st_mode & 0o077):
    sys.exit('Unsafe runtime directory.')
def read(key,default):
    try:return json.loads((root/key).read_text())
    except FileNotFoundError:return default
def write(key,content):
    temp=root/(key+'.new')
    temp.write_text(content)
    temp.replace(root/key)
conf=read('config',{'caps':{},'rev':'initial'})
caps=conf['caps']
report=read('report',{})
def uid(k,n):return hashlib.sha256((k+'\x00'+n).encode()).hexdigest()
def token(k,n):
    return hashlib.sha256(json.dumps([stamp(k),n,conf['rev']]).encode()).hexdigest()
def locate(cfg,template,pids):
    def configured(c):
        value=(c.get('log') or {}).get('access')
        return value.strip() if isinstance(value,str) else ''
    def enabled(s):
        return s.lower() not in ('','none','disabled','stdout','stderr','-')
    chosen=configured(cfg)
    saved=configured(template)
    folders=set()
    opened=set()
    for pid in pids:
        proc=pathlib.Path('/proc')/pid
        try:
            if not pathlib.Path(os.readlink(proc/'exe')).name.lower().startswith('xray'):continue
            folders.add(pathlib.Path(os.readlink(proc/'cwd')))
            for fd in (proc/'fd').iterdir():
                try:
                    path=pathlib.Path(os.readlink(fd))
                    if path.is_absolute() and path.suffix=='.log':opened.add(path)
                except OSError:pass
        except OSError:pass
    def regular(p):
        try:return p.suffix=='.log' and not p.is_symlink() and p.is_file() and os.access(p,os.R_OK)
        except (OSError,ValueError):return False
    def paths(text):
        if not enabled(text):return set()
        raw=pathlib.Path(text)
        if raw.is_absolute():return {raw}
        return {(base/raw).absolute() for base in (folders or {file.parent,file.parent.parent})}
    found={x for x in opened if regular(x) and (x in paths(chosen)|paths(saved) or x.name=='access.log')}
    if len(found)==1:return str(found.pop()),'File open in Xray'
    if len(found)>1:return None,'Multiple Xray access logs found. Use one absolute access-log path.'
    if not enabled(chosen):
        if enabled(saved) and cfg:
            return None,'The saved panel path differs from the runtime config. Save and restart Xray, then refresh.'
        if not enabled(saved):
            if cfg or template:return None,'Access logging is off or set to console. Set Access Log to ./access.log, save and restart Xray.'
            return None,'No active access log or readable Xray configuration found. Check the 3X-UI log settings.'
        chosen=saved
    candidates=paths(chosen)
    found={x for x in candidates if regular(x)}
    if len(found)==1:return str(found.pop()),'Configured file found'
    if len(found)>1:return None,'More than one log matches. Use /usr/local/x-ui/access.log as an absolute path.'
    if any(p.is_symlink() for p in candidates):return None,'The log path is a symbolic link. Configure a regular .log file.'
    if not chosen.endswith('.log'):return None,'Set Access Log to a regular .log file such as ./access.log.'
    return None,'Configured but missing or unreadable: '+chosen[:160]+'. Restart Xray, reconnect a client and refresh. Check write permissions if still missing.'
log,reason=locate(config,saved_config,xray_pids)
def diagnose():
    lines=['Xray access log',reason]
    if log:
        lines.append(log)
        try:
            with open(log,'rb') as fp:
                size=fp.seek(0,2)
                fp.seek(max(0,size-65536))
                recent=fp.read(65536).splitlines()
            hits=sum(b' accepted ' in row and b'email: ' in row for row in recent)
            lines.append(str(hits)+' accepted records with client names in the last 64 KiB.')
            if not hits:lines.append('Reconnect the VPN, browse through it, and refresh. Records must include the original TCP peer and email.')
        except OSError:lines.append('Cannot read this file.')
    lines.extend(['','nftables: '+('found' if shutil.which('nft') else 'missing'),'systemd-run: '+('found' if shutil.which('systemd-run') else 'missing')])
    return '\n'.join(lines)
def tagfor(k):
    candidates={str(i['tag']) for i in runtime.get(k,[])+panel.get(k,[]) if i.get('tag')}
    return next(iter(candidates)) if len(candidates)==1 else ''
def ready():
    errors=[]
    if not shutil.which('nft'):errors.append('Missing nft. On Ubuntu install the nftables package first.')
    if not log:errors.append(reason)
    if not shutil.which('systemd-run'):errors.append('systemd-run required.')
    return ' '.join(errors)
if mode=='list':
    data=[]; info={}; seen=set()
    old=set(items)|set(re.findall(r'\bpref (\d+)\b',rules))
    for k in sorted(old,key=int):
        if k!='443' and not 20000<=int(k)<=29999:continue
        cap=current(k)
        if isinstance(cap,(float,int)):data.append([k,'V8 • entire port','Legacy rule',stamp(k),cap])
    issue=ready()
    info['check']=diagnose()
    info['blocked']=issue
    ok=report.get('rev')==conf['rev'] and time.time()-report.get('at',0)<6
    for k in sorted(items,key=int):
        for name in sorted(items[k]):
            key=uid(k,name)
            seen.add(key)
            cfg=caps.get(key)
            r=token(k,name)
            status=state(k)
            if isinstance(current(k),(int,float)):status='Remove V8 first'
            elif status in ('Shared port','Dedicated'):
                status='Client' if tagfor(k) else 'No inbound tag'
            if cfg:
                count=report.get('connections',{}).get(key,0)
                info[r]=('Worker offline' if not ok else f'{count} matched connection(s)' if count else 'Waiting • reconnect client')
            data.append([k,name,status,r,cfg['rate']/1000 if cfg else None])
    for key,cfg in caps.items():
        if key not in seen:
            k=cfg['port'];n=cfg['name']
            data.append([k,n,'Old assignment',token(k,n),cfg['rate']/1000])
    if any(row[2]=='Legacy rule' for row in data):issue='Remove the orange V8 entire-port rule first. It still limits everyone.'
    elif caps and not ok:issue='Worker unavailable. '+report.get('error','Check access logging, then reapply or remove the cap.')
    print(json.dumps([data,issue or warning,info,dev]))
    sys.exit()
if mode=='legacy':
    if stamp(port)!=expected or not isinstance(current(port),(int,float)):
        sys.exit('V8 rule changed. Refresh first.')
    run('tc','filter','del',*selector)
    sys.exit()
candidates=set(items.get(port,[]))|{v['name'] for v in caps.values() if v['port']==port}
matches=[n for n in candidates if token(port,n)==expected]
if len(matches)!=1:sys.exit('Selected client or rules changed. Refresh first.')
name=matches[0];key=uid(port,name)
if mode=='set':
    if current(port) is not None:sys.exit('A port rule already exists. Remove the V8 cap before applying.')
    if name not in items.get(port,[]) or state(port) not in ('Shared port','Dedicated') or not tagfor(port):
        sys.exit('No verified direct Xray client and inbound tag.')
    if ready():sys.exit(ready())
    if any(v['tag']==tagfor(port) and v['port']!=port for v in caps.values()):sys.exit('Ambiguous inbound tag.')
    caps[key]=dict(port=port,name=name,tag=tagfor(port),rate=int(rate))
    conf['log']=log
else:
    if key not in caps:sys.exit('No client cap to remove.')
    del caps[key]
root.mkdir(mode=0o700,exist_ok=True)
conf['rev']=secrets.token_hex(12)
running=subprocess.run(['systemctl','is-active','--quiet',unit]).returncode==0
if not running and caps:
    if not shutil.which('nft'):sys.exit('Install nftables first.')
    write('watch.py',AGENT)
    write('report','{}')
write('config',json.dumps(conf))
if not running and caps:
    run('systemd-run','--quiet','--unit='+unit,'--collect','-p','NoNewPrivileges=yes','-p','ProtectSystem=strict','-p','ReadWritePaths='+str(root),'-p','ProtectHome=yes','-p','CapabilityBoundingSet=CAP_NET_ADMIN','/usr/bin/python3','-I',str(root/'watch.py'))
elif not running:sys.exit()
for _ in range(40):
    time.sleep(.15)
    result=read('report',{})
    if result.get('rev')==conf['rev']:sys.exit()
    if 'error' in result:sys.exit('Worker stopped. Refresh before retrying. '+result['error'])
sys.exit('Worker did not confirm. Refresh to check status.')
"""
import sys, re, time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import ipaddress
HOST=''
def server_ip(raw):
    try:ip=ipaddress.IPv4Address(raw.strip())
    except ValueError:raise ValueError('Enter an IPv4 address only, for example 192.0.2.10.') from None
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_reserved:
        raise ValueError('Enter a usable server IPv4 address.')
    return str(ip)

BG='#0c111c'
CARD='#161f30'
LINE='#28354a'
INK='#eef4ff'
MUTED='#a3b2cb'
ACCENT='#52e1c0'
AMBER='#ffcb82'
BLUE='#9abaff'
FONT='Segoe UI'
DEMO='--demo' in sys.argv

def kilobits(value):
    """Parse user-entered Mbps exactly. No rounding or partial conversion."""
    raw=str(value).strip().replace(',', '.')
    if not re.fullmatch(r'(?:[0-9]{1,3}(?:[.][0-9]{1,3})?|[.][0-9]{1,3})',raw):
        return None
    whole,_,fraction=raw.partition('.')
    k=int(whole or '0')*1000+int(fraction.ljust(3,'0'))
    return k if 1000<=k<=100000 else None

def display(mbps):
    return f'{mbps:.3f}'.rstrip('0').rstrip('.')

def ssh(key, mode='list', port='443', rate=5, token='none', *, host):
    host=server_ip(host)
    if mode not in ('list','set','remove','legacy') or not re.fullmatch(r'443|2[0-9]{4}',port):
        raise ValueError('This port is outside the test range.')
    if not re.fullmatch(r'none|[0-9a-f]{64}',token) or kilobits(rate) is None:
        raise ValueError('Invalid setting. Refresh the list.')
    cmd=['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','IdentitiesOnly=yes',
         '-o','ConnectTimeout=8','-i',key,'ubuntu@'+host,'sudo','-n','python3','-',mode,port,str(kilobits(rate)),token]
    res=subprocess.run(cmd,input=REMOTE,text=True,encoding='utf-8',errors='replace',capture_output=True,
                       timeout=25,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    if res.returncode:
        raise RuntimeError(res.stderr.strip() or 'SSH command failed.')
    if mode=='list':
        return json.loads(res.stdout)

def preview():
    return [['443','Demo A','Dedicated','none',20],['20001','Studio','Dedicated','none',None],
            ['20002','Mobile','Dedicated','none',1],['20003','Home','Shared port','none',None],
            ['20003','Tablet','Shared port','none',None]]

def label(parent,text,size=10,color=INK,bold=False,**kw):
    return tk.Label(parent,text=text,bg=parent['bg'],fg=color,bd=0,padx=0,pady=0,
                    font=(FONT,size,'bold' if bold else 'normal'),**kw)

def button(parent,text,fn,primary=False):
    normal=ACCENT if primary else '#25344c'
    hover='#8cf5d9' if primary else '#354964'
    fg=BG if primary else INK
    b=tk.Button(parent,text=text,command=fn,font=(FONT,10,'bold'),fg=fg,bg=normal,
                activeforeground=fg,activebackground=hover,disabledforeground='#8391a8',
                cursor='hand2',relief='flat',bd=0,padx=14,pady=8,highlightthickness=0)
    b.bind('<Enter>',lambda e:b.config(bg=hover) if b['state']=='normal' else None)
    b.bind('<Leave>',lambda e:b.config(bg=normal) if b['state']=='normal' else None)
    return b

class Panel:
    def __init__(self,root):
        self.root=root
        root.title('SpeedPanel 9.1   /   Download controls'+('   •   DEMO' if DEMO else ''))
        root.configure(bg=BG)
        root.geometry('%dx%d'%(min(1140,root.winfo_screenwidth()-32),min(760,root.winfo_screenheight()-90)))
        root.minsize(875,510)
        root.option_add('*Font',(FONT,10))
        self.traffic={}
        self.rows=preview() if DEMO else []
        self.edits={}
        self.busy=False
        self.online=DEMO
        self.results=queue.Queue()
        self.host=tk.StringVar(value=HOST)
        self.key=tk.StringVar(value='')
        self.query=tk.StringVar()
        top=tk.Frame(root,bg=BG)
        top.pack(fill='x',padx=26,pady=(19,14))
        logo=tk.Canvas(top,width=43,height=43,bg=BG,highlightthickness=0)
        logo.pack(side='left',padx=(0,12))
        logo.create_oval(1,1,42,42,fill='#183e40',outline='')
        for x,h in [(13,7),(21,14),(29,10)]:
            logo.create_line(x,22-h,x,22+h,width=4,capstyle='round',fill=ACCENT)
        label(top,'SpeedPanel',19,INK,True).pack(side='left')
        label(top,'  /  09.1',11,MUTED).pack(side='left')
        self.connection=label(top,'OFFLINE',9,AMBER,True)
        self.connection.pack(side='right')
        if not DEMO:
            self.target=label(top,'',10,MUTED)
            self.target.pack(side='right',padx=10)
        tools=tk.Frame(root,bg=CARD,padx=16,pady=11)
        tools.pack(fill='x',padx=26)
        self.refresh=button(tools,'Refresh clients',lambda:self.request(),True)
        self.refresh.pack(side='right')
        if not DEMO:
            self.pick=button(tools,'Choose key',self.choose)
            self.pick.pack(side='right',padx=10)
            label(tools,'SERVER IP   ',9,BLUE,True).pack(side='left')
            self.ip_entry=tk.Entry(tools,textvariable=self.host,width=17,font=(FONT,11,'bold'),bg=BG,fg=INK,bd=0,
                                   insertbackground=ACCENT,highlightthickness=1,highlightcolor=ACCENT,highlightbackground=LINE)
            self.ip_entry.pack(side='left',ipady=7,padx=(0,18))
            self.ip_entry.bind('<Return>',lambda e:self.request())
            self.host.trace_add('write',self.invalidate)
            label(tools,'SSH KEY    ',9,BLUE,True).pack(side='left')
            self.path=label(tools,'',10,MUTED,anchor='w')
            self.path.pack(side='left',fill='x',expand=True)
            self.path.config(text=self.key.get() or 'Select your SSH key')
        else:
            label(tools,'Offline demo   /   Sample clients only. Changes stay in this window.',10,AMBER,True).pack(side='left')
        heading=tk.Frame(root,bg=BG)
        heading.pack(fill='x',padx=26,pady=(20,6))
        label(heading,'Download limits',16,INK,True).pack(side='left')
        self.count=label(heading,'',10,MUTED)
        self.count.pack(side='left',padx=15)
        search=tk.Entry(heading,textvariable=self.query,relief='flat',insertbackground=ACCENT,
                        bg=CARD,fg=INK,width=20,highlightthickness=1,highlightbackground=LINE,highlightcolor=ACCENT)
        search.pack(side='right',ipady=6)
        label(heading,'Search   ',10,MUTED).pack(side='right')
        if not DEMO:button(heading,'Log check',self.check_log).pack(side='right',padx=14)
        root.bind('<Control-f>',lambda e:search.focus_set())
        label(root,'Client limits • 1–100 Mbps. After applying, reconnect that client and refresh during a download.' if not DEMO else 'Enter 1–100 Mbps and click Apply to try a change with sample clients.',10,MUTED).pack(anchor='w',padx=26,pady=(0,13))
        footer=tk.Frame(root,bg=BG)
        footer.pack(side='bottom',fill='x',padx=26,pady=(10,14))
        self.note=label(footer,'',10,ACCENT,anchor='w',justify='left',wraplength=800)
        self.note.pack(fill='x')
        label(footer,'Experimental   •   Direct IPv4 TCP only. Unmatched connections are unlimited. Client rules reset on reboot.',9,MUTED).pack(anchor='w',pady=(5,0))
        host=tk.Frame(root,bg=BG)
        host.pack(fill='both',expand=True,padx=(26,14))
        self.scroll=tk.Canvas(host,bg=BG,highlightthickness=0)
        sb=ttk.Scrollbar(host,orient='vertical',command=self.scroll.yview)
        self.scroll.config(yscrollcommand=sb.set)
        sb.pack(side='right',fill='y')
        self.scroll.pack(side='left',fill='both',expand=True,padx=(0,6))
        self.cards=tk.Frame(self.scroll,bg=BG)
        window=self.scroll.create_window(0,0,window=self.cards,anchor='nw')
        self.scroll.bind('<Configure>',lambda e:self.scroll.itemconfigure(window,width=e.width))
        self.cards.bind('<Configure>',lambda e:self.scroll.config(scrollregion=self.scroll.bbox('all')))
        root.bind_all('<MouseWheel>',lambda e:self.wheel(-1 if e.delta>0 else 1))
        root.bind_all('<Button-4>',lambda e:self.wheel(-1))
        root.bind_all('<Button-5>',lambda e:self.wheel(1))
        self.query.trace_add('write',lambda *_:self.render(True))
        self.render()
        root.protocol('WM_DELETE_WINDOW',self.close)
        if DEMO:self.note.config(text='Demo mode. No SSH commands are sent.')
        elif self.key.get():self.note.config(text='Check the IP and key, then click Refresh clients to connect.')
        else:self.note.config(text='Choose your local PEM file to load clients.')
    def check_log(self):
        if not self.online:
            messagebox.showinfo('Log check','Click Refresh clients first.');return
        body=self.traffic.get('check','Click Refresh clients to update the log check.')
        messagebox.showinfo('Log check • last refresh',body+'\n\n3X-UI → Xray Configs → Basics → Log → Access Log\nUse ./access.log or /usr/local/x-ui/access.log. Save and restart Xray if you changed it. Then reconnect a client, browse and click Refresh clients. Restarting briefly interrupts connections. Access logs contain private connection details.')
    def wheel(self,direction):
        if self.cards.winfo_height()>self.scroll.winfo_height():
            self.scroll.yview_scroll(direction,'units')
    def close(self):
        if self.busy:
            messagebox.showinfo('Working','Wait for the server response before closing.');return
        self.root.destroy()
    def invalidate(self,*args):
        self.online=False
        self.rows=[]
        self.traffic.clear()
        self.edits.clear()
        self.target.config(text='')
        self.note.config(text='Server changed. Check the SSH key and click Refresh clients.',fg=AMBER)
        self.render(True)
    def choose(self):
        path=filedialog.askopenfilename(title='Choose private SSH key',filetypes=[('PEM key','*.pem'),('All files','*')])
        if path:
            self.invalidate()
            self.key.set(path)
            self.path.config(text=path)
            if self.host.get().strip():self.request()
            else:self.note.config(text='Enter the server IPv4 address and click Refresh clients.')
    def render(self,reset=False):
        for w in self.cards.winfo_children():w.destroy()
        if reset:self.scroll.yview_moveto(0)
        self.connection.config(text='●  OFFLINE DEMO' if DEMO else '●  WORKING' if self.busy else '●  CONNECTED' if self.online else '●  OFFLINE',
                               fg=ACCENT if self.online and not self.busy else AMBER)
        self.refresh.config(state='disabled' if self.busy else 'normal')
        if not DEMO:
            for control in (self.pick,self.ip_entry):
                control.config(state='disabled' if self.busy else 'normal')
        q=self.query.get().strip().lower()
        rows=[r for r in self.rows if q in ' '.join(r[:3]).lower()]
        caps=sum(1 for r in self.rows if r[2]!='Legacy rule' and isinstance(r[4],(int,float)))
        self.count.config(text=f'{len(rows)} rows    /    {caps} client caps')
        if not rows:
            msg='Loading clients…' if self.busy else 'No matching clients' if q else 'No clients found' if self.online else 'Connect to load client controls'
            label(self.cards,msg,13,MUTED).pack(pady=60)
        for row in rows:self.card(row)
    def card(self,row):
        port,name,status,token,cap=row
        identity=(port,name,token)
        allowed=self.online and not self.busy
        can_apply=allowed and status in ('Client','Shared port','Dedicated') and not isinstance(cap,str)
        removable=allowed and isinstance(cap,(int,float)) and (port=='443' or 20000<=int(port)<=29999)
        box=tk.Frame(self.cards,bg=CARD,padx=16,pady=15,highlightthickness=1,highlightbackground=LINE)
        box.pack(fill='x',pady=(0,10))
        who=tk.Frame(box,bg=CARD)
        who.pack(side='left',padx=(0,8))
        short=name if len(name)<=22 else name[:18]+'…'+name[-3:]
        name_label=label(who,short,11,INK,True,width=22,anchor='w')
        name_label.pack(anchor='w')
        if name!=short:
            name_label.config(cursor='hand2')
            name_label.bind('<Button-1>',lambda e:messagebox.showinfo('Client',name+'\nTCP '+port))
        label(who,'TCP '+port+'   /   '+status,9,BLUE if status in ('Client','Dedicated','Shared port') else AMBER,wraplength=200,justify='left').pack(anchor='w',pady=2)
        if status=='Legacy rule':
            label(who,display(cap)+' Mbps total • ALL clients',10,AMBER,True).pack(anchor='w')
            b=button(box,'Remove V8 cap',lambda:self.request('legacy',row))
            b.pack(side='right')
            if not allowed:b.config(state='disabled')
            label(box,'This single V8 rule affects everyone on the port.',10,AMBER,wraplength=300).pack(side='left',expand=True)
            return
        current=('Configured • '+display(cap)+' Mbps') if isinstance(cap,(int,float)) else 'No individual cap'
        active=label(who,current,9,ACCENT if isinstance(cap,(int,float)) else MUTED,True,wraplength=220,justify='left')
        active.pack(anchor='w')
        original=display(cap) if isinstance(cap,(float,int)) and kilobits(cap) else ''
        value=tk.StringVar(value=self.edits.get(identity,original))
        remove=button(box,'Remove cap',lambda:self.request('remove',row))
        remove.pack(side='right')
        if not removable:remove.config(state='disabled',cursor='arrow')
        def explanation():
            if not self.online:return 'Refresh clients to reconnect to your server.'
            if isinstance(cap,str):return 'A separate or unrecognized traffic rule is already using this priority. SpeedPanel will not overwrite it.'
            return {
              'Remove V8 first':'Click Remove V8 cap on the entire-port row first.',
              'No inbound tag':'No unique Xray inbound tag was found. Check the active config. No rule was created.',
              'Old assignment':'This assignment no longer exists. Remove the old limit.',
              'Multiple inbounds':'More than one inbound is bound to this port. Cannot verify a single direct Xray listener.',
              'No TCP listener':'There is no listening TCP socket on this port. Check that the inbound is enabled, Xray is running and the transport uses TCP.',
              'Not direct Xray':'The server could not verify Xray as the sole TCP listener. A reverse proxy or another service may own this port.',
              'Local listener':'This listener is bound to a local or different address. Check the inbound address and reverse proxy.',
              'Disabled inbound':'This inbound is disabled in the 3X-UI database.',
              'Fallback traffic':'This port has fallback traffic. A cap could slow unrelated connections. Use a dedicated inbound without fallbacks.',
              'Protocol mismatch':'The active protocol and panel configuration disagree. Refresh after checking the inbound.',
              'View only':'Choose port 443 or a dedicated port from 20000 to 29999.',
              'Review rule':'The former client is no longer listed. You can still remove the rule.',
              'Port only':'Xray is listening but the client assignment cannot be confirmed.'
            }.get(status,'Requires one active Xray TCP inbound.')
        def submit():
            k=kilobits(value.get())
            if not can_apply:
                messagebox.showinfo('TCP '+port+'  /  '+status,explanation())
            elif self.traffic.get('blocked'):
                self.check_log()
            elif k is None:
                messagebox.showinfo('Enter a speed','Enter 1 to 100 Mbps, with up to three decimal places.')
            elif k/1000==cap and self.traffic.get(token)!='Worker offline':
                messagebox.showinfo('Already active','Already configured. Reconnect the client and refresh to see whether any connections matched.')
            else:
                self.request('set',row,k/1000)
        apply=button(box,'Apply',submit,True)
        apply.pack(side='right',padx=(12,8))
        label(box,'Mbps',10,MUTED).pack(side='right',padx=(7,4))
        field=tk.Entry(box,textvariable=value,width=10,justify='center',font=(FONT,13,'bold'),bg=BG,fg=INK,
                       insertbackground=ACCENT,selectbackground=ACCENT,selectforeground=BG,exportselection=False,
                       bd=0,highlightthickness=2,highlightbackground=LINE,highlightcolor=ACCENT)
        field.pack(side='right',ipady=7)
        if self.busy:field.config(state='disabled')
        hint=label(box,'',9,MUTED,justify='left',wraplength=185)
        hint.pack(side='left',fill='x',expand=True,padx=8)
        def changed(*args):
            if args:self.edits[identity]=value.get()
            k=kilobits(value.get())
            invalid=bool(value.get().strip()) and k is None
            on=can_apply and k is not None and k/1000!=cap
            apply.config(state='disabled' if self.busy else 'normal',text=('Log check' if self.traffic.get('blocked') else 'Apply') if can_apply else 'Why?',bg=ACCENT if on else AMBER if not can_apply else BLUE,cursor='hand2')
            field.config(highlightbackground=AMBER if invalid else LINE,highlightcolor=AMBER if invalid else ACCENT)
            if invalid:msg='Use 1–100 Mbps, up to 3 decimal places.'
            elif self.busy:msg='Checking server…'
            elif not self.online:msg='Refresh to reconnect.'
            elif status=='Remove V8 first':msg='Remove V8 cap above first'
            elif self.traffic.get('blocked'):msg='Setup needed • Log check'
            elif not on and token in self.traffic:msg=self.traffic[token]
            elif status=='View only':msg='Use 443 or 20000–29999.'
            elif isinstance(cap,str):msg='Check the existing filter.'
            elif not can_apply:msg=status+' • Click Why?'

            elif k is None:msg='Enter 1–100 Mbps'
            elif on:msg='Ready to apply'
            else:msg='Configured limit'
            hint.config(text=msg,fg=AMBER if invalid or not can_apply or 'Waiting' in msg or 'offline' in msg else ACCENT if on else MUTED)
        field.bind('<Escape>',lambda e:value.set(original))
        field.bind('<Control-a>',lambda e:(field.selection_range(0,'end'),'break')[1])
        trace_id=value.trace_add('write',changed)
        box.bind('<Destroy>',lambda e:value.trace_remove('write',trace_id))
        field.bind('<Return>',lambda e:apply.invoke())
        changed()
    def request(self,mode='list',row=None,rate=5):
        if self.busy:return
        try:host='192.0.2.10' if DEMO else server_ip(self.host.get())
        except ValueError as exc:
            messagebox.showerror('Server IP',str(exc));return
        key=self.key.get()
        if not DEMO and not Path(key).is_file():
            messagebox.showerror('Key missing','Choose your local PEM file first.');return
        port,name,status,token,cap=row or ['443','','','none',None]
        if mode!='list':
            if not self.online or row not in self.rows:return
            if mode=='set' and self.traffic.get('blocked'):self.check_log();return
            if mode=='set' and (status not in ('Client','Shared port','Dedicated') or kilobits(rate) is None):return
            if mode=='remove' and not isinstance(cap,(int,float)):return
            desc=f'Set the download cap to {display(rate)} Mbps' if mode=='set' else 'Remove the download cap'
            if mode=='legacy':
                if status!='Legacy rule':return
                desc='Remove the old V8 limit for everyone on TCP '+port
                detail='Only the old port-wide rule will be removed.'
            elif mode=='set':
                detail='This starts a temporary server worker if needed. It reads new Xray access records and uses nftables to limit matching IPv4 TCP connections only. Unmatched traffic is not capped. Reconnect this client after applying.'
            else:detail='Only this client rule will be removed.'
            if DEMO:detail='Demo only. No server changes.'
            if not messagebox.askokcancel('Confirm change',f'{desc}?\n\n{host}  /  {name}  •  TCP {port}\n{detail}',default='cancel'):return
        self.busy=True
        self.note.config(text='Refreshing clients…' if mode=='list' else 'Updating and checking the server…',fg=BLUE)
        self.render()
        self.pending=(mode,port,name,rate)
        if DEMO:
            for item in self.rows:
                if mode!='list' and item[:2]==[port,name]:item[4]=rate if mode=='set' else None
            self.results.put((self.rows,'',{},'demo'));self.root.after(100,self.poll);return
        def work():
            try:
                if mode!='list':ssh(key,mode,port,rate,token,host=host)
                self.results.put(ssh(key,host=host))
            except Exception as exc:
                if mode!='list':
                    try:
                        result=ssh(key,host=host)
                        result[2]['action_error']=str(exc)[:600]
                        self.results.put(result)
                        return
                    except Exception:pass
                self.results.put(exc)
        threading.Thread(target=work,daemon=True).start()
        self.root.after(90,self.poll)
    def poll(self):
        try:result=self.results.get_nowait()
        except queue.Empty:
            self.root.after(90,self.poll);return
        self.busy=False
        mode,port,name,rate=self.pending
        if isinstance(result,Exception):
            self.online=False
            if not DEMO:self.target.config(text='')
            self.note.config(text='Connection unverified. Displayed data may be stale. Refresh before retrying.',fg=AMBER)
            self.render()
            messagebox.showerror('SpeedPanel',str(result)[:850]);return
        self.rows,warning,self.traffic,dev=result
        if not DEMO:self.target.config(text=self.host.get().strip()+'   •   '+dev)
        self.online=True
        failure=self.traffic.get('action_error')
        if failure:
            self.note.config(text=warning or 'Change not confirmed. Check the client status.',fg=AMBER)
            self.render()
            messagebox.showerror('Change not confirmed',failure)
            return
        valid={(p,n,t) for p,n,s,t,c in self.rows}
        self.edits={(p,n,t):v for (p,n,t) in valid for (oldp,oldn,_),v in self.edits.items() if (p,n)==(oldp,oldn) and (mode=='list' or (p,n)!=(port,name))}
        msg='Updated at '+time.strftime('%H:%M:%S')
        good=True
        if mode!='list':
            matches=[r[4] for r in self.rows if r[:2]==[port,name]]
            good=(matches==[rate]) if mode=='set' else all(c is None for c in matches)
            msg=(name+'  /  '+(f'{display(rate)} Mbps configured. Reconnect, then refresh to check matches.' if mode=='set' else 'Cap removed')) if good else 'Change was not confirmed. Refresh first.'
        if warning:good=False
        if not warning and not DEMO and mode=='list':msg+='   •   Log file found. Click Log check for details.'
        self.note.config(text=('Demo   /   ' if DEMO else '')+msg+'   '+warning,fg=ACCENT if good and not warning else AMBER)
        self.render()

if __name__=='__main__':
    root=tk.Tk()
    app=Panel(root)
    root.mainloop()
