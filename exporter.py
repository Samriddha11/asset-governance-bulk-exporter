import json, re, ssl, hmac, urllib.request, urllib.parse, urllib.error, webbrowser, secrets, threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
TOKEN=secrets.token_urlsafe(32)
HTML=Path(__file__).with_name('index.html').read_text(encoding='utf-8')
MAX_REQUEST=64*1024
MAX_RESPONSE=10*1024*1024
MAX_ERROR=4096
ID_RE=re.compile(r'[A-Za-z0-9_.\-]{1,128}')
BOOL_OPTIONS=('includeMetadataFiles','includeResourceFiles','includeLogFiles','includeActionFiles','includeRuleYaml','includeInCsvFormat')
PROVIDERS=('AWS','AZURE','GCP')
SSL_CONTEXT=ssl.create_default_context()
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None
OPENER=urllib.request.build_opener(urllib.request.HTTPSHandler(context=SSL_CONTEXT),NoRedirect)
def clean_payload(payload):
    if not isinstance(payload,dict) or not isinstance(payload.get('ruleExecutionFilter'),dict): raise ValueError('Invalid export payload')
    f=payload['ruleExecutionFilter']; out={}
    if 'cloudProviders' in f:
        p=f['cloudProviders']
        if not isinstance(p,list) or not all(x in PROVIDERS for x in p): raise ValueError('Invalid cloud provider')
        out['cloudProviders']=p
    if 'targetAccount' in f:
        a=f['targetAccount']
        if not isinstance(a,list) or len(a)>1000 or not all(isinstance(x,str) and ID_RE.fullmatch(x) for x in a): raise ValueError('Invalid cloud account ID')
        out['targetAccount']=a
    if 'time' in f:
        t=f['time']
        if not isinstance(t,list) or len(t)!=1 or not isinstance(t[0],dict) or t[0].get('operator')!='AFTER' or type(t[0].get('timestamp')) is not int or t[0]['timestamp']<0: raise ValueError('Invalid lookback')
        out['time']=[{'operator':'AFTER','timestamp':t[0]['timestamp']}]
    if 'executionStatus' in f:
        if f['executionStatus']!='SUCCESS': raise ValueError('Invalid execution status')
        out['executionStatus']='SUCCESS'
    if 'resourceCountGreaterThanZero' in f:
        if f['resourceCountGreaterThanZero'] is not True: raise ValueError('Invalid matched-resources filter')
        out['resourceCountGreaterThanZero']=True
    result={'ruleExecutionFilter':out}
    for k in BOOL_OPTIONS:
        if not isinstance(payload.get(k),bool): raise ValueError('Invalid export option: '+k)
        result[k]=payload[k]
    return result
class Handler(BaseHTTPRequestHandler):
    timeout=30
    def log_message(self,*args): pass
    def reply(self,code,data,typ='application/json',nonce=None):
        if typ=='application/json': data=json.dumps(data).encode()
        else: data=data.encode()
        self.send_response(code); self.send_header('Content-Type',typ); self.send_header('Cache-Control','no-store'); self.send_header('Content-Length',str(len(data)))
        self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Referrer-Policy','no-referrer'); self.send_header('X-Frame-Options','DENY')
        src=f"'nonce-{nonce}'" if nonce else "'none'"
        self.send_header('Content-Security-Policy',f"default-src 'none'; script-src {src}; style-src {src}; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.end_headers(); self.wfile.write(data)
    def trusted_host(self):
        port=self.server.server_port
        return self.headers.get('Host') in (f'127.0.0.1:{port}',f'localhost:{port}')
    def do_GET(self):
        if not self.trusted_host(): return self.reply(403,{'error':'Forbidden'})
        if self.path!='/': return self.reply(404,{'error':'Not found'})
        nonce=secrets.token_urlsafe(16)
        self.reply(200,HTML.replace('__TOKEN__',TOKEN).replace('__NONCE__',nonce),'text/html; charset=utf-8',nonce)
    def do_POST(self):
        origin=self.headers.get('Origin')
        if (self.path!='/api' or not self.trusted_host() or (origin is not None and origin!='http://'+self.headers['Host'])
                or not hmac.compare_digest(self.headers.get('X-Local-Token',''),TOKEN)): return self.reply(403,{'error':'Forbidden'})
        if not self.headers.get('Content-Type','').startswith('application/json'): return self.reply(415,{'error':'Expected JSON'})
        try: length=int(self.headers.get('Content-Length',''))
        except ValueError: return self.reply(411,{'error':'Content-Length required'})
        if length<0 or length>MAX_REQUEST: return self.reply(413,{'error':'Request too large'})
        try:
            d=json.loads(self.rfile.read(length))
            if not isinstance(d,dict) or not all(isinstance(d.get(k,''),str) for k in ('host','account','key','rule','action')): raise ValueError('Invalid request')
            host=urllib.parse.urlsplit(d.get('host','').strip().rstrip('/'))
            if host.scheme!='https' or not host.hostname or host.username or host.password or host.path or host.query or host.fragment: raise ValueError('Enter an HTTPS cluster origin, without a path')
            host.port  # raises ValueError for a malformed or out-of-range port
            rule=d.get('rule','').strip(); action=d.get('action',''); account=d.get('account','').strip(); key=d.get('key','').strip()
            if action not in ('start','check','cancel'): raise ValueError('Invalid action')
            if not account or not key: raise ValueError('Account ID and API key are required')
            if not ID_RE.fullmatch(account): raise ValueError('Invalid account ID')
            if rule and not ID_RE.fullmatch(rule): raise ValueError('Invalid rule ID')
            if any(c in key for c in '\r\n\0') or len(key)>1024: raise ValueError('Invalid API key')
            params={'accountIdentifier':account}
            path='/gateway/ccm/api/governance/execution/export/'+('job' if rule else 'list/job')
            if rule and action!='start': params['ruleId']=rule
            if action=='cancel': path+='/cancel'
            url=host.geturl()+path+'?'+urllib.parse.urlencode(params)
            body=None
            if action=='start':
                payload=clean_payload(d.get('payload'))
                if rule: payload['ruleExecutionFilter']['ruleIds']=[rule]
                body=json.dumps(payload).encode()
            req=urllib.request.Request(url,data=body,headers={'x-api-key':key,'Content-Type':'application/json'},method='GET' if action=='check' else 'POST')
            with OPENER.open(req,timeout=60) as r:
                raw=r.read(MAX_RESPONSE+1)
                if len(raw)>MAX_RESPONSE: raise ValueError('Response from Harness too large')
                self.reply(200,json.loads(raw))
        except urllib.error.HTTPError as e:
            if 300<=e.code<400: return self.reply(400,{'error':f'HTTP {e.code}: unexpected redirect from cluster; check the cluster URL'})
            self.reply(400,{'error':f'HTTP {e.code}: {e.read(MAX_ERROR).decode(errors="replace")}'})
        except urllib.error.URLError as e: self.reply(400,{'error':f'Connection failed: {e.reason}'})
        except (ValueError,TypeError,KeyError) as e: self.reply(400,{'error':str(e) or 'Invalid request'})
        except Exception: self.reply(500,{'error':'Unexpected error'})
if __name__=='__main__':
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    url=f'http://127.0.0.1:{server.server_port}/'
    print('Open '+url+' in your browser. Press Ctrl+C to stop.',flush=True)
    threading.Timer(.3,lambda:webbrowser.open(url)).start()
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()
