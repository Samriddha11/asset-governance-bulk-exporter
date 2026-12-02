import json, urllib.request, urllib.parse, urllib.error, webbrowser, secrets, threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
TOKEN=secrets.token_urlsafe(32)
HTML=Path(__file__).with_name('index.html').read_text(encoding='utf-8')
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def reply(self,code,data,typ='application/json'):
        if typ=='application/json': data=json.dumps(data).encode()
        else: data=data.encode()
        self.send_response(code); self.send_header('Content-Type',typ); self.send_header('Cache-Control','no-store'); self.send_header('Content-Length',str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        if self.path!='/': return self.reply(404,{'error':'Not found'})
        self.reply(200,HTML.replace('__TOKEN__',TOKEN),'text/html; charset=utf-8')
    def do_POST(self):
        if self.path!='/api' or self.headers.get('X-Local-Token')!=TOKEN: return self.reply(403,{'error':'Forbidden'})
        try:
            d=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            host=urllib.parse.urlsplit(d['host'].strip().rstrip('/'))
            if host.scheme!='https' or not host.hostname or host.username or host.password or host.path or host.query or host.fragment: raise ValueError('Enter an HTTPS cluster origin, without a path')
            rule=d.get('rule','').strip(); action=d['action']; params={'accountIdentifier':d['account'].strip()}
            if not params['accountIdentifier'] or not d['key'].strip(): raise ValueError('Account ID and API key are required')
            path='/gateway/ccm/api/governance/execution/export/'+('job' if rule else 'list/job')
            if rule and action!='start': params['ruleId']=rule
            if action=='cancel': path+='/cancel'
            if action not in ('start','check','cancel'): raise ValueError('Invalid action')
            url=host.geturl()+path+'?'+urllib.parse.urlencode(params)
            body=None
            if action=='start':
                payload=d['payload']; f=payload['ruleExecutionFilter']
                if rule: f['ruleIds']=[rule]
                body=json.dumps(payload).encode()
            req=urllib.request.Request(url,data=body,headers={'x-api-key':d['key'].strip(),'Content-Type':'application/json'},method='GET' if action=='check' else 'POST')
            with urllib.request.urlopen(req,timeout=60) as r: self.reply(200,json.load(r))
        except urllib.error.HTTPError as e:
            self.reply(400,{'error':f'HTTP {e.code}: {e.read().decode(errors="replace")}'})
        except Exception as e: self.reply(400,{'error':str(e)})
if __name__=='__main__':
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    url=f'http://127.0.0.1:{server.server_port}/'
    print('Open '+url+' in your browser. Press Ctrl+C to stop.',flush=True)
    threading.Timer(.3,lambda:webbrowser.open(url)).start()
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()
