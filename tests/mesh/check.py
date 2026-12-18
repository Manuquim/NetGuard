import sys,json,ssl,hashlib,time,http.client,secrets
from pathlib import Path
from accounts import Accounts, totp
def ip(i):return f'100.64.0.{i}'
def pin(i):return hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path(f'{i}.crt').read_text())).hexdigest()
def keys(i):return dict(cert=f'{i}.crt',key=f'{i}.key',ca='ca.crt')
if sys.argv[1]=='setup':
 for i in [2,3]:
  Path(f'{i}.json').write_text(json.dumps(dict(keys(i),mode='node',ip=ip(i),peers=[ip(1)],peer_pin=pin(4),name=f'n{i}',db=f'{i}.db')))
 Path('1.json').write_text(json.dumps(dict(keys(1),mode='hub',ip=ip(1),peers=[ip(4)],dns='lab1.test',client=keys(4),db='hub.db',nodes={f'n{i}':dict(ip=ip(i),pin=pin(i)) for i in [2,3]})))
 sys.exit()
ctx=ssl.create_default_context(cafile='ca.crt')
token=''
def request(op,source='n2',**kwargs):
 conn=http.client.HTTPSConnection(ip(1),8443,context=ctx,timeout=22)
 try:
  conn.request('POST','/api',json.dumps(dict(op=op,source=source,**kwargs)),{'Host':'lab1.test:8443','Origin':'https://lab1.test:8443','Authorization':'Bearer '+token,'Content-Type':'application/json'})
  res=conn.getresponse()
  return res.status,json.loads(res.read())
 finally:conn.close()
if sys.argv[1]=='mtls':
 for wrong in (False,True):
  if wrong:
   ctx.load_cert_chain("1.crt","1.key")
  bad=http.client.HTTPSConnection(ip(2),9443,context=ctx,timeout=8)
  try:
   bad.request("POST","/node",json.dumps(dict(op="state",node="n2",actor="lab")),{"Content-Type":"application/json"})
   status=bad.getresponse().status
   assert wrong and status!=200,status
  except (ssl.SSLError,http.client.RemoteDisconnected,ConnectionResetError):
   assert not wrong
  finally:bad.close()
 print("mTLS sin certificado y con huella incorrecta rechazado")
 sys.exit()
if sys.argv[1]=='denied':
 try:request('state')
 except (OSError,http.client.HTTPException):print('Dispositivo no autorizado rechazado');sys.exit()
 raise AssertionError('device filter')
bad=http.client.HTTPSConnection(ip(1),8443,context=ctx,timeout=8)
bad.request("POST","/api","{}",{"Host":"lab1.test:8443","Origin":"https://other.invalid","Content-Type":"application/json"})
assert bad.getresponse().status==403
bad.close()
a=Accounts('hub.db')
password=secrets.token_urlsafe(24)
secret=a.add('eva',password,dict(n2='lectura',n3='operador'))
def login(otp):return request('login',user='eva',password=password,otp=otp)
assert login('x')[0]==401
code=totp(secret,int(time.time())//30)
status,data=login(code)
assert status==200,status
token=data['session']
assert login(code)[0]==401
assert request('clear')[0]==403
assert request('apply')[0]==403
assert request('state','ausente')[0]==403
print('HTTPS, 2FA, replay, permisos OK')
for i in [2,3]:
 status,state=request('state',f'n{i}')
 assert status==200,(status,state.get('error'))
 assert state['inventory']['name']==f'node{i}',state['inventory']['name']
 assert any(row[2]==ip(i) for row in state['inventory']['interfaces'])
 assert state['rows'] and not state['demo']
 print('Inventario HTTPS/mTLS',i,state['role'],len(state['rows']))
assert request('preview','n3',rule=dict(target='host',direction='input',port='7777',proto='tcp',ip=''))[0]==200
a.revoke('eva')
assert request('state')[0]==401
print('Revocación OK')
