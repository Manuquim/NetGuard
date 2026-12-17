import sys, tempfile,threading,subprocess
from pathlib import Path
sys.path.insert(0,'backend')
import web
with tempfile.TemporaryDirectory() as d:
 web.DEMO=True
 web.access=web.Access(Path(d)/'admin.json', True)
 web.journal=web.Journal(Path(d)/'history.sqlite3')
 with web.ThreadingHTTPServer(('127.0.0.1',0),web.Handler) as s:
  web.HOST='127.0.0.1:'+str(s.server_port)
  threading.Thread(target=s.serve_forever,daemon=True).start()
  try: subprocess.run(['node','tests/ui_modules.cjs','http://'+web.HOST],check=True)
  finally:s.shutdown()