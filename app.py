import os, sqlite3, secrets, hashlib, time, io, re, hmac
from pathlib import Path
from flask import Flask, request, session, redirect, url_for, render_template_string, abort, send_file
from openpyxl import load_workbook
from werkzeug.security import check_password_hash
app=Flask(__name__)
app.secret_key=os.environ['SECRET_KEY']
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Strict', SESSION_COOKIE_SECURE=os.getenv('LOCAL_TEST')!='1', MAX_CONTENT_LENGTH=32768)
base=Path(os.environ['PRIVATE_DIR']); source=base/'Auditoria_TAC_CIOT.xlsx'
fields={2:'Nome',6:'RNTRC',9:'PIS',10:'Dependentes',11:'Banco',12:'Agência',13:'Conta',14:'Dígito'}
def db():
 c=sqlite3.connect(base/'portal.db',timeout=20); c.execute('CREATE TABLE IF NOT EXISTS tokens (hash TEXT PRIMARY KEY, cpf TEXT, expires INTEGER)'); c.execute('CREATE TABLE IF NOT EXISTS changes (id INTEGER PRIMARY KEY, cpf TEXT, rownum INTEGER, col INTEGER, value TEXT, created INTEGER, state TEXT DEFAULT "pending")'); return c
def digits(x): return re.sub(r'\D','',str(x or ''))
def records(cpf):
 w=load_workbook(source,read_only=True); s=w['Auditoria']; out=[(i,r) for i,r in enumerate(s.values,1) if i>1 and digits(r[2])==cpf and len(cpf)==11]; w.close(); return out
def digest(x): return hashlib.sha256(x.encode()).hexdigest()
def page(title,body,**kw):
 return render_template_string('''<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{title}}</title><style>body{font:16px system-ui;background:#edf2f7;color:#18334d;margin:0}header{background:#173650;color:white;padding:22px}main{max-width:850px;margin:24px auto;background:white;padding:24px;border-radius:12px}label{display:block;margin:12px 0}input{display:block;padding:10px;width:95%;border:1px solid #9aabb9;border-radius:5px;font:inherit}button{background:#17629a;color:white;padding:12px;border:0;border-radius:6px;font:inherit;cursor:pointer}a{color:#17629a}fieldset{margin:18px 0;border:1px solid #ccd6df}small{color:#53677a}</style><header>PORTAL DO MOTORISTA TAC</header><main><h1>{{title}}</h1>'''+body+'''</main></html>''',title=title,csrf=session.setdefault('csrf',secrets.token_hex(24)),**kw)
@app.before_request
def protect():
 if request.method=='POST' and not hmac.compare_digest(request.form.get('csrf',''),session.get('csrf','!')): abort(400)
@app.after_request
def headers(r):
 r.headers['Cache-Control']='no-store';r.headers['X-Content-Type-Options']='nosniff';r.headers['X-Frame-Options']='DENY';r.headers['Referrer-Policy']='no-referrer';return r
hidden='<input type="hidden" name="csrf" value="{{csrf}}">'
@app.route('/',methods=['GET','POST'])
def home():
 if request.method=='POST':
  cpf=digits(request.form.get('cpf')); token=digest(request.form.get('code','').strip())
  with db() as c:
   hit=c.execute('DELETE FROM tokens WHERE hash=? AND cpf=? AND expires>? RETURNING cpf',(token,cpf,int(time.time()))).fetchone()
  if hit:
   session.clear();session['cpf']=cpf;session['until']=time.time()+900;return redirect('/cadastro')
  return page('Acesso ao cadastro','<p>CPF ou código inválido ou expirado.</p><a href="/">Tentar novamente</a>'),403
 return page('Atualize seu cadastro','<p>Informe seu CPF e o código individual fornecido pela transportadora.</p><form method="post">'+hidden+'<label>CPF<input name="cpf" required inputmode="numeric"></label><label>Código de acesso<input name="code" required></label><button>Acessar</button></form>')
@app.route('/cadastro',methods=['GET','POST'])
def cadastro():
 cpf=session.get('cpf','');
 if session.get('until',0)<time.time(): return redirect('/')
 rs=records(cpf)
 if not rs: abort(403)
 if request.method=='POST':
  with db() as c:
   for i,r in rs:
    for col in fields:
     v=request.form.get(f'f{i}_{col}','').strip()
     if not v: continue
     if len(v)>150 or v.startswith(('=','+','-','@')): abort(400)
     if col==10 and (not v.isdigit() or int(v)>99): abort(400)
     if col in (6,9) and not v.isdigit(): abort(400)
     c.execute('INSERT INTO changes(cpf,rownum,col,value,created) VALUES(?,?,?,?,?)',(cpf,i,col,v,int(time.time())))
  session.clear();return page('Solicitação recebida','<p>As alterações serão conferidas pela transportadora antes da atualização definitiva.</p>')
 return page('Seu cadastro','<p>Preencha somente os campos que deseja alterar. Os dados bancários atuais não são exibidos.</p><form method="post">'+hidden+'''{% for i,r in rs %}<fieldset><legend>Registro {{i}} · veículo {{r[7] or 'não informado'}}</legend><p>{{r[1]}}</p>{% for col,label in fields.items() %}<label>{{label}}<input name="f{{i}}_{{col}}" maxlength="150" placeholder="Novo valor (opcional)"></label>{% endfor %}</fieldset>{% endfor %}<button>Enviar para conferência</button></form>''',rs=rs,fields=fields)
def admin():
 if not session.get('admin') or session.get('until',0)<time.time(): abort(403)
@app.route('/admin',methods=['GET','POST'])
def login():
 if request.method=='POST':
  if not check_password_hash(os.environ['ADMIN_PASSWORD_HASH'],request.form.get('password','')): abort(403)
  session.clear();session['admin']=True;session['until']=time.time()+900;return redirect('/gestao')
 return page('Área administrativa','<form method="post">'+hidden+'<label>Senha administrativa<input type="password" name="password" required></label><button>Entrar</button></form>')
@app.route('/gestao',methods=['GET','POST'])
def gestao():
 admin(); code=None
 with db() as c:
  if request.method=='POST':
   if request.form.get('action')=='token':
    cpf=digits(request.form.get('cpf'))
    if not records(cpf): abort(400)
    code=secrets.token_urlsafe(24);c.execute('INSERT INTO tokens VALUES(?,?,?)',(digest(code),cpf,int(time.time())+86400))
   else:
    state=request.form.get('action');
    if state not in ('approved','rejected'): abort(400)
    c.execute('UPDATE changes SET state=? WHERE id=? AND state="pending"',(state,request.form.get('id')))
  pending=c.execute('SELECT id,cpf,rownum,col,value FROM changes WHERE state="pending" ORDER BY id').fetchall()
 return page('Gestão cadastral','''<p><a href="/exportar">Baixar Excel atualizado</a></p><h2>Emitir código individual</h2><form method="post">'''+hidden+'''<input type="hidden" name="action" value="token"><label>CPF<input name="cpf" required></label><button>Gerar código</button></form>{% if code %}<p>Código válido por 24h: <strong>{{code}}</strong></p><p>Entregue somente ao motorista após verificar sua identidade.</p>{% endif %}<h2>Alterações pendentes</h2>{% for id,cpf,row,col,value in pending %}<fieldset><p>CPF final {{cpf[-3:]}} · linha {{row}} · {{fields[col]}}: {{value}}</p><form method="post">'''+hidden+'''<input type="hidden" name="id" value="{{id}}"><button name="action" value="approved">Aprovar</button> <button name="action" value="rejected">Rejeitar</button></form></fieldset>{% else %}<p>Nenhuma pendência.</p>{% endfor %}''',code=code,pending=pending,fields=fields)
@app.get('/exportar')
def exportar():
 admin();w=load_workbook(source);s=w['Auditoria']
 with db() as c:
  for cpf,row,col,value in c.execute('SELECT cpf,rownum,col,value FROM changes WHERE state="approved" ORDER BY id'):
   if digits(s.cell(row,3).value)!=cpf or col not in fields: abort(409)
   cell=s.cell(row,col);cell.value=int(value) if col==10 else value
   for j in range(22,29): s.cell(row,j).value=None
   s.cell(row,29).value='Alteração pelo portal: revalidar cadastro'
   s.cell(row,30).value='PENDENTE'
 out=io.BytesIO();w.save(out);out.seek(0);return send_file(out,as_attachment=True,download_name='Auditoria_TAC_CIOT_atualizada.xlsx')
