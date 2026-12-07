import os, re
from sqlalchemy.exc import IntegrityError
from flask import Flask, request, session, jsonify, render_template, send_from_directory
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
app=Flask(__name__)
app.config.update(SECRET_KEY=os.environ['SECRET_KEY'],SQLALCHEMY_DATABASE_URI=os.getenv('DATABASE_URL','sqlite:///chat.db').replace('postgres://','postgresql+psycopg://',1).replace('postgresql://','postgresql+psycopg://',1),SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SECURE=os.getenv('RENDER')=='true',SESSION_COOKIE_SAMESITE='Strict',MAX_CONTENT_LENGTH=12000000)
db=SQLAlchemy(app)
class User(db.Model):
 id=db.Column(db.Integer,primary_key=True)
 name=db.Column(db.String(40),unique=True,nullable=False)
 password=db.Column(db.String(256),nullable=False)
 key=db.Column(db.Text,nullable=False)
class Identity(db.Model):
 uid=db.Column(db.Integer,primary_key=True)
 full_name=db.Column(db.String(100),nullable=False)
 mobile=db.Column(db.String(13),unique=True,nullable=False)
def identity_values(d):
 full=str(d.get('full_name','')).strip(); mobile=str(d.get('mobile','')).strip()
 if mobile.startswith('+91'):mobile=mobile[3:]
 if not full or len(full)>100 or not re.fullmatch(r'[6-9][0-9]{9}',mobile):raise ValueError('Full name and valid Indian mobile number required')
 return full,'+91'+mobile
class Message(db.Model):
 id=db.Column(db.Integer,primary_key=True)
 sender=db.Column(db.Integer,nullable=False)
 recipient=db.Column(db.Integer,nullable=False)
 body=db.Column(db.Text,nullable=False)
class KeyBackup(db.Model):
 uid=db.Column(db.Integer,primary_key=True)
 envelope=db.Column(db.Text,nullable=False)
with app.app_context(): db.create_all()
def valid_backup(v):
 return isinstance(v,str) and 20<len(v)<10000
@app.post('/api/key-backup')
def backup():
 u=db.session.get(User,session.get('uid')) if session.get('uid') else None
 if not u:return jsonify(error='Login required'),401
 d=request.get_json()
 if not check_password_hash(u.password,d.get('password','')):return jsonify(error='Invalid password'),403
 if not valid_backup(d.get('backup')):return jsonify(error='Invalid backup'),400
 if db.session.get(KeyBackup,u.id):return jsonify(error='Backup already exists; sign in again'),409
 db.session.add(KeyBackup(uid=u.id,envelope=d['backup']));db.session.commit();return jsonify(ok=True)
@app.get('/')
def home():
 response=send_from_directory(app.template_folder if os.path.isabs(app.template_folder) else os.path.join(app.root_path, app.template_folder), 'index.html');response.headers['Cache-Control']='no-store';return response
@app.post('/api/auth')
def auth():
 d=request.get_json(); name=str(d.get('name','')).strip().lower(); pw=d.get('password','')
 if not name or len(name)>40 or len(pw)<10 or len(pw)>200:return jsonify(error='Username required; password must be 10–200 characters'),400
 u=User.query.filter_by(name=name).first()
 if d.get('register'):
  if u:return jsonify(error='Username taken'),409
  try:full,mobile=identity_values(d)
  except ValueError as e:return jsonify(error=str(e)),400
  if d.get('confirm')!=pw:return jsonify(error='Passwords do not match'),400
  if not isinstance(d.get('key'),str) or not d['key']:return jsonify(error='Encryption key required'),400
  try:
   u=User(name=name,password=generate_password_hash(pw),key=d['key']);db.session.add(u);db.session.flush();db.session.add(Identity(uid=u.id,full_name=full,mobile=mobile));db.session.commit()
  except IntegrityError:db.session.rollback();return jsonify(error='Username or mobile already registered'),409
 elif not u or not check_password_hash(u.password,pw):return jsonify(error='Invalid login'),401
 # Admin-created accounts initialize encryption only on first authenticated user device.
 if not u.key:
  if not isinstance(d.get('key'),str) or not d['key']:return jsonify(error='Device initialization required'),400
  changed=User.query.filter_by(id=u.id,key='').update({'key':d['key']});db.session.commit();db.session.refresh(u)
 session.clear();session['uid']=u.id;b=db.session.get(KeyBackup,u.id);return jsonify(id=u.id,name=u.name,key=u.key,backup=b.envelope if b else None)
@app.route('/api/identity',methods=['GET','POST'])
def identity():
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 row=db.session.get(Identity,uid)
 if request.method=='POST':
  d=request.get_json();u=db.session.get(User,uid)
  if not check_password_hash(u.password,d.get('password','')):return jsonify(error='Incorrect password'),403
  try:full,mobile=identity_values(d)
  except ValueError as e:return jsonify(error=str(e)),400
  if not row:row=Identity(uid=uid);db.session.add(row)
  row.full_name=full;row.mobile=mobile
  try:db.session.commit()
  except IntegrityError:db.session.rollback();return jsonify(error='Mobile already registered'),409
 return jsonify(full_name=row.full_name if row else '',mobile=row.mobile if row else '')
@app.post('/api/logout')
def logout():session.clear();return jsonify(ok=True)
@app.get('/api/users')
def users():
 if not session.get('uid'):return jsonify(error='Login required'),401
 uid=session['uid']
 q=request.args.get('q','').strip().lower()
 if q:
  rows=User.query.filter(User.id!=uid,User.name==q).all()
 else:
  sent=db.session.query(Message.recipient).filter(Message.sender==uid)
  received=db.session.query(Message.sender).filter(Message.recipient==uid)
  rows=User.query.filter(User.id!=uid,db.or_(User.id.in_(sent),User.id.in_(received))).all()
 return jsonify([dict(id=u.id,name=u.name,key=u.key) for u in rows if u.key and not db.session.get(SuspendedUser,u.id)])
@app.route('/api/chat/<int:peer>',methods=['GET','POST'])
def chat(peer):
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 if not db.session.get(User,peer) or not db.session.get(User,peer).key:return jsonify(error='Unknown contact'),404
 if request.method=='POST':
  for a,b in ((uid,peer),(peer,uid)):
   pref=db.session.get(ChatPreference,(a,b))
   if pref and json.loads(pref.data).get('blocked'):return jsonify(error='Messaging blocked'),403
  body=request.get_json().get('body');
  if not isinstance(body,str) or len(body)>11000000:return jsonify(error='Invalid message'),400
  db.session.add(Message(sender=uid,recipient=peer,body=body));db.session.commit();return jsonify(ok=True)
 rows=Message.query.filter(db.or_(db.and_(Message.sender==uid,Message.recipient==peer),db.and_(Message.sender==peer,Message.recipient==uid))).order_by(Message.id.desc()).limit(200).all()
 states={s.mid:json.loads(s.data) for s in MessageState.query.filter_by(uid=uid).all()}
 return jsonify([dict(id=m.id,sender=m.sender,body=m.body,star=states.get(m.id,{}).get("star",False)) for m in reversed(rows) if not states.get(m.id,{}).get("hide")])

@app.post('/api/account')
def account():
 u=db.session.get(User,session.get('uid')) if session.get('uid') else None
 if not u:return jsonify(error='Login required'),401
 d=request.get_json(); old=d.get('current',''); name=str(d.get('name','')).strip().lower(); pw=d.get('password','')
 if not check_password_hash(u.password,old):return jsonify(error='Incorrect current password'),403
 if not name or len(name)>40 or (pw and not 10<=len(pw)<=200):return jsonify(error='Invalid username or password'),400
 other=User.query.filter_by(name=name).first()
 if other and other.id!=u.id:return jsonify(error='Username taken'),409
 u.name=name
 if pw:
  if not valid_backup(d.get('backup')):return jsonify(error='Encrypted backup required'),400
  b=db.session.get(KeyBackup,u.id)
  if b:b.envelope=d['backup']
  else:db.session.add(KeyBackup(uid=u.id,envelope=d['backup']))
  u.password=generate_password_hash(pw)
 try:db.session.commit()
 except Exception:
  db.session.rollback();return jsonify(error='Account update failed'),409
 return jsonify(name=u.name)

class ChatPreference(db.Model):
 uid=db.Column(db.Integer,primary_key=True)
 peer=db.Column(db.Integer,primary_key=True)
 data=db.Column(db.Text,nullable=False,default='{}')
class MessageState(db.Model):
 uid=db.Column(db.Integer,primary_key=True)
 mid=db.Column(db.Integer,primary_key=True)
 data=db.Column(db.Text,nullable=False,default='{}')
class Profile(db.Model):
 uid=db.Column(db.Integer,primary_key=True)
 about=db.Column(db.String(160),default='')
 display=db.Column(db.String(60),default='')
with app.app_context(): db.create_all()
import json
@app.route('/api/preferences/<int:peer>',methods=['GET','POST'])
def preferences(peer):
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 p=db.session.get(ChatPreference,(uid,peer))
 if request.method=='POST':
  d=request.get_json(); allowed={k:bool(d.get(k)) for k in ('pinned','archived','muted','blocked')}
  if not p:p=ChatPreference(uid=uid,peer=peer);db.session.add(p)
  p.data=json.dumps(allowed);db.session.commit()
 return jsonify(json.loads(p.data) if p else {})
@app.route('/api/profile',methods=['GET','POST'])
def profile():
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 p=db.session.get(Profile,uid)
 if request.method=='POST':
  d=request.get_json()
  if not p:p=Profile(uid=uid);db.session.add(p)
  p.display=str(d.get('display',''))[:60];p.about=str(d.get('about',''))[:160];db.session.commit()
 return jsonify(display=p.display if p else '',about=p.about if p else '')
@app.route('/api/message/<int:mid>',methods=['POST'])
def message_action(mid):
 uid=session.get('uid');m=db.session.get(Message,mid)
 if not uid or not m or uid not in (m.sender,m.recipient):return jsonify(error='Not allowed'),403
 d=request.get_json();action=d.get('action')
 if action=='delete_all':
  if m.sender!=uid:return jsonify(error='Not allowed'),403
  db.session.delete(m)
 elif action=='edit':
  if m.sender!=uid or not isinstance(d.get('body'),str) or len(d['body'])>11000000:return jsonify(error='Not allowed'),403
  m.body=d['body']
 elif action in ('star','hide'):
  s=db.session.get(MessageState,(uid,mid))
  if not s:s=MessageState(uid=uid,mid=mid,data='{}');db.session.add(s)
  v=json.loads(s.data);v[action]=not v.get(action,False);s.data=json.dumps(v)
 else:return jsonify(error='Unknown action'),400
 db.session.commit();return jsonify(ok=True)

# Separate administrator portal; no public navigation link.
import hmac, secrets, time
from flask import redirect, abort
class AdminSetting(db.Model):
 name=db.Column(db.String(40),primary_key=True)
 value=db.Column(db.Boolean,nullable=False,default=False)
class SuspendedUser(db.Model):
 uid=db.Column(db.Integer,primary_key=True)
with app.app_context(): db.create_all()
admin_password=os.getenv('ADMIN_PASSWORD','')
admin_hash=generate_password_hash(admin_password) if len(admin_password)>=12 else None
admin_version=hmac.new(app.secret_key.encode(),admin_password.encode(),'sha256').hexdigest()
def setting(name):
 row=db.session.get(AdminSetting,name);return bool(row and row.value)
def admin_ok():
 return bool(admin_hash and session.get('admin_version')==admin_version and session.get('admin_until',0)>time.time())
@app.before_request
def enforce_controls():
 if not request.path.startswith('/api/'):return
 uid=session.get('uid')
 if uid and db.session.get(SuspendedUser,uid):
  session.pop('uid',None);return jsonify(error='Account suspended'),403
 if request.path=='/api/auth' and request.method=='POST':
  d=request.get_json(silent=True) or {}
  if d.get('register') and setting('registration_closed'):return jsonify(error='Registration closed'),403
  u=User.query.filter_by(name=str(d.get('name','')).strip().lower()).first()
  if u and db.session.get(SuspendedUser,u.id):return jsonify(error='Account unavailable'),403
 if setting('maintenance') and request.path!='/api/logout':return jsonify(error='Maintenance in progress'),503
@app.route('/admin',methods=['GET','POST'])
def admin():
 if not admin_hash:return 'Admin unavailable: configure ADMIN_PASSWORD (at least 12 characters).',503
 if 'admin_csrf' not in session:session['admin_csrf']=secrets.token_urlsafe(32)
 error=''
 if request.method=='POST':
  if not hmac.compare_digest(session['admin_csrf'],request.form.get('csrf','')):abort(403)
  action=request.form.get('action')
  if action=='login':
   if request.form.get('username')=='admin' and check_password_hash(admin_hash,request.form.get('password','')):
    session['admin_version']=admin_version;session['admin_until']=time.time()+3600;session['admin_csrf']=secrets.token_urlsafe(32);return redirect('/admin')
   error='Invalid credentials'
  elif not admin_ok():abort(403)
  elif action=='logout':
   for k in ('admin_version','admin_until','admin_csrf'):session.pop(k,None)
   return redirect('/admin')
  elif action in ('registration_closed','maintenance'):
   row=db.session.get(AdminSetting,action)
   if not row:row=AdminSetting(name=action,value=False);db.session.add(row)
   row.value=not row.value;db.session.commit();return redirect('/admin')
  elif action in ('create_user','edit_user'):
   try:
    full,mobile=identity_values(request.form);name=request.form.get('name','').strip().lower();pw=request.form.get('password','')
    if not name or len(name)>40:raise ValueError('Invalid username')
    if action=='create_user':
     if not 10<=len(pw)<=200:raise ValueError('Password must be 10–200 characters')
     u=User(name=name,password=generate_password_hash(pw),key='');db.session.add(u);db.session.flush()
    else:
     u=db.session.get(User,request.form.get('uid',type=int))
     if not u:abort(404)
     u.name=name
    row=db.session.get(Identity,u.id)
    if not row:row=Identity(uid=u.id);db.session.add(row)
    row.full_name=full;row.mobile=mobile;db.session.commit();return redirect('/admin')
   except ValueError as e:db.session.rollback();error=str(e)
   except IntegrityError:db.session.rollback();error='Username or mobile already registered'
  elif action in ('suspend','reactivate'):
   uid=request.form.get('uid',type=int)
   if not uid or not db.session.get(User,uid):abort(404)
   row=db.session.get(SuspendedUser,uid)
   if action=='suspend' and not row:db.session.add(SuspendedUser(uid=uid))
   if action=='reactivate' and row:db.session.delete(row)
   db.session.commit();return redirect('/admin')
  else:abort(400)
 logged=admin_ok()
 response=app.make_response(render_template('admin.html',logged=logged,error=error,identities={r.uid:r for r in Identity.query.all()} if logged else {},csrf=session['admin_csrf'],users=User.query.with_entities(User.id,User.name).order_by(User.id).all() if logged else [],suspended={r.uid for r in SuspendedUser.query.all()} if logged else set(),messages=Message.query.count() if logged else 0,closed=setting('registration_closed') if logged else False,maintenance=setting('maintenance') if logged else False));response.headers['Cache-Control']='no-store';return response
