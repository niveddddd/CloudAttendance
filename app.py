from flask import Flask, render_template, request, redirect, session, send_file, url_for
import sqlite3
from datetime import datetime
from openpyxl import Workbook
import qrcode
import os

app = Flask(__name__)
app.secret_key = os.urandom(32)
app.config.update(SESSION_COOKIE_NAME='cloud_attendance',SESSION_COOKIE_SAMESITE='Lax')
DATABASE = os.path.join(app.root_path, 'attendance.db')

# ---------------------------------------------------------
# DATABASE INITIALIZATION
# ---------------------------------------------------------
def init_db():
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT,
        role TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS attendance (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        date TEXT)""")
    from werkzeug.security import generate_password_hash
    password = os.environ.get("ATTENDANCE_ADMIN_PASSWORD")
    if password and not c.execute("SELECT 1 FROM users WHERE username=?", ("admin",)).fetchone():
        c.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                  ("admin", generate_password_hash(password), "admin"))
    conn.commit()
    conn.close()

init_db()

# ---------------------------------------------------------
# AUTHENTICATION
# ---------------------------------------------------------
@app.route("/", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        role=credential(username.strip(),password)
        if role:
            session.clear()
            session.update(username=username.strip(),role=role)
            return redirect('/admin-dashboard' if role=='admin' else '/student-dashboard')
        return render_template('login.html',error='Invalid username or password.'),401
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")

# ---------------------------------------------------------
# ADMIN CONTROLS
# ---------------------------------------------------------
@app.route("/admin-dashboard")
def admin_dashboard():
    if session.get("role") != "admin": return redirect("/login")
    conn = sqlite3.connect(DATABASE); c = conn.cursor()
    c.execute("SELECT username, date FROM attendance ORDER BY date DESC,id DESC")
    data = c.fetchall(); conn.close()
    return render_template("admin_dashboard.html", attendance=data)

@app.route("/register", methods=["GET", "POST"])
def register():
    if session.get("role") != "admin": return redirect("/login")
    if request.method == "POST":
        un, pw = request.form["username"], request.form["password"]
        if un.strip().casefold() == "admin":
            return "Reserved username", 400
        conn = sqlite3.connect(DATABASE); c = conn.cursor()
        try:
            c.execute("INSERT INTO users (username, password, role) VALUES (?, ?, 'student')", (un.strip(), generate_password_hash(pw)))
            conn.commit()
        except: return "User exists"
        finally: conn.close()
        return redirect("/admin-dashboard")
    return render_template("register.html")

@app.post("/delete-student/<username>")
def delete_student(username):
    if session.get("role") != "admin": return redirect("/login")
    conn = sqlite3.connect(DATABASE); c = conn.cursor()
    c.execute("DELETE FROM users WHERE role='student' AND username=?", (username,))
    c.execute("DELETE FROM attendance WHERE username=?", (username,))
    conn.commit(); conn.close()
    return redirect("/admin-dashboard")

@app.route("/admin-mark", methods=["POST"])
def admin_mark():
    if session.get("role") != "admin": return redirect("/login")
    un, dt = request.form["username"], request.form["date"]
    record(un,date.fromisoformat(dt).isoformat())
    return redirect("/admin-dashboard")

# ---------------------------------------------------------
# QR CODE FEATURE
# ---------------------------------------------------------
import base64, io, ipaddress, secrets, socket, threading, time
from contextlib import closing
from flask import abort
from werkzeug.serving import make_server, WSGIRequestHandler
from werkzeug.security import check_password_hash, generate_password_hash
from datetime import date

# Only the time-limited student page listens on the selected private adapter.
lock = threading.RLock()
active = {}
attempts = {}
class QuietHandler(WSGIRequestHandler):
    def log_request(self, *args, **kwargs):
        pass

def networks():
    ips = socket.gethostbyname_ex(socket.gethostname())[2]
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.connect(('192.0.2.1', 80))
            ips.insert(0, sock.getsockname()[0])
    except OSError:
        pass
    return list(dict.fromkeys(x for x in ips if any(ipaddress.ip_address(x) in ipaddress.ip_network(n) for n in ('192.168.0.0/16','10.0.0.0/8','172.16.0.0/12'))))

def credential(name,pw,student=False):
    with closing(sqlite3.connect(DATABASE)) as db:
        row=db.execute('SELECT password,role FROM users WHERE username=?',(name,)).fetchone()
        if not row or (student and row[1]!='student') or not pw: return None
        saved=row[0] or ''
        valid=check_password_hash(saved,pw) if saved.startswith(('scrypt:','pbkdf2:')) else secrets.compare_digest(saved.encode(),pw.encode())
        if valid:return row[1]

def record(name,day):
    with closing(sqlite3.connect(DATABASE,timeout=12)) as db, db:
        db.execute('BEGIN IMMEDIATE')
        if not db.execute("SELECT 1 FROM users WHERE username=? AND role='student'",(name,)).fetchone():abort(403)
        if db.execute("SELECT 1 FROM attendance WHERE username=? AND date=?",(name,day)).fetchone():return False
        db.execute("INSERT INTO attendance(username,date) VALUES(?,?)",(name,day))
        return True

def stop_session(token):
    with lock:
        if active.get('token')!=token:return
        server=active['server']
        active.clear()
        if server:
            server.shutdown()
            server.server_close()

def start_session(ip):
    with lock:
        if active:stop_session(active['token'])
        server=None
        if not app.testing:
            server=make_server(ip,5050,student_app,threaded=True,request_handler=QuietHandler)
            threading.Thread(target=server.serve_forever,daemon=True).start()
        token=secrets.token_urlsafe(24)
        active.update(token=token,expires=time.time()+600,ip=ip,server=server,day=date.today().isoformat())
        if server:
            timer=threading.Timer(600,stop_session,args=(token,))
            timer.daemon=True
            timer.start()

def student_app(environ,start_response):
    if not environ.get('PATH_INFO','').startswith('/qr-mark/'):
        start_response('404 Not Found',[('Content-Type','text/plain')])
        return [b'Student check-in only']
    return app(environ,start_response)

@app.after_request
def protect(response):
    response.headers.update({'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY','X-Content-Type-Options':'nosniff'})
    return response

@app.route('/generate-qr/<class_name>',methods=['GET','POST'])
def generate_qr(class_name):
    if session.get('role')!='admin':return redirect('/login')
    ips=networks()
    csrf=session.setdefault('qr_csrf',secrets.token_urlsafe(24))
    error=''
    if request.method=='POST':
        if request.form.get('csrf')!=csrf:abort(403)
        ip=request.form.get('ip')
        if request.form.get('action')=='stop':
            stop_session(active.get('token',''))
            return redirect('/admin-dashboard')
        if ip not in ips:abort(400)
        try:start_session(ip)
        except (OSError,SystemExit):error='Could not open port 5050. Check the Wi-Fi connection and try again.'
    with lock:
        link=png=''
        if active and active['expires']>time.time():
            link='http://'+active['ip']+':5050/qr-mark/'+active['token']
            stream=io.BytesIO()
            qrcode.make(link).save(stream,format='PNG')
            png=base64.b64encode(stream.getvalue()).decode()
        return render_template('qr_display.html',ips=ips,csrf=csrf,error=error,link=link,png=png,seconds=max(0,int(active.get('expires',0)-time.time())))

@app.route('/qr-mark/<token>',methods=['GET','POST'])
def qr_mark(token):
    def live():
        return active.get('token')==token and time.time()<active['expires'] and active['day']==date.today().isoformat()
    with lock:
        if not live():return render_template('checkin.html',expired=True),410
    if request.method=='GET':return render_template('checkin.html')
    if request.content_length is None or request.content_length>4096:abort(413)
    name=request.form.get('username','').strip()
    addr=request.remote_addr
    with lock:
        now=time.monotonic()
        attempts[addr]=[t for t in attempts.get(addr,[]) if now-t<60]
        if len(attempts[addr])>=10:return render_template('checkin.html',error='Please wait a minute before trying again.'),429
        attempts[addr].append(now)
    if credential(name,request.form.get('password',''),True)!='student':
        return render_template('checkin.html',error='Check your student username and password.',name=name),401
    with lock:
        if not live():return render_template('checkin.html',expired=True),410
        attempts.pop(addr,None)
        added=record(name,active['day'])
        return render_template('checkin.html',done=True,added=added,name=name,day=active['day'])

@app.route('/mark')
def mark():
    return redirect('/student-dashboard')

@app.route('/student-dashboard')
def student_dashboard():
    if session.get("role")!='student':return redirect('/login')
    with closing(sqlite3.connect(DATABASE)) as db:
        dates=[r[0] for r in db.execute('SELECT DISTINCT date FROM attendance WHERE username=? ORDER BY date DESC',(session['username'],))]
    return render_template('checkin.html',history=True,dates=dates,name=session['username'])

@app.route("/export")
def export():
    if session.get("role") != "admin": return redirect("/login")
    conn = sqlite3.connect(DATABASE); c = conn.cursor()
    c.execute("SELECT username, date FROM attendance ORDER BY date DESC,id DESC"); data = c.fetchall(); conn.close()
    wb = Workbook(); ws = wb.active; ws.append(["Student Name", "Date"])
    for row in data:
        ws.append(row)
        ws.cell(ws.max_row,1).data_type="s"
    output=io.BytesIO();wb.save(output);output.seek(0)
    return send_file(output, download_name="attendance.xlsx", as_attachment=True)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)