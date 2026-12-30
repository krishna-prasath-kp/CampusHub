"""CampusHub: notes and PYQs, lost & found, charger rentals, study help, teammates."""
import os
import re
import secrets
import sqlite3
import time
import uuid
from functools import wraps
from pathlib import Path

from flask import (Flask, abort, flash, g, jsonify, redirect, render_template, request,
                   send_from_directory, session, url_for)
from PIL import Image, ImageOps
from werkzeug.security import check_password_hash, generate_password_hash

import admin

BASE = Path(__file__).parent
ADMIN_EMAIL = "krishnaprasath2009.k1@gmail.com"
DATA = Path(os.environ.get("CAMPUS_DATA", BASE / "data"))
UPLOADS = DATA / "uploads"
UPLOADS.mkdir(parents=True, exist_ok=True)

key_file = DATA / "secret.key"
if not key_file.exists():
    key_file.write_text(secrets.token_hex(32))

app = Flask(__name__)
app.config.update(SECRET_KEY=key_file.read_text(), MAX_CONTENT_LENGTH=15 * 1024 * 1024,
                  SESSION_COOKIE_SAMESITE="Lax")

FILE_TYPES = {"pdf", "doc", "docx", "ppt", "pptx", "txt", "jpg", "jpeg", "png"}

# Each board shares one flow: post -> request -> accept -> done -> rate
BOARDS = {
    "lost": dict(title="Lost & Found", intro="Post what you lost or found. Phone numbers are shared only after you accept a reply.",
                 types=["Lost", "Found"], price=None, place="Where (block, lab, canteen)", action="Reply"),
    "rentals": dict(title="Charger Rentals", intro="Borrow a charger by the hour. Pay the owner by cash or UPI when you collect it.",
                    types=["Laptop charger", "Phone charger", "Other item"], price="Rent per hour (₹)",
                    place="Pickup spot", action="Request to rent"),
    "help": dict(title="Study Help", intro="Get a topic explained or a doubt cleared. Helpers teach; your graded work stays your own.",
                 types=["I need help", "I can teach"], price="Fee per hour (₹)", place="Where / online", action="Connect"),
    "teams": dict(title="Teammates", intro="Find people for hackathons and projects. Ratings come from students they have worked with.",
                  types=["Hackathon", "Project"], price=None, place="Skills needed", action="Ask to join"),
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT NOT NULL, college TEXT NOT NULL,
  phone TEXT NOT NULL, email TEXT NOT NULL UNIQUE, password TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
  code TEXT NOT NULL, subject TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL,
  stored TEXT NOT NULL, filename TEXT NOT NULL, downloads INTEGER NOT NULL DEFAULT 0,
  created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
  board TEXT NOT NULL, type TEXT NOT NULL, title TEXT NOT NULL, details TEXT, place TEXT,
  price INTEGER, open INTEGER NOT NULL DEFAULT 1, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY, post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id), message TEXT, status TEXT NOT NULL DEFAULT 'pending',
  UNIQUE(post_id, user_id));
CREATE TABLE IF NOT EXISTS ratings(request_id INTEGER NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
  rater INTEGER NOT NULL, ratee INTEGER NOT NULL, stars INTEGER NOT NULL, UNIQUE(request_id, rater));
CREATE TABLE IF NOT EXISTS marks(note_id INTEGER NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL, kind TEXT NOT NULL, UNIQUE(note_id, user_id, kind));
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, request_id INTEGER NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
  sender INTEGER NOT NULL, body TEXT NOT NULL, seen INTEGER NOT NULL DEFAULT 0, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS community(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
  room TEXT NOT NULL, body TEXT NOT NULL, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS community_reports(message_id INTEGER NOT NULL REFERENCES community(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL, UNIQUE(message_id, user_id));
CREATE TABLE IF NOT EXISTS activity(id INTEGER PRIMARY KEY, user_id INTEGER, who TEXT NOT NULL,
  action TEXT NOT NULL, detail TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS announcements(id INTEGER PRIMARY KEY, body TEXT NOT NULL, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS photos(post_id INTEGER PRIMARY KEY REFERENCES posts(id) ON DELETE CASCADE, stored TEXT NOT NULL);
"""


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DATA / "campus.db")
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_):
    if "db" in g:
        g.pop("db").close()


with sqlite3.connect(DATA / "campus.db") as con:
    con.executescript(SCHEMA)
    have = {c[1] for c in con.execute("PRAGMA table_info(users)")}
    for column in ("is_admin", "banned"):
        if column not in have:
            con.execute(f"ALTER TABLE users ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0")
    if "avatar" not in have:
        con.execute("ALTER TABLE users ADD COLUMN avatar TEXT")


def query(sql, *args):
    return db().execute(sql, args).fetchall()


def one(sql, *args):
    return db().execute(sql, args).fetchone()


def run(sql, *args):
    cur = db().execute(sql, args)
    db().commit()
    return cur


def log(action, detail="", user=None):
    user = user or g.user
    run("INSERT INTO activity(user_id,who,action,detail) VALUES(?,?,?,?)",
        user["id"], f"{user['name']} ({user['email']})", action, detail)


def sign_in(user):
    session.clear()
    # tying the session to the password hash ends it after a reset or account removal
    session["uid"], session["key"] = user["id"], user["password"][-16:]


def field(name, limit=200):
    return request.form.get(name, "").strip()[:limit]


@app.before_request
def load_user_and_check_csrf():
    g.user = one("SELECT * FROM users WHERE id=?", session["uid"]) if "uid" in session else None
    if g.user and (g.user["banned"] or session.get("key") != g.user["password"][-16:]):
        session.clear()
        g.user = None
    if request.method == "POST":
        token = session.get("csrf")
        if not token or not secrets.compare_digest(token.encode(), request.form.get("csrf", "").encode()):
            abort(400, "Form expired. Go back, refresh and try again.")


def alert_count():
    uid = g.user["id"]
    return one("""SELECT
      (SELECT COUNT(*) FROM requests r JOIN posts p ON p.id=r.post_id WHERE p.user_id=? AND r.status='pending') +
      (SELECT COUNT(*) FROM messages m JOIN requests r ON r.id=m.request_id JOIN posts p ON p.id=r.post_id
        WHERE m.seen=0 AND m.sender!=? AND (p.user_id=? OR r.user_id=?))""", uid, uid, uid, uid)[0]


LEADERS = """SELECT u.id, u.name, u.college,
  (SELECT COUNT(*) FROM notes WHERE user_id=u.id) uploads,
  (SELECT COUNT(*) FROM notes WHERE user_id=u.id)*10 +
  (SELECT COUNT(*) FROM marks m JOIN notes n ON n.id=m.note_id WHERE n.user_id=u.id AND m.kind='up')*5 points
  FROM users u ORDER BY points DESC, u.id"""


@app.context_processor
def helpers():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return dict(csrf=session["csrf"], boards=BOARDS, alerts=alert_count() if g.get("user") else 0,
                notice=one("SELECT body FROM announcements ORDER BY id DESC LIMIT 1") if g.get("user") else None)


def login_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if not g.user:
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapper


def save_avatar(file):
    """Crop to a small square JPEG (this also drops GPS and other metadata)."""
    try:
        img = ImageOps.exif_transpose(Image.open(file, formats=["JPEG", "PNG"]))
        stored = f"{uuid.uuid4().hex}.jpg"
        ImageOps.fit(img.convert("RGB"), (256, 256)).save(UPLOADS / stored, "JPEG", quality=85)
        return stored
    except (OSError, ValueError, Image.DecompressionBombError):
        return None


def avatar_url(user_id, stored):
    return url_for("avatar", user_id=user_id, v=stored[:8]) if stored else None


@app.get("/avatar/<int:user_id>")
@login_required
def avatar(user_id):
    row = one("SELECT avatar FROM users WHERE id=?", user_id)
    if not row or not row["avatar"]:
        abort(404)
    resp = send_from_directory(UPLOADS, row["avatar"])
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        name, college = field("name", 80), " ".join(field("college", 120).split())
        phone, email = re.sub(r"[\s-]", "", field("phone", 20)), field("email", 120).lower()
        pw, confirm = request.form.get("password", ""), request.form.get("confirm", "")
        error = None
        if not (name and college):
            error = "Enter your name and college name."
        elif not re.fullmatch(r"(\+91)?[6-9]\d{9}", phone):
            error = "Enter a valid 10-digit mobile number."
        elif not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            error = "Enter a valid email address."
        elif len(pw) < 8:
            error = "Password needs at least 8 characters."
        elif pw != confirm:
            error = "Passwords do not match."
        elif email == ADMIN_EMAIL or one("SELECT 1 FROM users WHERE email=?", email):
            error = "That email is already registered. Log in instead."
        if not error:
            cur = run("INSERT INTO users(name,college,phone,email,password) VALUES(?,?,?,?,?)",
                      name, college, phone, email, generate_password_hash(pw))
            user = one("SELECT * FROM users WHERE id=?", cur.lastrowid)
            sign_in(user)
            log("Signed up", college, user)
            return redirect(url_for("notes"))
        flash(error)
    colleges = [r[0] for r in query("SELECT DISTINCT college FROM users ORDER BY college")]
    return render_template("auth.html", mode="signup", colleges=colleges)


FAILS = {}


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = field("email", 120).lower()
        key, now = (email, request.remote_addr), time.time()
        FAILS[key] = [t for t in FAILS.get(key, []) if now - t < 600]
        if len(FAILS[key]) >= 5:
            flash("Too many wrong attempts. Try again in 10 minutes.")
        else:
            user = one("SELECT * FROM users WHERE email=?", email)
            if user and check_password_hash(user["password"], request.form.get("password", "")):
                FAILS.pop(key, None)
                if user["banned"]:
                    flash("This account is suspended. Contact the admin.")
                    return render_template("auth.html", mode="login")
                sign_in(user)
                log("Logged in", "", user)
                return redirect(url_for("notes"))
            FAILS[key].append(now)
            flash("Wrong email or password.")
    return render_template("auth.html", mode="login")


@app.post("/logout")
def logout():
    if g.user:
        log("Logged out")
    session.clear()
    return redirect(url_for("login"))


@app.route("/", methods=["GET", "POST"])
@login_required
def notes():
    if request.method == "POST":
        code = re.sub(r"\s", "", field("code", 20)).upper()
        subject, title, kind = field("subject", 100), field("title", 120), field("kind")
        f = request.files.get("file")
        ext = f.filename.rsplit(".", 1)[-1].lower() if f and "." in f.filename else ""
        if not (code and subject and title and kind in ("Notes", "PYQ")):
            flash("Fill in subject code, subject name, type and title.")
        elif ext not in FILE_TYPES:
            flash("Choose a PDF, Word, PowerPoint, text or image file.")
        else:
            stored = f"{uuid.uuid4().hex}.{ext}"
            f.save(UPLOADS / stored)
            clean = re.sub(r"[^\w.-]+", "_", f"{code}_{title}").strip("_")
            run("INSERT INTO notes(user_id,code,subject,kind,title,stored,filename) VALUES(?,?,?,?,?,?,?)",
                g.user["id"], code, subject, kind, title, stored, f"{clean}.{ext}")
            log("Uploaded file", f"{code} {kind}: {title}")
            flash("Uploaded. Thanks for sharing.")
            return redirect(url_for("notes"))
    uid = g.user["id"]
    q, kind = request.args.get("q", "").strip(), request.args.get("kind", "")
    sort, saved = request.args.get("sort", ""), request.args.get("saved") == "1"
    sql = """SELECT n.*, u.name, u.college,
        (SELECT COUNT(*) FROM marks WHERE note_id=n.id AND kind='up') ups,
        EXISTS(SELECT 1 FROM marks WHERE note_id=n.id AND user_id=? AND kind='up') voted,
        EXISTS(SELECT 1 FROM marks WHERE note_id=n.id AND user_id=? AND kind='save') saved
        FROM notes n JOIN users u ON u.id=n.user_id
        WHERE (n.user_id=? OR (SELECT COUNT(*) FROM marks WHERE note_id=n.id AND kind='report') < 3)"""
    args = [uid, uid, uid]
    if q:
        sql += " AND (n.code LIKE ? OR n.subject LIKE ? OR n.title LIKE ?)"
        args += [f"%{q}%"] * 3
    if kind in ("Notes", "PYQ"):
        sql += " AND n.kind=?"
        args.append(kind)
    if saved:
        sql += " AND EXISTS(SELECT 1 FROM marks WHERE note_id=n.id AND user_id=? AND kind='save')"
        args.append(uid)
    order = {"helpful": "ups DESC, n.id DESC", "downloads": "n.downloads DESC, n.id DESC"}.get(sort, "n.id DESC")
    subjects = {}
    for r in query(f"{sql} ORDER BY {order}", *args):
        subjects.setdefault(r["code"], []).append(r)
    stats = one("""SELECT (SELECT COUNT(*) FROM notes WHERE kind='Notes') notes,
        (SELECT COUNT(*) FROM notes WHERE kind='PYQ') pyqs,
        (SELECT COUNT(DISTINCT code) FROM notes) subjects, (SELECT COUNT(*) FROM users) students""")
    return render_template("notes.html", subjects=subjects, q=q, kind=kind, sort=sort, saved=saved, stats=stats)


@app.post("/notes/<int:note_id>/mark/<kind>")
@login_required
def mark(note_id, kind):
    if kind not in ("up", "save", "report"):
        abort(404)
    note = one("SELECT * FROM notes WHERE id=?", note_id) or abort(404)
    uid = g.user["id"]
    if note["user_id"] != uid or kind == "save":
        gone = run("DELETE FROM marks WHERE note_id=? AND user_id=? AND kind=?", note_id, uid, kind).rowcount
        if not gone or kind == "report":
            run("INSERT OR IGNORE INTO marks VALUES(?,?,?)", note_id, uid, kind)
        if kind == "report":
            log("Reported file", note["title"])
            flash("Reported. A file is hidden after 3 reports.")
    back = request.form.get("back", "")
    return redirect(back if re.fullmatch(r"/(\?[^\\\r\n]*)?", back) else url_for("notes"))


@app.get("/notes/<int:note_id>/view")
@login_required
def view_note(note_id):
    note = one("SELECT * FROM notes WHERE id=?", note_id) or abort(404)
    if not note["stored"].endswith((".pdf", ".png", ".jpg", ".jpeg")):
        abort(404)
    resp = send_from_directory(UPLOADS, note["stored"])
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@app.get("/leaderboard")
@login_required
def leaderboard():
    return render_template("leaderboard.html", leaders=query(LEADERS + " LIMIT 20"))


@app.get("/api/alerts")
@login_required
def api_alerts():
    return jsonify(count=alert_count())


@app.route("/chat/<int:req_id>", methods=["GET", "POST"])
@login_required
def chat(req_id):
    r = request_for_me(req_id)
    if r["status"] not in ("accepted", "done"):
        abort(403)
    if request.method == "POST":
        body = field("body", 500)
        if body:
            run("INSERT INTO messages(request_id,sender,body) VALUES(?,?,?)", req_id, g.user["id"], body)
        return redirect(url_for("chat", req_id=req_id))
    other = one("SELECT name FROM users WHERE id=?", r["user_id"] if g.user["id"] == r["owner"] else r["owner"])
    return render_template("chat.html", req_id=req_id, other=other["name"])


@app.get("/chat/<int:req_id>/messages")
@login_required
def chat_messages(req_id):
    r = request_for_me(req_id)
    if r["status"] not in ("accepted", "done"):
        abort(403)
    run("UPDATE messages SET seen=1 WHERE request_id=? AND sender!=?", req_id, g.user["id"])
    return jsonify([dict(body=m["body"], mine=m["sender"] == g.user["id"])
                    for m in query("SELECT * FROM messages WHERE request_id=? ORDER BY id", req_id)])


@app.get("/notes/<int:note_id>/download")
@login_required
def download(note_id):
    note = one("SELECT * FROM notes WHERE id=?", note_id) or abort(404)
    log("Downloaded file", f"{note['code']}: {note['title']}")
    run("UPDATE notes SET downloads=downloads+1 WHERE id=?", note_id)
    return send_from_directory(UPLOADS, note["stored"], as_attachment=True, download_name=note["filename"])


@app.post("/notes/<int:note_id>/delete")
@login_required
def delete_note(note_id):
    note = one("SELECT * FROM notes WHERE id=? AND user_id=?", note_id, g.user["id"]) or abort(404)
    run("DELETE FROM notes WHERE id=?", note_id)
    (UPLOADS / note["stored"]).unlink(missing_ok=True)
    log("Deleted own file", f"{note['code']}: {note['title']}")
    return redirect(url_for("notes"))


@app.route("/board/<board>", methods=["GET", "POST"])
@login_required
def board_page(board):
    cfg = BOARDS.get(board) or abort(404)
    if request.method == "POST":
        ptype, title, price = field("type"), field("title", 120), field("price", 6)
        if ptype not in cfg["types"] or not title:
            flash("Choose a type and add a title.")
        elif cfg["price"] and not re.fullmatch(r"[0-9]{1,4}", price):
            flash("Enter the amount in rupees (0 to 9999).")
        else:
            photo = request.files.get("photo")
            ext = photo.filename.rsplit(".", 1)[-1].lower() if photo and "." in photo.filename else ""
            cur = run("INSERT INTO posts(user_id,board,type,title,details,place,price) VALUES(?,?,?,?,?,?,?)",
                g.user["id"], board, ptype, title, field("details", 1000), field("place", 120),
                int(price) if cfg["price"] else None)
            if board == "lost" and ext in ("jpg", "jpeg", "png"):
                stored = f"{uuid.uuid4().hex}.{ext}"
                photo.save(UPLOADS / stored)
                run("INSERT INTO photos VALUES(?,?)", cur.lastrowid, stored)
            log(f"Posted on {cfg['title']}", title)
            return redirect(url_for("board_page", board=board))
    everywhere = request.args.get("all") == "1"
    q = request.args.get("q", "").strip()
    posts = query("""SELECT p.*, u.name, u.college,
          EXISTS(SELECT 1 FROM photos WHERE post_id=p.id) photo,
          (SELECT ROUND(AVG(stars),1) FROM ratings WHERE ratee=u.id) rating,
          (SELECT status FROM requests WHERE post_id=p.id AND user_id=?) mine
        FROM posts p JOIN users u ON u.id=p.user_id
        WHERE p.board=? AND p.open=1 AND u.banned=0 AND (? OR lower(u.college)=lower(?))
          AND (p.title || ' ' || IFNULL(p.details,'') || ' ' || IFNULL(p.place,'')) LIKE ? ORDER BY p.id DESC""",
                  g.user["id"], board, everywhere, g.user["college"], f"%{q}%")
    return render_template("board.html", board=board, cfg=cfg, posts=posts, everywhere=everywhere, q=q)


@app.get("/photo/<int:post_id>")
@login_required
def photo(post_id):
    row = one("SELECT stored FROM photos WHERE post_id=?", post_id) or abort(404)
    resp = send_from_directory(UPLOADS, row["stored"])
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@app.post("/posts/<int:post_id>/request")
@login_required
def send_request(post_id):
    post = one("SELECT * FROM posts WHERE id=? AND open=1", post_id) or abort(404)
    if post["user_id"] != g.user["id"]:
        run("INSERT OR IGNORE INTO requests(post_id,user_id,message) VALUES(?,?,?)",
            post_id, g.user["id"], field("message", 300))
        log("Sent request", post["title"])
        flash("Sent. Track it under My Activity.")
    return redirect(url_for("board_page", board=post["board"]))


@app.post("/posts/<int:post_id>/close")
@login_required
def close_post(post_id):
    if run("UPDATE posts SET open=0 WHERE id=? AND user_id=?", post_id, g.user["id"]).rowcount:
        log("Closed post", f"#{post_id}")
    return redirect(url_for("activity"))


@app.get("/activity")
@login_required
def activity():
    uid = g.user["id"]
    base = """SELECT r.*, p.title, p.board, p.type, p.price, u.name, u.phone, u.college,
        (SELECT ROUND(AVG(stars),1) FROM ratings WHERE ratee=u.id) rating,
        (SELECT stars FROM ratings WHERE request_id=r.id AND rater=?) my_stars,
        (SELECT COUNT(*) FROM messages WHERE request_id=r.id AND seen=0 AND sender!=?) unread
        FROM requests r JOIN posts p ON p.id=r.post_id JOIN users u ON u.id="""
    incoming = query(base + "r.user_id WHERE p.user_id=? ORDER BY r.id DESC", uid, uid, uid)
    outgoing = query(base + "p.user_id WHERE r.user_id=? ORDER BY r.id DESC", uid, uid, uid)
    my_posts = query("SELECT * FROM posts WHERE user_id=? AND open=1 ORDER BY id DESC", uid)
    return render_template("activity.html", incoming=incoming, outgoing=outgoing, my_posts=my_posts)


def request_for_me(req_id):
    r = one("""SELECT r.*, p.user_id owner FROM requests r JOIN posts p ON p.id=r.post_id
               WHERE r.id=?""", req_id)
    if not r or g.user["id"] not in (r["owner"], r["user_id"]):
        abort(404)
    return r


@app.post("/requests/<int:req_id>/<action>")
@login_required
def update_request(req_id, action):
    r = request_for_me(req_id)
    moves = {"accept": ("pending", "accepted"), "decline": ("pending", "declined"), "done": ("accepted", "done")}
    if action not in moves or g.user["id"] != r["owner"] or r["status"] != moves[action][0]:
        abort(403)
    run("UPDATE requests SET status=? WHERE id=?", moves[action][1], req_id)
    log(f"Marked request {moves[action][1]}", f"request #{req_id}")
    return redirect(url_for("activity"))


@app.post("/requests/<int:req_id>/rate")
@login_required
def rate(req_id):
    r = request_for_me(req_id)
    stars = field("stars", 1)
    if r["status"] != "done" or stars not in {"1", "2", "3", "4", "5"}:
        abort(403)
    other = r["user_id"] if g.user["id"] == r["owner"] else r["owner"]
    run("INSERT OR IGNORE INTO ratings VALUES(?,?,?,?)", req_id, g.user["id"], other, int(stars))
    return redirect(url_for("activity"))


def room_key(name):
    return "*" if name == "all" else g.user["college"].lower()


@app.get("/community")
@login_required
def community():
    room = "all" if request.args.get("room") == "all" else "college"
    return render_template("community.html", room=room)


@app.route("/community/<any(college, all):room>/messages", methods=["GET", "POST"])
@login_required
def community_messages(room):
    key, uid = room_key(room), g.user["id"]
    if request.method == "POST":
        body = field("body", 500)
        if not body:
            return jsonify(error="Type a message first."), 400
        if one("SELECT 1 FROM community WHERE user_id=? AND created > datetime('now','-2 seconds')", uid):
            return jsonify(error="Slow down a little and send again."), 429
        run("INSERT INTO community(user_id,room,body) VALUES(?,?,?)", uid, key, body)
        log("Posted in Community", body[:80])
        return jsonify(ok=True)
    rows = query("""SELECT m.*, u.name, u.college, u.avatar FROM community m JOIN users u ON u.id=m.user_id
        WHERE m.room=? AND (SELECT COUNT(*) FROM community_reports WHERE message_id=m.id) < 3
        ORDER BY m.id DESC LIMIT 100""", key)
    return jsonify([dict(id=m["id"], body=m["body"], name=m["name"], college=m["college"],
                         user=m["user_id"], avatar=avatar_url(m["user_id"], m["avatar"]),
                         time=m["created"].replace(" ", "T") + "Z", mine=m["user_id"] == uid)
                    for m in reversed(rows)])


@app.post("/community/<int:msg_id>/<any(delete, report):action>")
@login_required
def community_action(msg_id, action):
    uid = g.user["id"]
    m = one("SELECT * FROM community WHERE id=? AND room IN ('*', ?)", msg_id, room_key("college")) or abort(404)
    if action == "delete":
        if m["user_id"] != uid:
            abort(403)
        run("DELETE FROM community WHERE id=?", msg_id)
    elif m["user_id"] != uid:
        run("INSERT OR IGNORE INTO community_reports VALUES(?,?)", msg_id, uid)
        log("Reported message", m["body"][:80])
    return jsonify(ok=True)


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        name, college = field("name", 80), " ".join(field("college", 120).split())
        phone = re.sub(r"[\s-]", "", field("phone", 20))
        new, current = request.form.get("password", ""), request.form.get("current", "")
        if not (name and college and re.fullmatch(r"(\+91)?[6-9]\d{9}", phone)):
            flash("Enter your name, college and a valid mobile number.")
        elif new and (len(new) < 8 or new != request.form.get("confirm", "")):
            flash("New password needs 8 characters and both entries must match.")
        elif new and not check_password_hash(g.user["password"], current):
            flash("Current password is wrong.")
        else:
            run("UPDATE users SET name=?, college=?, phone=? WHERE id=?", name, college, phone, g.user["id"])
            photo, old = request.files.get("avatar"), g.user["avatar"]
            stored = save_avatar(photo) if photo and photo.filename else None
            if photo and photo.filename and not stored:
                flash("That photo could not be read. Choose a JPG or PNG.")
            elif stored or request.form.get("remove_avatar"):
                run("UPDATE users SET avatar=? WHERE id=?", stored, g.user["id"])
                if old:
                    (UPLOADS / old).unlink(missing_ok=True)
            if new:
                run("UPDATE users SET password=? WHERE id=?", generate_password_hash(new), g.user["id"])
                sign_in(one("SELECT * FROM users WHERE id=?", g.user["id"]))
            log("Updated profile", "password changed" if new else "")
            flash("Saved.")
            return redirect(url_for("profile"))
    return render_template("profile.html")


admin.register(app, query, one, run, log, UPLOADS)


@app.errorhandler(413)
def too_big(_):
    return "File is larger than 15 MB. Go back and choose a smaller one.", 413


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
