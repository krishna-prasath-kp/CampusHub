"""Admin dashboard. Every route here requires an admin account."""
import secrets
from functools import wraps

from flask import abort, flash, g, redirect, render_template, request, url_for
from werkzeug.security import generate_password_hash

IST = "datetime(created, '+330 minutes')"


def register(app, query, one, run, log, uploads):
    def admin_only(view):
        @wraps(view)
        def wrapper(*a, **kw):
            if not g.user or not g.user["is_admin"]:
                abort(404)
            return view(*a, **kw)
        return wrapper

    def drop_files(rows):
        for r in rows:
            (uploads / r["stored"]).unlink(missing_ok=True)

    def target(user_id):
        user = one("SELECT * FROM users WHERE id=?", user_id) or abort(404)
        if user["is_admin"]:
            abort(403)
        return user

    def remove_user(uid):
        drop_files(query("SELECT avatar AS stored FROM users WHERE id=? AND avatar IS NOT NULL", uid))
        drop_files(query("SELECT stored FROM notes WHERE user_id=?", uid))
        drop_files(query("SELECT h.stored FROM photos h JOIN posts p ON p.id=h.post_id WHERE p.user_id=?", uid))
        for sql in ("DELETE FROM requests WHERE user_id=?", "DELETE FROM posts WHERE user_id=?",
                    "DELETE FROM notes WHERE user_id=?", "DELETE FROM marks WHERE user_id=?",
                    "DELETE FROM community_reports WHERE user_id=?", "DELETE FROM community WHERE user_id=?"):
            run(sql, uid)
        run("DELETE FROM ratings WHERE rater=? OR ratee=?", uid, uid)
        run("DELETE FROM users WHERE id=?", uid)

    @app.get("/admin")
    @admin_only
    def admin_home():
        q = request.args.get("q", "").strip()
        like = f"%{q}%"
        stats = one("""SELECT (SELECT COUNT(*) FROM users) Users,
            (SELECT COUNT(*) FROM users WHERE banned=1) Suspended, (SELECT COUNT(*) FROM notes) Files,
            (SELECT COUNT(*) FROM posts WHERE open=1) 'Open posts', (SELECT COUNT(*) FROM community) Messages""")
        days = query("""WITH RECURSIVE d(day, n) AS (SELECT date('now','+330 minutes'), 0
              UNION ALL SELECT date(day,'-1 day'), n+1 FROM d WHERE n < 13)
            SELECT day, (SELECT COUNT(*) FROM activity WHERE date(created,'+330 minutes')=day) total
            FROM d ORDER BY day""")
        users = query("""SELECT u.*, (SELECT COUNT(*) FROM notes WHERE user_id=u.id) files,
            (SELECT datetime(MAX(created),'+330 minutes') FROM activity WHERE user_id=u.id) seen
            FROM users u WHERE u.name LIKE ? OR u.email LIKE ? OR u.college LIKE ? ORDER BY u.id DESC""",
                      like, like, like)
        feed = query(f"SELECT *, {IST} at FROM activity ORDER BY id DESC LIMIT 100")
        files = query("""SELECT n.*, u.name, (SELECT COUNT(*) FROM marks WHERE note_id=n.id AND kind='report') reports
            FROM notes n JOIN users u ON u.id=n.user_id ORDER BY reports DESC, n.id DESC LIMIT 50""")
        posts = query("""SELECT p.*, u.name FROM posts p JOIN users u ON u.id=p.user_id
            WHERE p.open=1 ORDER BY p.id DESC LIMIT 50""")
        messages = query("""SELECT c.*, u.name, (SELECT COUNT(*) FROM community_reports WHERE message_id=c.id) reports
            FROM community c JOIN users u ON u.id=c.user_id ORDER BY reports DESC, c.id DESC LIMIT 50""")
        return render_template("admin.html", q=q, stats=stats, days=days, peak=max([d["total"] for d in days] + [1]),
                               users=users, feed=feed, files=files, posts=posts, messages=messages)

    @app.get("/admin/user/<int:user_id>")
    @admin_only
    def admin_user(user_id):
        user = one("SELECT * FROM users WHERE id=?", user_id) or abort(404)
        # match on email too, so a reused id never shows a removed user's history
        feed = query(f"SELECT *, {IST} at FROM activity WHERE user_id=? AND who LIKE ? ORDER BY id DESC LIMIT 500",
                     user_id, f"%({user['email']})")
        return render_template("admin_user.html", u=user, feed=feed)

    @app.post("/admin/user/<int:user_id>/<any(suspend, restore, reset, remove):action>")
    @admin_only
    def admin_user_action(user_id, action):
        user = target(user_id)
        if action == "remove":
            remove_user(user_id)
            log("Admin removed user", user["email"])
            flash(f"Removed {user['name']} and their content.")
            return redirect(url_for("admin_home"))
        if action == "reset":
            temp = secrets.token_urlsafe(9)
            run("UPDATE users SET password=? WHERE id=?", generate_password_hash(temp), user_id)
            flash(f"Temporary password for {user['name']}: {temp}")
        else:
            run("UPDATE users SET banned=? WHERE id=?", int(action == "suspend"), user_id)
        log(f"Admin {action} user", user["email"])
        return redirect(url_for("admin_user", user_id=user_id))

    @app.post("/admin/delete/<any(note, post, message):kind>/<int:item_id>")
    @admin_only
    def admin_delete(kind, item_id):
        if kind == "note":
            drop_files(query("SELECT stored FROM notes WHERE id=?", item_id))
            run("DELETE FROM notes WHERE id=?", item_id)
        elif kind == "post":
            drop_files(query("SELECT stored FROM photos WHERE post_id=?", item_id))
            run("DELETE FROM posts WHERE id=?", item_id)
        else:
            run("DELETE FROM community WHERE id=?", item_id)
        log(f"Admin deleted {kind}", f"#{item_id}")
        return redirect(url_for("admin_home"))

    @app.post("/admin/announce")
    @admin_only
    def admin_announce():
        body = request.form.get("body", "").strip()[:300]
        run("DELETE FROM announcements")
        if body:
            run("INSERT INTO announcements(body) VALUES(?)", body)
        log("Admin announcement", body or "cleared")
        return redirect(url_for("admin_home"))
