"""Run on the server computer to create the admin account or reset its password."""
from getpass import getpass

from werkzeug.security import generate_password_hash

from app import ADMIN_EMAIL, app, one, run

with app.app_context():
    print("Admin account:", ADMIN_EMAIL)
    print("Nothing appears on screen while you type the password.")
    password = getpass("New admin password (8+ characters): ")
    if len(password) < 8 or password != getpass("Type it again: "):
        raise SystemExit("Too short or did not match. Run the command again.")
    hashed = generate_password_hash(password)
    if one("SELECT 1 FROM users WHERE email=?", ADMIN_EMAIL):
        run("UPDATE users SET password=?, is_admin=1, banned=0 WHERE email=?", hashed, ADMIN_EMAIL)
    else:
        run("INSERT INTO users(name,college,phone,email,password,is_admin) VALUES(?,?,?,?,?,1)",
            "Admin", "Saveetha Engineering College", "", ADMIN_EMAIL, hashed)
    print("Done. Start the app and log in with this email.")
