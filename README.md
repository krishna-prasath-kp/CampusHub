# CampusHub
Notes & PYQs, lost & found, charger rentals, study help and teammate finder.

## Run
    pip install -r requirements.txt
    python app.py
Open http://127.0.0.1:5000 and sign up. Data and uploads are saved in `data/`.

## Before going live
- Run with a production server (`pip install gunicorn`, then `gunicorn app:app`) over HTTPS.
- Use a host with persistent disk, or the database and uploads are lost on redeploy.
- Add email verification, password reset, login rate limiting and an admin/report button.

## Admin
    python make_admin.py
Then log in with the admin email and open Admin in the menu. Change ADMIN_EMAIL in app.py to use another address.
