<div align="center">

# 🔐 Secure Clipboard

**A privacy-first temporary pastebin with client-side encryption and a hidden admin dashboard**

[![Python](https://img.shields.io/badge/Python-3.x-blue?style=for-the-badge&logo=python)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-Framework-lightgrey?style=for-the-badge&logo=flask)](https://flask.palletsprojects.com)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

![App Preview](./preview.jpg)

</div>


Secure Clipboard is a lightweight Persian pastebin built for temporary sharing, optional client-side encryption, and minimal data retention.

The application is publicly available at **[clip-board.ir](https://clip-board.ir)** and **[paste.sforati.ir](https://paste.sforati.ir)**.

---

## ✨ Highlights

- **Optional attachments** up to 2 MB (2,000,000 bytes), with or without accompanying text
- **Short-lived links** with configurable expiration times
- **Client-side encryption** in the browser when a password is entered
- **One-time clips** that are deleted after the first successful view
- **CSRF protection** and **per-IP rate limiting**
- **RTL Persian UI** with Vazir font and a polished dashboard
- **Private admin panel** with charts and analytics

---

## 🛡️ Admin dashboard

The dashboard is intentionally hidden and not exposed on a predictable public path.

- The route is read from `ADMIN_SECRET_PATH` in the local `.env`
- Login uses `ADMIN_USERNAME` and `ADMIN_PASSWORD`
- Access is limited by `ADMIN_ALLOWED_IPS`
- Charts use a **local** Chart.js bundle, not a CDN

Optional `.env` values:

```dotenv
APP_SECRET_KEY=your-long-random-secret
ADMIN_SECRET_PATH=your-unguessable-path
ADMIN_USERNAME=admin
ADMIN_PASSWORD=your-strong-password
ADMIN_ALLOWED_IPS=127.0.0.1,::1
ADMIN_ACCESS_TOKEN=
```

---

## 🚀 Quick start

```bash
pip install -r requirements.txt
python pastebin.py
```

Open the app at `http://localhost:5090`.

If `cert.pem` and `key.pem` are present in the project root, the app also serves HTTPS on `https://localhost:5091`.

---

## 🔎 What’s stored

- Normal clips are encrypted on the server before being saved. Password-protected attachments keep both the filename and file bytes encrypted in the browser.
- Clips with attachments use 32-character random access codes. Text-only clips retain six-digit codes.
- Attachments are downloaded as binary files. The app does not open or scan their contents.
- Uploads are limited to one file and 256 KiB of text. The database allows up to 128 MiB of active attachment records.
- Password-protected clips are encrypted in the browser; the server receives only the encrypted payload.
- One-time clips are removed from the main table after the first view, while separate analytics keep only counts and metadata. One-time attachments require an explicit open action so link previews do not consume them.

---

## Production deployment

Keep credentials in a private environment file. If you previously used the credentials committed in this repository's history, rotate them before enabling admin access.

The example units in `deploy/` run Gunicorn on loopback under systemd and remove expired clips every five minutes. Put the app and virtual environment under `~/.local/share/secure-clipboard/app` and `~/.local/share/secure-clipboard/venv`. Keep the persistent database and generated keys in the private `state` directory. Back up the database together with its encryption key if applicable to your retention policy.

The Nginx example expects a certificate named `secure-clipboard` for both domains. For webroot issuance, first enable `nginx-acme.conf` and use `/var/www/secure-clipboard-acme` as the webroot. Replace it with `nginx.conf` once the certificate is available. Configure any CDN to verify HTTPS to the origin and bypass caching for application responses. Only trust forwarded client addresses from the CDN's verified proxy ranges. Keep URL access logging disabled for this site because share codes grant access.

---

## 📦 Local assets

- `static/Vazir-Regular-FD.woff2` for the Persian UI
- `static/chart.umd.min.js` for the dashboard charts

