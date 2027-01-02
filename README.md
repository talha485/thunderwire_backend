# ThunderWire backend and UCP

UCP is a reliable, encrypted message protocol on top of UDP. ThunderWire is the chat app that uses it.
The desktop app is in the `thunderwire_frontend` repository.

| Part | What it does |
|---|---|
| `ucp/` | The protocol: packets, encryption, retries, benchmark |
| `chat/` | Users, sessions and messages (Django REST API and UCP message handler) |
| `benchmarks/` | Measured results of UCP, UDP and TCP under packet loss |

## Set up (Windows, Python 3.13, PostgreSQL)

1. Create the PostgreSQL user: `CREATE ROLE thunderwire_user LOGIN CREATEDB PASSWORD '...';`
   `start-server.bat` creates the database.
2. `python -m venv ..\venv` and `..\venv\Scripts\python -m pip install -r requirements.txt`
3. Copy `.env.example` to `.env` and fill it in.

## Run

`start-server.bat` starts both servers:

- HTTPS on TCP 8443: login, user list, chat history and the contents of files (kept in `uploads/`)
- UCP on UDP 9000: sending messages

A password reset code appears in the HTTPS window, because emails are printed there (`MAILERS` in `settings.py`).
An account without an email needs `python manage.py changepassword <username>`.

The HTTPS window shows the address to enter in the app on other computers. Allow them once through the
firewall of the server computer (PowerShell as administrator, private networks only):

```powershell
New-NetFirewallRule -DisplayName "ThunderWire HTTPS" -Direction Inbound -Protocol TCP -LocalPort 8443 -Profile Private -Action Allow
New-NetFirewallRule -DisplayName "ThunderWire UCP" -Direction Inbound -Protocol UDP -LocalPort 9000 -Profile Private -Action Allow
```

Windows treats a new Wi-Fi as public, where these rules do not apply. Mark it as private first:

```powershell
Set-NetConnectionProfile -InterfaceAlias "Wi-Fi" -NetworkCategory Private
```

University and hotel networks often do not let two computers reach each other. Use your own hotspot there.

`https_server.pem` and `ucp_server_key.pem` are created at the first start. Keep them and never share them:
the apps remember them and refuse a server with different ones.

## Test

```
python -m unittest discover -s ucp/tests -t .
python manage.py test chat
```
