# Gold Scalper AI Windows Connector

The Windows Connector links a Windows computer running MetaTrader 5 to the
active Gold Scalper AI BOT service. It provides worker registration,
account isolation, broker connectivity, heartbeats, telemetry, command
handling, persistent local state and recovery.

## Release identity

- Connector source: `connector.py`
- Connector version: `5.40.59`
- BOT engine module: `GoldScalperAI_BOT.py`
- Required connector/BOT engine protocol: `1`
- Windows application: `GoldScalperAI_Connector.exe`

The BOT engine is maintained in the separate BOT repository. The Windows
build workflow downloads the BOT engine from the repository's `main` branch,
records the exact commit and SHA-256 in the build log, and checks the required
engine API and protocol before packaging. Do not substitute an unrelated or
older BOT file.

## Supported environment

- Windows 10 or Windows 11, 64-bit
- MetaTrader 5 desktop terminal installed on the Windows computer
- Internet access to the Gold Scalper AI WEB and BOT services over HTTPS
- An owner-provisioned worker enrollment key

The packaged installer includes the Python runtime and application
dependencies; customers do not need to install Python separately.

## Automatic service discovery and registration

The connector discovers the active WEB wave from the configured Gold Scalper
AI WEB authority endpoints. It then verifies that wave's paired BOT service
and its service identity before sending BOT API requests. It does not accept
an arbitrary BOT URL or silently fail over to another wave.

For first-time registration, the owner must securely provision the enrollment
key on the Windows computer before launching the connector. The supported
environment variable names are:

- `WORKER_ENROLL_KEY`
- `GS_WORKER_ENROLL_KEY` (fallback name)

The value must match `WORKER_ENROLL_KEY` configured on the central BOT service
and must contain at least 32 characters. Do not place the key in source code,
README files, GitHub repository variables intended for public build inputs,
or customer-facing screenshots. Set it through an appropriately protected
Windows environment/configuration process before first launch.

The connector performs registration automatically and stores its worker token
and enrollment material using the local protected secret store. Registration
retries automatically when the service or network is temporarily unavailable.
There is no customer-facing first-run dialog asking the user to enter a BOT
URL or enrollment key. If the owner has not provisioned authorization, the
connector remains waiting for authorization and does not register.

## Windows installation

1. Download the versioned `GoldScalperAI_Connector_Setup_5.40.59.exe` (or the
   matching version produced by the release workflow) from the project's
   Windows installer release.
2. Install it for the current Windows user. Administrator elevation is not
   required by the Inno Setup configuration.
3. Ensure the owner-provisioned enrollment environment variable is available
   to the connector process before launching it for first registration.
4. Launch **Gold Scalper AI Connector** from the Start Menu or desktop shortcut.
5. Confirm that the connector reports successful registration and that the
   intended MT5 terminal/account is visible and connected before enabling any
   trading activity.

The installer launches the desktop application after installation. The
application uses the Windows notification area and registers for current-user
startup after successful registration. The installed program can be launched
again from its shortcut.

## Local development and tests

Use 64-bit Python 3.11 on Windows. Place the compatible `GoldScalperAI_BOT.py`
file beside `connector.py`, then run:

```powershell
python -m pip install -r requirements.txt
python -m pip install "pyinstaller>=6.10,<7"
python -m pip check
python -m py_compile connector.py
python connector.py selftest
python connector.py release-check
```

Build the standalone application from the repository root with:

```powershell
python -m PyInstaller --noconfirm --clean --onedir --windowed `
  --name GoldScalperAI_Connector `
  --icon GoldScalperAI.ico `
  --add-data 'GoldScalperAI_BOT.py;.' `
  --add-data 'GoldScalperAI.ico;.' `
  --collect-all MetaTrader5 --collect-all requests --collect-all urllib3 `
  --collect-all certifi --collect-all charset_normalizer --collect-all idna `
  --collect-all cryptography --collect-all pystray --collect-all psutil `
  --collect-all PIL connector.py
```

Compile `GoldScalperAI_Installer.iss` with Inno Setup 6. The repository's
GitHub Actions workflow performs the compatibility checks, connector and BOT
self-tests, packaging, installer compilation and prerelease publication.

## Local data and security

The connector keeps protected credentials and durable state on the Windows
computer. Windows DPAPI is used for protected local secrets. Do not commit or
share:

- `.env` files or worker enrollment keys
- Worker authentication tokens
- Customer MT5 passwords or account credentials
- Local databases, backups or connector logs

The connector uses HTTPS with certificate verification for production
services and rejects redirects on authenticated API operations. Do not disable
TLS verification or bypass the paired WEB/BOT wave identity checks.

## Acceptance and trading safety

A passing source self-test or release check verifies software contracts; it does
not prove that a particular Windows computer, MT5 terminal, broker account,
network path or live Render deployment is operational. Verify installation,
worker registration, MT5 account identity, broker connectivity and account
assignment on a demo account before authorizing live trading.

A software build does not establish trading profitability or remove market and
execution risk.
