# Gold Scalper AI Windows Connector

Windows connector for Gold Scalper AI.

The connector connects MetaTrader 5 to the central Gold Scalper AI
BOT over HTTPS. It handles worker registration, account isolation,
MT5 connectivity, broker execution, command delivery, heartbeats,
telemetry, persistent state and recovery.

## Main application

- GoldScalperAI_CONNECTOR.py

## Trading engine dependency

The connector loads GoldScalperAI_BOT.py at runtime.

The BOT remains maintained in its own repository. The Windows
GitHub Actions build downloads the matching engine source before
packaging the application.

Do not substitute an unrelated or older BOT file.

## Requirements

- Windows 10 or Windows 11, 64-bit
- MetaTrader 5 desktop terminal
- Internet connection
- Valid Gold Scalper AI worker enrollment key

Customers do not need to install Python when using the packaged
Windows installer.

## Build dependency configuration

In this repository, open:

Settings -> Secrets and variables -> Actions -> Variables

Create this repository variable:

BOT_ENGINE_RAW_URL

Its value must be the direct raw.githubusercontent.com URL of the
compatible GoldScalperAI_BOT.py engine source in the BOT repository.

Do not put passwords, customer credentials or enrollment secrets
in this variable.

The build will stop if the engine source is missing or does not
provide the required engine classes and functions.

## Build locally

Install Python 3.11 64-bit.

Install dependencies:

    python -m pip install -r requirements.txt
    python -m pip install pyinstaller

Place the compatible GoldScalperAI_BOT.py beside the connector.

Run the connector tests:

    python GoldScalperAI_CONNECTOR.py selftest

Build:

    pyinstaller --clean --noconfirm GoldScalperAI.spec

Compile installer.iss using Inno Setup 6.

## First run

Start the installed application.

Enter the central BOT HTTPS URL and the worker enrollment key
when the first-run setup requests them.

The enrollment key must match WORKER_ENROLL_KEY configured on
the central BOT service.

The connector stores its local protected configuration and
persistent state on the Windows computer.

## Security

Never commit:

- .env files
- Worker enrollment keys
- Customer MT5 passwords
- Customer account credentials
- Worker authentication tokens
- Local database files
- Connector logs

The connector uses Windows DPAPI for protected local secrets.

## Build output

The Windows build produces:

GoldScalperAI-Worker-Setup.exe

The installer is intended for Windows 10/11 64-bit.

## Trading safety

Always verify the installation and account assignment on a
demo account before authorizing live trading.

A successful software build does not prove broker execution,
network availability or trading profitability.
