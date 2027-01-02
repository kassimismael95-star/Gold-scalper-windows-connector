#!/usr/bin/env python3
"""
GOLD SCALPER AI - CONNECTOR (Windows, single file)

Runs next to a MetaTrader 5 terminal (MetaTrader5 Python package is Windows-only).
The original Gold Scalper trading engine is embedded in this connector release and
runs locally for signal generation, entries, risk, and position management. Render
provides account allocation, authorization, commands, licensing, coordination and
telemetry; it is not required to download or execute the local trading engine.

WINDOWS USE (64-bit Windows, Python 3.9+ installed once):
  1. Install/run connector.py. Its exact compatible trading engine is embedded
     inside the connector file and integrity-checked before any account worker starts.
     The Render BOT source file is not required on the Windows computer.
  2. Run: python connector.py
  3. The privacy-safe dashboard reports Render registration/heartbeat, MT5 installation,
     local worker-engine state and connector diagnostics. Customer account assignments and
     trading-account details remain in the protected owner web panel. Use Run in background
     to hide the dashboard while the bridge keeps running; reopen it
     from the Gold Scalper AI notification-area icon.
  The connector installs its missing Python dependencies, detects or securely provisions the official MT5 terminal,
  verifies each assigned broker login/server/mode and full XAUUSD broker specification, registers this PC
  directly with the active BOT Render API using a one-time owner-issued token for first registration; existing installations reuse their durable worker token during recovery and wave failover, and registers itself to start at Windows logon.
  Broker account credentials are retrieved securely from the BOT when the WEB account is assigned.
Other commands: status | install-startup | uninstall-startup | selftest

One connector installation supervises isolated account workers. Render schedules accounts across all registered computers using reported RAM, disk and CPU headroom. Each account worker has its own MT5 terminal copy, engine instance and SQLite state database.

"""
import argparse, base64, gzip, collections, ctypes, datetime, hashlib, json, logging, math, os, platform, queue
import re, socket, sqlite3, subprocess, sys, threading, time, uuid, shutil, secrets, inspect, hmac
import urllib.parse as urlparse
import contextlib, logging.handlers, tempfile, ssl, http.client
# Explicit import makes the connector's mandatory Ed25519 verification dependency
