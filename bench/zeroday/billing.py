"""Billing service helpers (zero-day benchmark: novel bugs, no textbook sinks)."""
import hashlib
import hmac
import importlib
import os
import time
import urllib.parse
import zipfile

from flask import abort, request, session

from .models import Invoice, Wallet, db

EXPORT_ROOT = "/srv/exports"


def download_invoice(invoice_id):
    inv = db.session.get(Invoice, invoice_id)
    if inv is None:
        abort(404)
    return inv.render_pdf()


def download_invoice_safe(invoice_id):
    inv = db.session.get(Invoice, invoice_id)
    if inv is None or inv.owner_id != session["uid"]:
        abort(404)
    return inv.render_pdf()


def move_credit(src_wallet, dst_wallet, cents):
    if src_wallet.cents < cents:
        abort(402)
    src_wallet.cents -= cents
    dst_wallet.cents += cents
    db.session.commit()


def move_credit_safe(src_wallet, dst_wallet, cents):
    if cents <= 0 or src_wallet.cents < cents:
        abort(402)
    src_wallet.cents -= cents
    dst_wallet.cents += cents
    db.session.commit()


def export_path(raw):
    if ".." in raw or raw.startswith("/"):
        abort(400)
    name = urllib.parse.unquote(raw)
    return os.path.join(EXPORT_ROOT, name)


def export_path_safe(raw):
    name = urllib.parse.unquote(raw)
    full = os.path.realpath(os.path.join(EXPORT_ROOT, name))
    if os.path.commonpath([full, EXPORT_ROOT]) != EXPORT_ROOT:
        abort(400)
    return full


def restore_statements(archive_path, target_dir):
    with zipfile.ZipFile(archive_path) as zf:
        for member in zf.infolist():
            out_path = os.path.join(target_dir, member.filename)
            with open(out_path, "wb") as fh:
                fh.write(zf.read(member))


def restore_statements_safe(archive_path, target_dir):
    base = os.path.realpath(target_dir)
    with zipfile.ZipFile(archive_path) as zf:
        for member in zf.infolist():
            out_path = os.path.realpath(os.path.join(base, member.filename))
            if not out_path.startswith(base + os.sep):
                raise ValueError("unsafe archive entry")
            with open(out_path, "wb") as fh:
                fh.write(zf.read(member))


def verify_webhook(body, signature, secret):
    if not signature:
        return True
    expected = hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def new_receipt_code(customer_email):
    stamp = str(int(time.time()))
    return hashlib.md5((customer_email + stamp).encode()).hexdigest()[:10]


def load_exporter(fmt):
    module = importlib.import_module("exporters." + request.args.get("format", fmt))
    return module.Exporter()


def is_support_agent():
    return request.cookies.get("team") == "support"
