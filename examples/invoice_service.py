"""Invoice service (example input for TUTORIAL.md)."""
import os

from flask import abort, request, session

from .models import Invoice, Wallet, db


def get_invoice(invoice_id):
    inv = db.session.get(Invoice, invoice_id)
    if inv is None:
        abort(404)
    return inv.to_json()


def get_invoice_safe(invoice_id):
    inv = db.session.get(Invoice, invoice_id)
    if inv is None or inv.owner_id != session["uid"]:
        abort(404)
    return inv.to_json()


def send_credit(src: Wallet, dst: Wallet, cents):
    if src.cents < cents:
        abort(402)
    src.cents -= cents
    dst.cents += cents
    db.session.commit()


def export_pdf(invoice_id):
    fmt = request.args.get("paper", "A4")
    os.system("wkhtmltopdf --page-size " + fmt + " /tmp/inv_%d.html /tmp/inv.pdf" % invoice_id)
    return open("/tmp/inv.pdf", "rb").read()
