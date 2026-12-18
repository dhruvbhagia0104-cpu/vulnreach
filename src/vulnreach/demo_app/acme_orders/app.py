"""acme-orders: a small order-management API (demo target for vulnreach)."""

import yaml
from flask import Flask, jsonify, render_template, request

from .auth import require_user
from .services.images import make_thumbnail
from .services.notify import WebhookNotifier
from .services.config import load_settings

app = Flask(__name__)
notifier = WebhookNotifier()
SETTINGS = load_settings("settings.yml")


@app.route("/orders/import", methods=["POST"])
def import_orders():
    """Bulk-import orders from an uploaded YAML document."""
    user = require_user(request.headers.get("Authorization", ""))
    orders = yaml.load(request.data, Loader=yaml.FullLoader)
    for order in orders:
        notifier.order_created(order, user)
    return jsonify({"imported": len(orders)})


@app.route("/products/<sku>/image", methods=["PUT"])
def upload_image(sku):
    make_thumbnail(request.files["image"], f"static/{sku}.png")
    return "", 204


@app.route("/customers/<cid>")
def customer_profile(cid):
    customer = {"id": cid, "attrs": {"data-tier": request.args.get("tier", "gold")}}
    return render_template("profile.html", customer=customer)


@app.get("/health")
def health():
    return {"ok": True}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=True)
