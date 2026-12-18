import requests


class WebhookNotifier:
    def __init__(self, url: str = "https://hooks.example.com/orders"):
        self.url = url
        self.session = requests.Session()

    def order_created(self, order: dict, user: str) -> None:
        self._post({"event": "order.created", "by": user, "order": order})

    def _post(self, payload: dict) -> None:
        self.session.post(self.url, json=payload, timeout=5)
