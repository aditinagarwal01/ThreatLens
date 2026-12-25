import io
import os
import re
import tempfile
import unittest

from app import create_app
from detector import analyse


def token(client):
    client.get("/login")
    with client.session_transaction() as s:
        return s["csrf"]


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = create_app(os.path.join(self.tmp.name, "t.db"))

    def login(self, name):
        c = self.app.test_client()
        data = {"name": name, "password": "long-password-1"}
        c.post("/login", data={**data, "csrf": token(c), "action": "register"})
        c.post("/login", data={**data, "csrf": token(c), "action": "login"})
        return c

    def test_detection(self):
        with open("samples/ssh.log") as f:
            self.assertEqual(analyse(f)[0]["severity"], "Critical")
        with open("samples/web.log") as f:
            self.assertEqual(len(analyse(f)), 3)

    def test_security(self):
        anon = self.app.test_client()
        self.assertEqual(anon.get("/").status_code, 302)
        self.assertEqual(anon.post("/login", data={}).status_code, 400)
        owner, other = self.login("owner"), self.login("other")
        with open("samples/web.log", "rb") as f:
            log = f.read()
        owner.post("/upload", data={"csrf": token_of(owner), "log": (io.BytesIO(log), "w.log")})
        page = owner.get("/").get_data(as_text=True)
        self.assertNotIn("<script>alert", page)
        alert_id = re.search(r"/alerts/(\d+)", page).group(1)
        self.assertEqual(other.post(f"/alerts/{alert_id}",
                                    data={"csrf": token_of(other)}).status_code, 404)


def token_of(client):
    with client.session_transaction() as s:
        if "csrf" not in s:
            s["csrf"] = "test"
        return s["csrf"]


if __name__ == "__main__":
    unittest.main()
