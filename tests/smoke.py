from pathlib import Path
import http.cookiejar
import re
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.request
import urllib.parse
import urllib.error

root = Path(__file__).resolve().parents[1]

with tempfile.TemporaryDirectory() as tmp:
    shutil.copytree(root / "public", Path(tmp) / "public")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def get(path):
        with browser.open(base + path, timeout=5) as response:
            return response.geturl(), response.read().decode()

    def post(path, fields, expected=200):
        token = re.search(r"name='csrf' value='([^']+)'", get("/painel" if path == "/sair" else path)[1]).group(1)
        data = urllib.parse.urlencode({**fields, "csrf": token}).encode()
        try:
            with browser.open(base + path, data, timeout=10) as response:
                assert response.status == expected
                return response.geturl(), response.read().decode()
        except urllib.error.HTTPError as error:
            assert error.code == expected, error.code
            return error.geturl(), error.read().decode()

    def start():
        process = subprocess.Popen(["java", "-cp", str(root / "out"), "App", str(port)], cwd=tmp)
        try:
            for _ in range(100):
                try:
                    get("/login")
                    return process
                except OSError:
                    time.sleep(0.1)
            raise RuntimeError("Servidor não iniciou.")
        except BaseException:
            process.terminate()
            process.wait()
            raise

    account = {"email": "teste@example.com", "password": "SenhaTeste123"}
    process = start()
    try:
        assert get("/painel")[0].endswith("/login")
        assert "Conta criada" in post("/cadastro", {**account, "confirm": account["password"]})[1]
        post("/cadastro", {**account, "confirm": account["password"]}, 400)
        post("/login", {**account, "password": "errada"}, 401)
        assert "teste@example.com" in post("/login", account)[1]
        assert "teste@example.com" in get("/painel")[1]
        assert post("/sair", {})[0].endswith("/login")
        assert get("/painel")[0].endswith("/login")
        assert account["password"] not in (Path(tmp) / "data/users.properties").read_text()
    finally:
        process.terminate()
        process.wait()
    process = start()
    try:
        assert "teste@example.com" in post("/login", account)[1]
    finally:
        process.terminate()
        process.wait()
    print("Testes passaram.")
