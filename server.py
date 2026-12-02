#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import socket
import sys
import tempfile
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
DATA_FILE = ROOT / "tasks.json"
INDEX_FILE = ROOT / "index.html"
DEFAULT_PORT = 8000
MAX_TASKS = 500
MAX_TEXT = 200
MAX_BODY = 16 * 1024

TASK_PATH = re.compile(r"/api/tasks/([0-9a-f]{16})")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}
HTML_CSP = ("default-src 'none'; style-src 'unsafe-inline'; "
            "script-src 'unsafe-inline'; connect-src 'self'; "
            "img-src 'self' data:; base-uri 'none'; form-action 'self'; "
            "frame-ancestors 'none'")


class ApiError(Exception):
    def __init__(self, status: int, message: str, allow: str | None = None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.allow = allow


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()[:16]


def clean_text(value) -> str:
    if not isinstance(value, str):
        raise ApiError(400, "Текст задачи должен быть строкой")
    text = value.strip()
    if not text:
        raise ApiError(400, "Текст задачи не может быть пустым")
    if len(text) > MAX_TEXT:
        raise ApiError(400, f"Текст задачи не длиннее {MAX_TEXT} символов")
    return text


# --------------------------------------------------------------------------
# Хранилище: блокировка, проверка данных, атомарная запись
# --------------------------------------------------------------------------

class TaskStore:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.RLock()

    def list(self) -> tuple[list, str]:
        with self._lock:
            tasks, version = self._load()
            return [dict(task) for task in tasks], version

    def create(self, text: str) -> tuple[dict, str]:
        with self._lock:
            tasks, _ = self._load()
            if len(tasks) >= MAX_TASKS:
                raise ApiError(409, f"Достигнут лимит задач ({MAX_TASKS})")
            existing = {task["id"] for task in tasks}
            while True:
                task_id = secrets.token_hex(8)
                if task_id not in existing:
                    break
            task = {"id": task_id, "text": text, "done": False}
            tasks.append(task)
            return dict(task), self._save(tasks)

    def set_done(self, task_id: str, done: bool) -> tuple[dict, str]:
        with self._lock:
            tasks, _ = self._load()
            for task in tasks:
                if task["id"] == task_id:
                    task["done"] = done
                    return dict(task), self._save(tasks)
            raise ApiError(404, "Задача не найдена")

    def delete(self, task_id: str) -> str:
        with self._lock:
            tasks, _ = self._load()
            remaining = [task for task in tasks if task["id"] != task_id]
            if len(remaining) == len(tasks):
                raise ApiError(404, "Задача не найдена")
            return self._save(remaining)

    def _load(self) -> tuple[list, str]:
        try:
            raw = self.path.read_bytes()
        except FileNotFoundError:
            return [], digest(b"[]")
        except OSError as exc:
            raise ApiError(500, "Не удалось прочитать tasks.json") from exc
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApiError(500, "Файл tasks.json повреждён. Исправьте его "
                                "вручную или замените на [].") from exc
        if not isinstance(data, list):
            raise ApiError(500, "Файл tasks.json должен содержать список задач")
        tasks = []
        for item in data:
            if not isinstance(item, dict):
                raise ApiError(500, "Файл tasks.json содержит некорректную задачу")
            task_id = item.get("id")
            text = item.get("text")
            done = item.get("done")
            if (not isinstance(task_id, str)
                    or not re.fullmatch(r"[0-9a-f]{16}", task_id)):
                raise ApiError(500, "Файл tasks.json содержит некорректный id")
            if (not isinstance(text, str) or not text or len(text) > MAX_TEXT
                    or not isinstance(done, bool)):
                raise ApiError(500, "Файл tasks.json содержит некорректную задачу")
            tasks.append({"id": task_id, "text": text, "done": done})
        return tasks, digest(raw)

    def _save(self, tasks: list) -> str:
        payload = json.dumps(tasks, ensure_ascii=False, indent=2).encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(prefix="tasks.", suffix=".tmp", dir=str(ROOT))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return digest(payload)


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "CloudTask"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 30

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def handle_one_request(self) -> None:
        try:
            super().handle_one_request()
        except (BrokenPipeError, ConnectionResetError, TimeoutError,
                OSError):
            self.close_connection = True

    def _dispatch(self, method: str) -> None:
        self._body = b""
        self._body_ok = True
        try:
            self._read_body()
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                if method not in ("GET", "HEAD"):
                    raise ApiError(405, "Метод не разрешён", "GET, HEAD")
                return self._serve_index(head=method == "HEAD")
            if path == "/favicon.ico":
                return self._send_empty(204)
            if path == "/api/tasks":
                if method == "GET":
                    tasks, version = self.server.store.list()
                    return self._send_json(200, {"tasks": tasks, "version": version})
                if method == "POST":
                    payload = self._read_json()
                    task, version = self.server.store.create(clean_text(payload.get("text")))
                    return self._send_json(201, {"task": task, "version": version})
                raise ApiError(405, "Метод не разрешён", "GET, POST")
            match = TASK_PATH.fullmatch(path)
            if match:
                task_id = match.group(1)
                if method == "PATCH":
                    payload = self._read_json()
                    if "done" not in payload:
                        raise ApiError(400, "Нужно поле done (true или false)")
                    if not isinstance(payload["done"], bool):
                        raise ApiError(400, "Поле done должно быть true или false")
                    task, version = self.server.store.set_done(task_id, payload["done"])
                    return self._send_json(200, {"task": task, "version": version})
                if method == "DELETE":
                    version = self.server.store.delete(task_id)
                    return self._send_json(200, {"ok": True, "version": version})
                raise ApiError(405, "Метод не разрешён", "PATCH, DELETE")
            raise ApiError(404, "Не найдено")
        except ApiError as exc:
            if not self._body_ok:
                self.close_connection = True
            headers = {"Allow": exc.allow} if exc.allow else None
            self._send_json(exc.status, {"error": exc.message}, headers)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception:
            traceback.print_exc()
            try:
                self._send_json(500, {"error": "Внутренняя ошибка сервера"})
            except Exception:
                self.close_connection = True

    # ---- тело запроса -----------------------------------------------------

    def _read_body(self) -> None:
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return
        try:
            length = int(raw_length)
        except ValueError:
            self._body_ok = False
            self.close_connection = True
            raise ApiError(400, "Некорректный Content-Length")
        if length < 0 or length > MAX_BODY:
            self._body_ok = False
            self.close_connection = True
            raise ApiError(413, "Слишком большой запрос")
        if length:
            data = self.rfile.read(length)
            if len(data) != length:
                self._body_ok = False
                self.close_connection = True
                raise ApiError(400, "Запрос оборван")
            self._body = data

    def _read_json(self) -> dict:
        content_type = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if content_type != "application/json":
            raise ApiError(415, "Ожидается Content-Type: application/json")
        try:
            payload = json.loads(self._body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApiError(400, "Некорректный JSON") from exc
        if not isinstance(payload, dict):
            raise ApiError(400, "Ожидается JSON-объект")
        return payload

    # ---- ответы -----------------------------------------------------------

    def _send_bytes(self, status: int, body: bytes, content_type: str,
                    headers: dict | None = None, *, head: bool = False,
                    cache: str = "no-store") -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache)
            for key, value in SECURITY_HEADERS.items():
                self.send_header(key, value)
            if headers:
                for key, value in headers.items():
                    self.send_header(key, value)
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            if body and not head:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def _send_json(self, status: int, payload: dict,
                   headers: dict | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8", headers)

    def _send_empty(self, status: int) -> None:
        try:
            self.send_response(status)
            for key, value in SECURITY_HEADERS.items():
                self.send_header(key, value)
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def _serve_index(self, head: bool) -> None:
        try:
            body = INDEX_FILE.read_bytes()
        except OSError as exc:
            raise ApiError(500, "Файл index.html не найден") from exc
        self._send_bytes(200, body, "text/html; charset=utf-8",
                         {"Content-Security-Policy": HTML_CSP},
                         head=head, cache="no-cache")


class CloudTaskServer(ThreadingHTTPServer):
    daemon_threads = True
    # На Windows SO_REUSEADDR позволил бы второму процессу занять тот же порт.
    allow_reuse_address = (os.name != "nt")


# --------------------------------------------------------------------------
# Запуск
# --------------------------------------------------------------------------

def local_ipv4_addresses() -> list[str]:
    found: list[str] = []
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))
        found.append(probe.getsockname()[0])
    except OSError:
        pass
    finally:
        probe.close()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            found.append(info[4][0])
    except OSError:
        pass
    result = []
    for ip in found:
        if ip.startswith(("127.", "169.254.", "0.")):
            continue
        if ip not in result:
            result.append(ip)
    return result


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace", line_buffering=True)
        except (AttributeError, ValueError):
            pass

    parser = argparse.ArgumentParser(description="CloudTask — список задач")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT,
                        help=f"порт сервера (по умолчанию {DEFAULT_PORT})")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        print("Ошибка: порт должен быть в диапазоне 1..65535")
        return 2
    if not INDEX_FILE.is_file():
        print("Ошибка: рядом с server.py нет index.html")
        return 1

    try:
        httpd = CloudTaskServer(("0.0.0.0", args.port), Handler)
    except OSError as exc:
        print(f"Не удалось занять порт {args.port}: {exc}")
        print("Порт уже используется. Закройте другой экземпляр сервера")
        print(f"или запустите: python server.py --port {args.port + 1}")
        return 1

    httpd.store = TaskStore(DATA_FILE)
    print()
    print("CloudTask запущен.")
    print(f"  На этом компьютере:  http://localhost:{args.port}")
    for ip in local_ipv4_addresses():
        print(f"  В локальной сети:    http://{ip}:{args.port}")
    print(f"  Файл с задачами:     {DATA_FILE}")
    print()
    print("Остановка сервера: Ctrl+C или закрыть это окно.")
    print()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nОстановка CloudTask...")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
