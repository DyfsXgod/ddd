from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

import psycopg
from psycopg.rows import dict_row

ROOT = Path(__file__).resolve().parent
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

HTML_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; connect-src 'self'; "
    "img-src 'self' data:; base-uri 'none'; form-action 'self'; "
    "frame-ancestors 'none'"
)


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


# ------------------------------------------------------------------
# PostgreSQL
# ------------------------------------------------------------------

class TaskStore:
    def __init__(self, database_url: str):
        self.database_url = database_url
        self._create_table()

    def _connect(self):
        return psycopg.connect(
            self.database_url,
            row_factory=dict_row,
            connect_timeout=10
        )

    def _create_table(self):
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS tasks (
                    id VARCHAR(16) PRIMARY KEY,
                    text VARCHAR(200) NOT NULL,
                    done BOOLEAN NOT NULL DEFAULT FALSE,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

        print("PostgreSQL: таблица tasks готова.")

    def _get_tasks(self, conn):
        rows = conn.execute("""
            SELECT id, text, done
            FROM tasks
            ORDER BY created_at ASC, id ASC
        """).fetchall()

        return [
            {
                "id": row["id"],
                "text": row["text"],
                "done": row["done"]
            }
            for row in rows
        ]

    def _version(self, tasks):
        payload = json.dumps(
            tasks,
            ensure_ascii=False,
            indent=2
        ).encode("utf-8")

        return digest(payload)

    def list(self):
        with self._connect() as conn:
            tasks = self._get_tasks(conn)
            return tasks, self._version(tasks)

    def create(self, text: str):
        with self._connect() as conn:
            count = conn.execute(
                "SELECT COUNT(*) AS total FROM tasks"
            ).fetchone()["total"]

            if count >= MAX_TASKS:
                raise ApiError(409, f"Достигнут лимит задач ({MAX_TASKS})")

            task = {
                "id": os.urandom(8).hex(),
                "text": text,
                "done": False
            }

            conn.execute("""
                INSERT INTO tasks (id, text, done)
                VALUES (%s, %s, %s)
            """, (task["id"], task["text"], task["done"]))

            tasks = self._get_tasks(conn)
            return task, self._version(tasks)

    def set_done(self, task_id: str, done: bool):
        with self._connect() as conn:
            row = conn.execute("""
                UPDATE tasks
                SET done = %s
                WHERE id = %s
                RETURNING id, text, done
            """, (done, task_id)).fetchone()

            if row is None:
                raise ApiError(404, "Задача не найдена")

            task = dict(row)
            tasks = self._get_tasks(conn)

            return task, self._version(tasks)

    def delete(self, task_id: str):
        with self._connect() as conn:
            result = conn.execute("""
                DELETE FROM tasks
                WHERE id = %s
            """, (task_id,))

            if result.rowcount == 0:
                raise ApiError(404, "Задача не найдена")

            tasks = self._get_tasks(conn)
            return self._version(tasks)


# ------------------------------------------------------------------
# HTTP
# ------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "CloudTask"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 30

    def do_GET(self):
        self._dispatch("GET")

    def do_HEAD(self):
        self._dispatch("HEAD")

    def do_POST(self):
        self._dispatch("POST")

    def do_PATCH(self):
        self._dispatch("PATCH")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            self.close_connection = True

    def _dispatch(self, method):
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
                    return self._send_json(
                        200,
                        {"tasks": tasks, "version": version}
                    )

                if method == "POST":
                    payload = self._read_json()
                    task, version = self.server.store.create(
                        clean_text(payload.get("text"))
                    )
                    return self._send_json(
                        201,
                        {"task": task, "version": version}
                    )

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

                    task, version = self.server.store.set_done(
                        task_id,
                        payload["done"]
                    )

                    return self._send_json(
                        200,
                        {"task": task, "version": version}
                    )

                if method == "DELETE":
                    version = self.server.store.delete(task_id)

                    return self._send_json(
                        200,
                        {"ok": True, "version": version}
                    )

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

    # ---- Запросы ---------------------------------------------------

    def _read_body(self):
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

    def _read_json(self):
        content_type = (
            self.headers.get("Content-Type") or ""
        ).split(";")[0].strip().lower()

        if content_type != "application/json":
            raise ApiError(415, "Ожидается Content-Type: application/json")

        try:
            payload = json.loads(self._body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ApiError(400, "Некорректный JSON")

        if not isinstance(payload, dict):
            raise ApiError(400, "Ожидается JSON-объект")

        return payload

    # ---- Ответы ----------------------------------------------------

    def _send_bytes(
        self,
        status,
        body,
        content_type,
        headers=None,
        head=False,
        cache="no-store"
    ):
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

    def _send_json(self, status, payload, headers=None):
        body = json.dumps(
            payload,
            ensure_ascii=False
        ).encode("utf-8")

        self._send_bytes(
            status,
            body,
            "application/json; charset=utf-8",
            headers
        )

    def _send_empty(self, status):
        try:
            self.send_response(status)

            for key, value in SECURITY_HEADERS.items():
                self.send_header(key, value)

            self.end_headers()

        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def _serve_index(self, head):
        try:
            body = INDEX_FILE.read_bytes()
        except OSError:
            raise ApiError(500, "Файл index.html не найден")

        self._send_bytes(
            200,
            body,
            "text/html; charset=utf-8",
            {"Content-Security-Policy": HTML_CSP},
            head=head,
            cache="no-cache"
        )


class CloudTaskServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# ------------------------------------------------------------------
# Запуск
# ------------------------------------------------------------------

def main(argv=None):
    if not os.environ.get("DATABASE_URL"):
        print("Ошибка: не задана переменная DATABASE_URL")
        return 1

    port_default = int(os.environ.get("PORT", DEFAULT_PORT))

    parser = argparse.ArgumentParser(description="CloudTask")
    parser.add_argument("--port", type=int, default=port_default)
    args = parser.parse_args(argv)

    if not 1 <= args.port <= 65535:
        print("Ошибка: некорректный порт")
        return 2

    if not INDEX_FILE.is_file():
        print("Ошибка: рядом с server.py нет index.html")
        return 1

    try:
        store = TaskStore(os.environ["DATABASE_URL"])
        httpd = CloudTaskServer(("0.0.0.0", args.port), Handler)
        httpd.store = store

    except Exception:
        traceback.print_exc()
        print("Не удалось запустить CloudTask или подключиться к PostgreSQL.")
        return 1

    print()
    print("CloudTask запущен.")
    print(f"Порт: {args.port}")
    print("Хранилище: PostgreSQL")
    print("Таблица tasks готова.")
    print()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("Остановка CloudTask...")
    finally:
        httpd.server_close()

    return 0


if __name__ == "__main__":
    sys.exit(main())
