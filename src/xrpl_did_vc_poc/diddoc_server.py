import json
import tempfile
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


class DidDocServer:
    def __init__(self, host: str = "127.0.0.1", port: int = 8765, directory: Path | None = None):
        self.host = host
        self.port = port
        self._tempdir = tempfile.TemporaryDirectory() if directory is None else None
        self.directory = directory or Path(self._tempdir.name)
        self.httpd: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def write_json(self, relative_path: str, document: dict[str, Any]) -> Path:
        path = self.directory / relative_path.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(document, indent=2, ensure_ascii=False), encoding="utf-8")
        return path

    def start(self) -> "DidDocServer":
        handler = partial(SimpleHTTPRequestHandler, directory=str(self.directory))
        self.httpd = _ReusableThreadingHTTPServer((self.host, self.port), handler)
        self.port = int(self.httpd.server_address[1])
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    def stop(self) -> None:
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
        if self.thread:
            self.thread.join(timeout=5)
        if self._tempdir:
            self._tempdir.cleanup()

    def __enter__(self) -> "DidDocServer":
        return self.start()

    def __exit__(self, *_exc: object) -> None:
        self.stop()
