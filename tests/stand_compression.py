"""Стенд для тестов сжатия и TLS: сервер с gzip/br/zstd/none + эхо.

Без него 6 из 9 проверок test_compression падают с «Could not connect to
127.0.0.1:18500». Сейчас поднимает оба порта сам — запускать вручную
больше не нужно.

    python3 tests/stand_compression.py          # оба порта
    python3 tests/stand_compression.py 18500    # только сжатие
"""
import gzip, json, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAYLOAD = {
    "status": "ok", "num_results": 3,
    "text_unicode": "проверка кириллицы и юникода ✓",
    "feed_items": [{"pk": "1", "caption": "первый"}, {"pk": "2", "caption": "второй"}],
}

def encode(mode):
    raw = json.dumps(PAYLOAD, ensure_ascii=False).encode()
    if mode == "gzip":
        return gzip.compress(raw), "gzip"
    if mode == "br":
        try:
            import brotli
            return brotli.compress(raw), "br"
        except ImportError:
            return raw, None
    if mode == "zstd":
        try:
            import zstandard
            return zstandard.ZstdCompressor().compress(raw), "zstd"
        except ImportError:
            return raw, None
    return raw, None

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        mode = self.path.strip("/") or "none"
        body, enc = encode(mode)
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        if enc:
            self.send_header("Content-Encoding", enc)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

class Echo(BaseHTTPRequestHandler):
    """Эхо Accept-Encoding: проверяет, что адаптер просит только gzip, deflate."""
    def do_GET(self):
        body = json.dumps({"accept_encoding": self.headers.get("Accept-Encoding", "")}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

def start_compression(port=18500, echo_port=18501):
    """Поднимает стенды сжатия; возвращает список серверов."""
    servers = []
    for port, handler in ((port, H), (echo_port, Echo)):
        srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
    return servers


def start_all():
    """Оба стенда сжатия и TLS+прокси (для ручного запуска)."""
    from stand_tls import start_tls
    servers = start_compression() + start_tls()
    print("стенд: 18500 (gzip/br/zstd/none) + 18501 (эхо) + "
          "18443 (TLS) + 18082 (прокси)", flush=True)
    return servers


if __name__ == "__main__":
    import sys
    argv = sys.argv[1:]
    if "18443" in argv:
        start_all()
    else:
        start_compression()
    threading.Event().wait()
