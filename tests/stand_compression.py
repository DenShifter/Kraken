"""Заглушка для tests/test_compression.py: сервер с gzip/br/zstd/none.
Без него 6 из 9 проверок падают с «Could not connect to 127.0.0.1:18500»."""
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

if __name__ == "__main__":
    for port, handler in ((18500, H), (18501, Echo)):
        srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    print("стенд: 18500 (gzip/br/zstd/none) + 18501 (эхо)", flush=True)
    threading.Event().wait()
