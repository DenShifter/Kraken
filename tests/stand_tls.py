"""Стенд для tests/test_tls_windows.py: TLS на 18443 + HTTP-прокси с auth на 18082."""
import base64, http.server, socket, ssl, threading

class TlsHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"status":"ok","via":"tls"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

class ProxyHandler(http.server.BaseHTTPRequestHandler):
    """CONNECT-прокси с Basic-auth — как платный резидентский прокси."""
    def do_CONNECT(self):
        want = "Basic " + base64.b64encode(b"user:pass").decode()
        if self.headers.get("Proxy-Authorization", "") != want:
            self.send_response(407)
            self.send_header("Proxy-Authenticate", 'Basic realm="p"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        host, _, port = self.path.partition(":")
        try:
            up = socket.create_connection((host, int(port or 443)), timeout=10)
        except Exception:
            self.send_response(502); self.send_header("Content-Length","0"); self.end_headers(); return
        self.send_response(200, "Connection Established")
        self.end_headers()
        def pipe(a, b):
            try:
                while True:
                    d = a.recv(65536)
                    if not d: break
                    b.sendall(d)
            except Exception:
                pass
            finally:
                try: b.close()
                except Exception: pass
        threading.Thread(target=pipe, args=(self.connection, up), daemon=True).start()
        pipe(up, self.connection)
    def log_message(self, *a): pass

if __name__ == "__main__":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/tmp/tlsstand/cert.pem", "/tmp/tlsstand/key.pem")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 18443), TlsHandler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    px = http.server.ThreadingHTTPServer(("127.0.0.1", 18082), ProxyHandler)
    threading.Thread(target=px.serve_forever, daemon=True).start()
    print("стенд: TLS 18443 + прокси 18082 (user:pass)", flush=True)
    threading.Event().wait()
