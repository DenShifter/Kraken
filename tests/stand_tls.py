"""Стенд для tests/test_tls_windows.py: TLS на 18443 + HTTP-прокси с auth на 18082.

Сертификат генерируется на месте: раньше тест зависел от файлов
/tmp/tlsstand/{cert,key}.pem, которых на чистой машине нет.
"""
import base64, http.server, socket, ssl, tempfile, threading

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

def _self_signed():
    """Пишет самоподписанный сертификат и ключ во временные файлы."""
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        import datetime
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        cert = (x509.CertificateBuilder()
                .subject_name(name).issuer_name(name)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(datetime.datetime.utcnow() - datetime.timedelta(days=1))
                .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))
                .add_extension(x509.SubjectAlternativeName(
                    [x509.DNSName("localhost")]), critical=False)
                .sign(key, hashes.SHA256()))
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".pem")
        tmp.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()))
        tmp.write(cert.public_bytes(serialization.Encoding.PEM))
        tmp.close()
        return tmp.name
    except Exception as exc:  # noqa: BLE001
        raise SystemExit(f"не удалось создать сертификат: {exc}")


def start_tls(port=18443, proxy_port=18082):
    """TLS-сервер + CONNECT-прокси с Basic-auth; возвращает серверы."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(_self_signed())
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), TlsHandler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    px = http.server.ThreadingHTTPServer(("127.0.0.1", proxy_port), ProxyHandler)
    threading.Thread(target=px.serve_forever, daemon=True).start()
    return [srv, px]


if __name__ == "__main__":
    start_tls()
    print("стенд: TLS 18443 + прокси 18082 (user:pass)", flush=True)
    threading.Event().wait()
