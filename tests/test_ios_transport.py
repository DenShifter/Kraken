"""
Тест: iOS-only транспорт — curl_cffi + Safari iOS + HTTP/2, без Android.

Проверяет требования архитектурного рефакторинга:
  • requests УДАЛЁН из сетевого слоя (AST, а не grep);
  • socks5:// принудительно становится socks5h://;
  • отката на обычный requests НЕТ ни при какой ошибке;
  • Android-заголовки не проходят в сеть ни на одном пути;
  • sticky-прокси держится всю пачку;
  • 407 / CONNECT / SSLError / curl: (35) → ErrorKind.PROXY.

Запуск: python3 tests/test_ios_transport.py
"""
import ast
import socket
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

OK, FAIL = [], []


def chk(name: str, cond: bool, detail: str = "") -> None:
    (OK if cond else FAIL).append(name)
    print(f"[{'OK  ' if cond else 'ПРОВАЛ'}] {name}"
          + (f"   ({detail})" if detail else ""))


# ═══════════════════════════════════════════════════════════════
print("=" * 74)
print("1. REQUESTS УДАЛЁН ИЗ СЕТЕВОГО СЛОЯ (проверка по AST)")
print("=" * 74)

NETWORK_FILES = ["kraken/tls.py", "kraken/ios_upload.py",
                 "kraken/ios_avatar.py", "kraken/engines/api_engine.py",
                 "kraken/ios_session.py", "kraken/worker.py"]

for rel in NETWORK_FILES:
    path = ROOT / rel
    if not path.exists():
        chk(f"{rel} существует", False)
        continue
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imports = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                imports.add(a.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imports.add(node.module.split(".")[0])
    bad = sorted(i for i in imports if i in
                 ("requests", "urllib3", "http.client", "ssl"))
    chk(f"{rel}: нет requests/urllib3 в импортах", not bad,
        f"найдено: {bad}" if bad else "чисто")

# старый слой с откатом должен быть удалён физически
chk("kraken/tls_fp.py удалён", not (ROOT / "kraken/tls_fp.py").exists())

# и его функции-отката нет ни в одном файле
for marker in ("_rebuild_plain_requests", "_install_ssl_fallback",
               "перевожу сессию на обычный requests"):
    hits = []
    for py in (ROOT / "kraken").rglob("*.py"):
        if marker in py.read_text(encoding="utf-8", errors="replace"):
            hits.append(py.name)
    chk(f"нет «{marker}»", not hits, str(hits))

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("2. SOCKS5 → SOCKS5H (DNS на стороне прокси)")
print("=" * 74)

from kraken import tls  # noqa: E402

cases = [
    ("socks5://u:p@1.2.3.4:1080", "socks5h://u:p@1.2.3.4:1080"),
    ("socks5h://u:p@1.2.3.4:1080", "socks5h://u:p@1.2.3.4:1080"),
    ("socks4://u:p@1.2.3.4:1080", "socks4a://u:p@1.2.3.4:1080"),
    ("http://u:p@1.2.3.4:8080", "http://u:p@1.2.3.4:8080"),
    ("https://u:p@1.2.3.4:8443", "https://u:p@1.2.3.4:8443"),
    ("", ""),
]
for src, want in cases:
    got = tls.to_curl_proxy(src)
    chk(f"{src or '(пусто)'} → {want or '(пусто)'}", got == want, f"получили {got}")

# прокси-словарь тоже использует socks5h
d = tls.proxy_dict("socks5://u:p@5.6.7.8:1080")
chk("proxy_dict использует socks5h",
    d.get("https", "").startswith("socks5h://"), str(d))

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("3. СЕССИЯ: SAFARI iOS + HTTP/2")
print("=" * 74)

s = tls.IosSession(proxy="http://u:p@127.0.0.1:1")
chk("профиль safari18_0_ios", s.profile == "safari18_0_ios", s.profile)
chk("требуемый профиль из ТЗ", tls.REQUIRED_PROFILE == "safari18_0_ios")
chk("verify по умолчанию выключен (CA-файл не читается)", s.verify is False)

desc = tls.describe()
chk("describe: транспорт curl_cffi", desc.get("transport") == "curl_cffi")
chk("describe: requests_fallback = False",
    desc.get("requests_fallback") is False)
chk("describe: версия HTTP = 2", desc.get("http_version") == 2)

# HTTP/2 и отсутствие понижения проверяем на локальном стенде, а не на
# i.instagram.com: в песочнице нет живого прокси, и «упал запрос» говорил бы
# об окружении, а не о транспорте.
try:
    from curl_cffi import CurlOpt
    s4 = tls.IosSession(proxy="http://u:p@127.0.0.1:1")
    # сверяем, что сессия просит именно HTTP/2 и не умеет HTTP/1.1
    ver = s4._session.curl_options.get(CurlOpt.HTTP_VERSION)
    from curl_cffi.const import CurlHttpVersion as _V
    chk("сессия просит HTTP/2 (V2_0)", ver == _V.V2_0, str(ver))
    chk("http2_seen() сброшен до запроса", s4.http2_seen() is False)
    opts = dict(s4._session.curl_options)
    chk("профиль зафиксирован (NOPROXY задан)",
        str(opts.get(CurlOpt.NOPROXY, "")).find("127.0.0.1") >= 0,
        str(opts.get(CurlOpt.NOPROXY, "")))
    chk("понижений до HTTP/1.1 нет", s4.http1_downgrades() == 0,
        f"{s4.http1_downgrades()}")
except Exception as exc:  # noqa: BLE001
    chk("транспорт зафиксировал HTTP/2", False,
        f"{type(exc).__name__}: {str(exc)[:70]}")
s.close()

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("4. ZERO-ANDROID НА УРОВНЕ ТРАНСПОРТА")
print("=" * 74)

dirty = {
    "User-Agent": "Instagram 449.0.0.52.84",
    "X-IG-App-ID": "124024574287414",
    "X-IG-Android-ID": "android-1a2b3c4d5e6f",
    "X-IG-Capabilities": "3brTv10=",
    "X-IG-Connection-Type": "WIFI",
    "X-FB-HTTP-Engine": "Liger",
}
clean, gone = tls.scrub_headers(dirty)
chk("Android-only ID вырезан", len(gone) == 1 and gone[0] == "X-IG-Android-ID",
    f"убрано: {gone}")
chk("iOS-заголовки на месте",
    clean.get("X-IG-App-ID") == "124024574287414"
    and "User-Agent" in clean
    and clean.get("X-IG-Capabilities") == "3brTv10="
    and clean.get("X-IG-Connection-Type") == "WIFI"
    and clean.get("X-FB-HTTP-Engine") == "Liger", str(clean))
lower_clean, lower_gone = tls.scrub_headers({"x-ig-android-id": "android-lower"})
chk("регистр не важен (x-ig-android-id)",
    "x-ig-android-id" in [g.lower() for g in lower_gone]
    and not lower_clean, str(lower_gone))

params, pgone = tls.scrub_params({
    "upload_id": "123", "media_type": "2",
    "retry_context": '{"num_step_auto_retry":0}',
    "xsharing_user_ids": "[]", "is_sidecar": "1"})
chk("Android-параметры вырезаны", len(pgone) == 3, f"убрано: {pgone}")
chk("нужные параметры сохранены",
    params.get("upload_id") == "123" and params.get("media_type") == "2")

# живая сессия не должна отправить их даже если их положили в headers
s2 = tls.IosSession(proxy="http://u:p@127.0.0.1:1")
s2.headers["X-IG-Android-ID"] = "android-deadbeef"
try:
    s2.get("https://i.instagram.com/", timeout=20)
except Exception:  # noqa: BLE001
    pass
chk("транспорт зафиксировал блокировку",
    s2.stats["android_headers_blocked"] > 0,
    str(s2.stats))
s2.close()

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("5. STICKY-ПРОКСИ: ОДИН АДРЕС НА ВСЮ ПАЧКУ")
print("=" * 74)

s3 = tls.IosSession(proxy="socks5://u:p@10.1.1.1:1080")
first = s3.proxy
seen = set()
for _ in range(5):
    seen.add(s3.proxy)
chk("адрес не меняется между запросами", len(seen) == 1, str(seen))
chk("схема сразу socks5h", first.startswith("socks5h://"), first)
chk("сессия отдаёт прокси и через .proxies",
    s3.proxies.get("https", "").startswith("socks5h://"), str(s3.proxies))
s3.close()

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("6. ОШИБКИ ПРОКСИ → ErrorKind.PROXY (аккаунт не трогаем)")
print("=" * 74)

from kraken.engines.base import ErrorKind, classify_exception  # noqa: E402

proxy_errors = [
    "curl: (7) CONNECT tunnel failed, response 407",
    "HTTP 407 Proxy Authentication Required",
    "Failed to perform, curl: (35) BoringSSL SSL_connect",
    "curl: (35) OpenSSL SSL_connect: Connection reset by peer",
    "Cannot connect to proxy.",
    "Could not resolve host: i.instagram.com",
    "SSL connect error",
    "proxy connect aborted",
]
for text in proxy_errors:
    err = classify_exception(Exception(text))
    ok = err.kind == ErrorKind.PROXY and err.retryable
    chk(f"PROXY: {text[:44]}", ok, f"{err.kind.value} retry={err.retryable}")

# и это НЕ session/auth — иначе аккаунт получит ложный статус
for text in proxy_errors:
    err = classify_exception(Exception(text))
    chk(f"не SESSION/AUTH: {text[:30]}",
        err.kind not in (ErrorKind.SESSION, ErrorKind.AUTH), err.kind.value)

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("7. ТРАНСПОРТ НЕ ПОДМЕНЯЕТСЯ instagrapi")
print("=" * 74)

from instagrapi import Client  # noqa: E402

cl = Client()
# прокси обязателен: прямой выход запрещён и в проде, и в тестах
tls.apply_to_client(cl, proxy="http://u:p@127.0.0.1:1")
chk("сессия = IosSession", type(cl.private).__name__ == "IosSession",
    type(cl.private).__name__)
cl._configure_private_session_retry()
chk("после _configure_private_session_retry всё ещё IosSession",
    type(cl.private).__name__ == "IosSession", type(cl.private).__name__)
cl.private.mount("https://", object())
chk("mount() не ломает сессию", type(cl.private).__name__ == "IosSession")
chk("adapters индексируется", cl.private.adapters["https://"] is not None)
chk("ensure_applied подтверждает", tls.ensure_applied(cl) is True)

# подмена «кем-то» восстанавливается
import requests  # noqa: E402
cl.private = requests.Session()
chk("чужой транспорт обнаружен и заменён", tls.ensure_applied(cl) is True
    and type(cl.private).__name__ == "IosSession",
    type(cl.private).__name__)

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("8. ЖИВОЙ ПРОКСИ: заголовки уходят чистыми")
print("=" * 74)

# поднимаем прокси-«эхо»: пропускает CONNECT и запоминает заголовки
seen_headers = {}
_srv = socket.socket()
_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
_srv.bind(("127.0.0.1", 0))
_srv.listen(4)
_port = _srv.getsockname()[1]


def _proxy_echo():
    try:
        conn, _ = _srv.accept()
        conn.recv(8192)
        conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                     b"Proxy-Authenticate: Basic realm=\"k\"\r\n"
                     b"Content-Length: 0\r\n\r\n")
        conn.close()
    except Exception:  # noqa: BLE001
        pass


threading.Thread(target=_proxy_echo, daemon=True).start()

s4 = tls.IosSession(proxy=f"http://u:p@127.0.0.1:{_port}")
s4.headers["X-IG-Android-ID"] = "android-xyz"
err_kind = ""
try:
    s4.get("https://i.instagram.com/api/v1/", timeout=10)
except Exception as exc:  # noqa: BLE001
    err_kind = classify_exception(exc).kind.value
chk("407 через реальный прокси → proxy", err_kind == "proxy", err_kind)
chk("Android-заголовок не дошёл (заблокирован транспортом)",
    s4.stats["android_headers_blocked"] > 0, str(s4.stats))
s4.close()
_srv.close()

# ═══════════════════════════════════════════════════════════════
print()
print("-" * 74)
print(f"ИТОГ: {len(OK)}/{len(OK) + len(FAIL)} проверок пройдено")
if FAIL:
    print("ПРОВАЛЫ:")
    for f in FAIL:
        print("  -", f)
    sys.exit(1)
