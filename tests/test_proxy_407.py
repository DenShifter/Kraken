"""
Тест: классификация ошибки прокси HTTP 407.

Проверяет, что отказ ПРОКСИ (407 Proxy Authentication Required,
CONNECT tunnel failed) не превращается в ошибку аккаунта Instagram:
не ставит «Сессия истекла», не трогает куки, переключает адрес.

Запуск: python3 tests/test_proxy_407.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
OK, FAIL = [], []


def chk(name: str, cond: bool, detail: str = "") -> None:
    (OK if cond else FAIL).append(name)
    print(f"[{'OK  ' if cond else 'ПРОВАЛ'}] {name}"
          + (f"   ({detail})" if detail else ""))


def src(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


from kraken.engines.base import ErrorKind, classify_exception  # noqa: E402

# ═══════════════════════════════════════════════════════════════
print("=" * 74)
print("1. 407 РАСПОЗНАЁТСЯ КАК ОШИБКА ПРОКСИ")
print("=" * 74)

chk("ErrorKind.PROXY существует", hasattr(ErrorKind, "PROXY"),
    f"value={ErrorKind.PROXY.value}")

proxy_texts = [
    "curl: (7) CONNECT tunnel failed, response 407",
    "curl: (56) CONNECT tunnel failed, response 407",
    "HTTP 407 Proxy Authentication Required",
    "407 Proxy Authentication Required",
    "CONNECT tunnel failed, response 407",
    "ProxyError: CONNECT tunnel failed, response 407",
    "proxy connect aborted",
    "Cannot connect to proxy.",
    "Failed to connect to proxy",
]
for t in proxy_texts:
    e = classify_exception(Exception(t))
    ok = e.kind == ErrorKind.PROXY
    chk(f"proxy: {t[:44]}", ok, f"→ {e.kind.value}")

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("2. 407 НЕ СТАНОВИТСЯ AUTH/SESSION И РЕТРАИТСЯ")
print("=" * 74)

for t in proxy_texts:
    e = classify_exception(Exception(t))
    ok = (e.kind not in (ErrorKind.AUTH, ErrorKind.SESSION)
          and e.retryable is True)
    chk(f"не AUTH/SESSION + ретрай: {t[:36]}", ok,
        f"kind={e.kind.value}, retryable={e.retryable}")

# короткий статус говорит про прокси, а не про сессию
e407 = classify_exception(Exception(proxy_texts[0]))
chk("короткий статус про прокси", "прокси" in e407.short.lower(),
    e407.short)
chk("в тексте сказано, что сессия цела",
    "сессия цела" in str(e407).lower() or "не виноват" in str(e407).lower())

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("3. НАСТОЯЩИЕ ОШИБКИ АККАУНТА НЕ ЗАДЕТЫ")
print("=" * 74)

from instagrapi import exceptions as ie  # noqa: E402

real = [
    (ie.BadPassword("bad"), ErrorKind.AUTH, "BadPassword"),
    (ie.TwoFactorRequired("2fa"), ErrorKind.AUTH, "TwoFactorRequired"),
    (ie.ChallengeRequired("ch"), ErrorKind.CHALLENGE, "ChallengeRequired"),
    (ie.LoginRequired("lg"), ErrorKind.SESSION, "LoginRequired"),
    (ie.ProxyAddressIsBlocked("px"), ErrorKind.NETWORK,
     "ProxyAddressIsBlocked"),
]
for ex, want, label in real:
    e = classify_exception(ex)
    chk(f"{label} → {want.value}", e.kind == want, f"получили {e.kind.value}")

# текст бана и чекпоинта по-прежнему разбирается верно
for t, want, label in (
        ("This user is inactive so they cannot upload.", ErrorKind.AUTH,
         "бан по тексту"),
        ("checkpoint_required", ErrorKind.CHALLENGE, "чекпоинт по тексту"),
        ("user_has_logged_out", ErrorKind.AUTH, "разлогин по тексту")):
    e = classify_exception(Exception(t))
    chk(f"{label} → {want.value}", e.kind == want, f"получили {e.kind.value}")

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("4. iOS-АВТОРИЗАЦИЯ: 407 ≠ «СЕССИЯ ИСТЕКЛА»")
print("=" * 74)

ae = src("kraken/engines/api_engine.py")
login_source = ae.split("def login(self) -> bool:", 1)[1].split(
    "    @staticmethod", 1)[0]
classifier_source = ae.split("def _validated_current_user", 1)[1].split(
    "def _set_current_user", 1)[0]

chk("Native login delegates errors to the shared classifier",
    "_validated_current_user(cl)" in login_source
    and "raise classify_exception(exc) from exc" in classifier_source)
proxy_login = classify_exception(Exception(
    "curl: (7) CONNECT tunnel failed, response 407"))
chk("Native login keeps 407 as PROXY, not an expired session",
    proxy_login.kind == ErrorKind.PROXY and proxy_login.retryable,
    f"kind={proxy_login.kind.value}, retryable={proxy_login.retryable}")
checkpoint_login = classify_exception(Exception("checkpoint_required"))
chk("Native login keeps checkpoint as CHALLENGE",
    checkpoint_login.kind == ErrorKind.CHALLENGE,
    f"kind={checkpoint_login.kind.value}")
chk("compatibility _login_ios delegates to native login",
    "def _login_ios(self, mode: str) -> bool:" in ae
    and "return self.login()" in ae.split(
        "def _login_ios(self, mode: str) -> bool:", 1)[1].split(
        "def _force_app_id", 1)[0])

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("5. ВОРКЕР: ПЕРЕКЛЮЧЕНИЕ НА СЛЕДУЮЩИЙ ПРОКСИ")
print("=" * 74)

w = src("kraken/worker.py")

chk("_switch_proxy существует", "def _switch_proxy(" in w)
chk("исключает текущий адрес",
    "int(p.get(\"id\") or 0) != cur_id" in w)
chk("не берёт занятые другими потоками",
    "busy_proxy_ids()" in w)
chk("сохраняет новый proxy_id в базе",
    "update_account(acc[\"id\"], proxy_id=int(new[\"id\"]))" in w)
chk("отпускает прежний лизинг", "proxies.LEASES.release(int(acc[\"id\"]))" in w)
chk("пишет причину, если менять не на что",
    "в пуле нет другого адреса" in w)

chk("_handle_error обрабатывает PROXY", "if ekind == ErrorKind.PROXY:" in w)
chk("407 не ставит статус error",
    'self.store.set_status(acc["id"], "ok",\n                                  f"прокси 407' in w)
chk("407 возвращает задание в очередь без обхода stop-guard",
    "retry_at = time.time() if switched else time.time() + 120" in w
    and "self.store.reschedule_job(int(job[\"id\"]), retry_at)" in w)
chk("_report_login_failure: 407 не наказывает аккаунт",
    "if ekind == ErrorKind.PROXY:" in w.split("def _report_login_failure")[1][:1500])

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("6. ЧЕКЕР И API НЕ ВИНЯТ АККАУНТ")
print("=" * 74)

ck = src("kraken/checker.py")
chk("чекер: PROXY → network",
    "ErrorKind.NETWORK, ErrorKind.PROXY" in ck)
chk("чекер: причина про 407 в detail", "407" in ck and "прокси" in ck)

ap = src("kraken/api.py")
chk("api: отдельная ветка PROXY",
    "if kind == ErrorKind.PROXY:" in ap)
chk("api: cookies_valid не меняется",
    ap.split("if kind == ErrorKind.PROXY:")[1][:600].find(
        '"cookies_valid": None') > 0)
chk("api: статус перевхода только для SESSION",
    "if kind == ErrorKind.PROXY:" in ap
    and "if kind == ErrorKind.SESSION:" in ap
    and ap.index("if kind == ErrorKind.PROXY:")
        < ap.index("if kind == ErrorKind.SESSION:")
    and 'status_label": "Требуется перевход"' in ap.split(
        "if kind == ErrorKind.SESSION:", 1)[1].split(
        "if kind == ErrorKind.UNKNOWN", 1)[0])

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("6b. ПРОВЕРКА ПРОКСИ: 407 — ЭТО НЕ «АДРЕС УМЕР»")
print("=" * 74)

pr = src("kraken/proxies.py")
chk("proxies.check помечает 407 флагом auth_required",
    '"auth_required": True' in pr)
chk("proxies.check объясняет причину по-человечески",
    "требует авторизации (407)" in pr)


# живой 407: локальный прокси, который отказывает в авторизации
import socket  # noqa: E402
import threading  # noqa: E402
import time as _time  # noqa: E402

_srv = socket.socket()
_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
_srv.bind(("127.0.0.1", 0))
_srv.listen(4)
_port = _srv.getsockname()[1]


def _serve407():
    while True:
        try:
            c, _ = _srv.accept()
        except OSError:
            return
        try:
            c.recv(4096)
            c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                      b"Proxy-Authenticate: Basic realm=\"p\"\r\n"
                      b"Content-Length: 0\r\n\r\n")
        except Exception:  # noqa: BLE001
            pass
        finally:
            c.close()


threading.Thread(target=_serve407, daemon=True).start()
_time.sleep(0.2)

from kraken.proxies import check as _pcheck  # noqa: E402

_res = _pcheck(f"http://u:p@127.0.0.1:{_port}", timeout=6)
chk("живой 407 → ok=False", _res["ok"] is False)
chk("живой 407 → auth_required=True", _res.get("auth_required") is True,
    f"error={_res.get('error','')[:60]}")
chk("в причине видно «407»", "407" in _res.get("error", ""))
_srv.close()

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("7. ФУНКЦИОНАЛЬНО: _switch_proxy РЕАЛЬНО МЕНЯЕТ АДРЕС")
print("=" * 74)


from kraken.worker import Runner as _Worker  # noqa: E402


class FakeStore:
    """Заглушка базы: запоминает, что пытались записать."""

    def __init__(self):
        self.updates, self.logs, self.steps = [], [], []

    def update_account(self, acc_id, **kw):
        self.updates.append((acc_id, kw))

    def log(self, acc_id, level, text):
        self.logs.append((acc_id, level, text))

    def step(self, acc_id, text, **kw):
        self.steps.append((acc_id, text, kw))

    def sbool(self, key, default="0"):
        return False


class FakeWorker:
    """Носитель метода: настоящий _switch_proxy из worker.py."""

    _switch_proxy = _Worker._switch_proxy

    def __init__(self, pool, store):
        self._pool, self.store = pool, store

    def _lease_pool(self, acc, config=None):
        del acc, config
        return self._pool


POOL = [{"id": 1, "dsn": "http://u:p@10.0.0.1:8000", "name": "dead"},
        {"id": 2, "dsn": "http://u:p@10.0.0.2:8000", "name": "alive"},
        {"id": 3, "dsn": "http://u:p@10.0.0.3:8000", "name": "backup"}]

st = FakeStore()
acc = {"id": 77, "name": "acct", "username": "acct", "proxy_id": 1,
       "proxy_dsn": "http://u:p@10.0.0.1:8000", "proxy_name": "dead"}
worker = FakeWorker(list(POOL), st)
res = worker._switch_proxy(acc, "HTTP 407")

chk("возвращён новый прокси", res is not None and res.get("id") in (2, 3),
    f"id={res.get('id') if res else None}")
chk("новый адрес НЕ равен мёртвому",
    acc["proxy_dsn"] != "http://u:p@10.0.0.1:8000", acc["proxy_dsn"])
chk("proxy_id сменился в памяти", int(acc["proxy_id"]) in (2, 3),
    f"proxy_id={acc['proxy_id']}")
chk("proxy_id записан в базу",
    any(u[1].get("proxy_id") in (2, 3) for u in st.updates), str(st.updates))
chk("причина записана в лог аккаунта",
    any("не пустил" in l[2] and "переключаюсь" in l[2] for l in st.logs),
    str(st.logs[0][2])[:70] if st.logs else "логов нет")

# единственный адрес в пуле: переключать не на что
st2 = FakeStore()
acc2 = {"id": 78, "name": "acct2", "username": "acct2", "proxy_id": 1,
        "proxy_dsn": "http://u:p@10.0.0.1:8000", "proxy_name": "dead"}
worker2 = FakeWorker([POOL[0]], st2)
res2 = worker2._switch_proxy(acc2, "HTTP 407")

chk("один адрес в пуле → None", res2 is None)
chk("аккаунт не переключён на самого себя", int(acc2["proxy_id"]) == 1)
chk("в базу ничего не записано", st2.updates == [], str(st2.updates))
chk("причина сказана прямо, а не молча",
    any("нет другого адреса" in s[1] for s in st2.steps))

# ═══════════════════════════════════════════════════════════════
print()
print("-" * 74)
print(f"ИТОГ: {len(OK)}/{len(OK) + len(FAIL)} проверок пройдено")
if FAIL:
    print("ПРОВАЛЫ:")
    for f in FAIL:
        print("  -", f)
    sys.exit(1)
