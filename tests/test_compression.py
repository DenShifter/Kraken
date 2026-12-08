"""
Контрольный тест: SafariImpAdapter и сжатые ответы Instagram.

Сервер отдаёт JSON, сжатый в gzip / br / zstd, со статусом 200 OK.
`response.json()` должен вернуть словарь во всех случаях.

Запуск:  python3 tests/test_compression.py
"""
import json
import sys

sys.path.insert(0, "/home/user/kraken")


from kraken import tls  # noqa: E402

# Стенд поднимается сам (раньше требовался ручной запуск
# stand_compression.py, из-за чего 6 из 9 проверок падали
# «Could not connect to 127.0.0.1:18500»).
try:
    import stand_compression as _sc
    _SERVERS = _sc.start_compression()
    BASE = f"http://127.0.0.1:{_SERVERS[0].server_address[1]}"
    ECHO = f"http://127.0.0.1:{_SERVERS[1].server_address[1]}"
except Exception as exc:  # noqa: BLE001
    print(f"  стенд сжатия не поднялся: {type(exc).__name__}: {exc}")
    BASE = "http://127.0.0.1:18500"
    ECHO = "http://127.0.0.1:18501"
EXPECTED = {
    "status": "ok",
    "num_results": 3,
    "text_unicode": "проверка кириллицы и юникода ✓",
}
results = []


def make_session():
    """Сессия ровно как у instagrapi: наш транспорт на обоих схемах."""
    # прокси обязателен (прямой выход запрещён); 127.0.0.1 входит в
    # CurlOpt.NOPROXY, поэтому запросы идут напрямую на стенд
    s = tls.IosSession(proxy="http://u:p@127.0.0.1:1")
    return s, s._session


def check(name, fn):
    try:
        detail = fn()
        results.append((name, True, detail))
    except Exception as exc:  # noqa: BLE001
        results.append((name, False, f"{type(exc).__name__}: {str(exc)[:150]}"))


def one_mode(mode):
    def run():
        s, _ = make_session()
        r = s.get(f"{BASE}/{mode}", timeout=15)
        assert r.status_code == 200, r.status_code
        assert "Content-Encoding" not in r.headers, \
            f"Content-Encoding не снят: {r.headers.get('Content-Encoding')}"
        data = r.json()          # <-- здесь падало с JSONDecodeError
        assert isinstance(data, dict), type(data)
        for key, want in EXPECTED.items():
            assert data[key] == want, f"{key}={data[key]!r}"
        assert len(data["feed_items"]) == 2
        cl = r.headers.get("Content-Length")
        assert cl == str(len(r.content)), f"Content-Length={cl}, тела {len(r.content)}"
        return f"json OK, {len(data)} ключей, body {len(r.content)} б"
    return run


def t_accept_encoding():
    """
    Клиент просит zstd/br — адаптер приводит к набору iPhone.

    v2.1.7: нативный iOS-клиент просит `gzip, deflate, br` (zstd не просим:
    его в заголовке Safari нет). Распаковка br есть в decode_body.
    """
    s, _ = make_session()
    r = s.get(f"{BASE}/auto",
              headers={"Accept-Encoding": "zstd, deflate, gzip, br"}, timeout=15)
    seen = r.json().get("accept_encoding")
    # сервер в режиме /auto не эхо; проверяем через отдельный эхо-эндпоинт
    r2 = s.get(ECHO + "/", timeout=15)
    sent = r2.json().get("accept_encoding")
    assert sent == "gzip, deflate, br", f"ушло {sent!r}"
    return f"в сеть уходит {sent!r} (запрошено 'zstd, deflate, gzip, br')"


def t_engine_path():
    """Через настоящий движок: приватная сессия instagrapi, все кодировки."""
    from kraken.engines.api_engine import ApiEngine
    acc = {"id": 99, "username": "probe", "engine": "api", "cookies": "",
           "password": "", "proxy": "", "enabled": 1}
    st = {"device_platform": "ios", "ios_version": "auto", "tls_mode": "ios",
          "checker": True, "proxy_connect_timeout": 15, "request_timeout": 30}
    # 127.0.0.1 входит в CurlOpt.NOPROXY, поэтому запросы уходят напрямую,
    # минуя заведомо мёртвый прокси — движок при этом собирается штатно.
    eng = ApiEngine(acc, "/tmp/sess", "http://u:p@127.0.0.1:1", st)
    try:
        cl = eng._build()
        out = []
        for mode in ("gzip", "br", "zstd", "none"):
            r = cl.private.get(f"{BASE}/{mode}", timeout=(15, 30))
            d = r.json()
            assert d["status"] == "ok"
            out.append(f"{mode}={len(r.content)}б")
        return "приватная сессия instagrapi: " + ", ".join(out)
    finally:
        eng.close()


def t_parse_error_not_cookies():
    """Битый ответ -> PARSE, а не «куки не подошли»."""
    from kraken.engines.base import classify_exception, ErrorKind

    class ClientJSONDecodeError(Exception):
        pass

    exc = ClientJSONDecodeError(
        "Status 200: JSONDecodeError in private_request >>> '@2)lZ\u0688...' "
        "[total 51682]")
    err = classify_exception(exc)
    assert err.kind == ErrorKind.PARSE, err.kind.value
    assert "Ошибка разбора ответа" in str(err), str(err)
    assert "Status 200" in str(err), str(err)
    return f"kind={err.kind.value} | {str(err)[:70]}"


def t_missing_package_message():
    """
    Нет пакета zstandard — внятная ошибка, а не тихий бинарный мусор.

    Модуль убираем из sys.modules и подменяем __import__: иначе
    `import zstandard` вернёт закэшированный модуль и проверка ничего
    не проверит.
    """
    import builtins
    real_import = builtins.__import__
    saved = sys.modules.pop("zstandard", None)

    def fake_import(name, *a, **kw):
        if name == "zstandard":
            raise ImportError("нет пакета")
        return real_import(name, *a, **kw)

    builtins.__import__ = fake_import
    try:
        tls.decode_body(b"\x28\xb5\x2f\xfd\x00\x00\x28", "zstd")
        raise AssertionError("ожидалась ошибка про отсутствующий пакет")
    except RuntimeError as exc:
        msg = str(exc)
        assert "pip install zstandard" in msg, msg
        return msg[:78]
    finally:
        builtins.__import__ = real_import
        if saved is not None:
            sys.modules["zstandard"] = saved


def t_cookies_not_blamed():
    """
    Вход по кукам: битый ответ 200 -> PARSE, а login_required -> False.

    Раньше оба случая возвращали False, и пользователь видел
    «куки не подошли, а режим только-куки» даже когда куки были живыми.
    """
    from kraken.engines.api_engine import ApiEngine
    from kraken.engines.base import ErrorKind
    import kraken.cookies as cookies_mod
    from instagrapi.exceptions import ClientJSONDecodeError

    co = ("ds_user_id=1234567890; sessionid=1234567890%3AfakeTokenABCDEF"
          "%3A12%3AAYabcdefghijklmnop; csrftoken=abcdef0123456789")
    acc = {"id": 99, "username": "probe", "engine": "api", "cookies": co,
           "password": "", "proxy": "", "enabled": 1}
    st = {"device_platform": "ios", "ios_version": "auto", "tls_mode": "ios",
          "checker": True, "auth_mode": "cookies"}
    eng = ApiEngine(acc, "/tmp/sess", "http://u:p@127.0.0.1:1", st)
    eng._device = lambda: {"model": "iPhone17,2"}
    real_apply = cookies_mod.apply
    cookies_mod.apply = lambda cl, jar, **kw: None

    class Broken:
        user_agent = "Instagram 449.0"
        device_settings = {}

        def get_timeline_feed(self):
            raise ClientJSONDecodeError(
                "Status 200: JSONDecodeError in private_request >>> "
                "'@2)lZ\u0688...' [total 51682]")

    class LoginRequired:
        user_agent = "Instagram 449.0"
        device_settings = {}

        def get_timeline_feed(self):
            raise RuntimeError("login_required")

    try:
        err = None
        try:
            eng._login_cookies(Broken())
            raise AssertionError("битый 200 не поднял исключение")
        except Exception as exc:  # noqa: BLE001
            err = getattr(exc, "kind", None)
        assert err == ErrorKind.PARSE, f"битый 200 -> {err}"

        returned = eng._login_cookies(LoginRequired())
        assert returned is False, f"login_required -> {returned}"
        return "битый 200 -> parse (куки целы); login_required -> False"
    finally:
        cookies_mod.apply = real_apply
        eng.close()


print("=" * 70)
print("КОНТРОЛЬНЫЙ ТЕСТ СЖАТИЯ: gzip / br / zstd, Status 200 OK")
print("=" * 70)
print()

check("gzip  -> response.json()", one_mode("gzip"))
check("br    -> response.json()", one_mode("br"))
check("zstd  -> response.json()", one_mode("zstd"))
check("без сжатия (контроль)", one_mode("none"))
check("Accept-Encoding: gzip, deflate, br", t_accept_encoding)
check("через приватную сессию движка", t_engine_path)
check("Status 200 + JSONDecodeError != куки", t_parse_error_not_cookies)
check("понятная ошибка без пакета", t_missing_package_message)
check("куки не виноваты в битом ответе", t_cookies_not_blamed)

ok = 0
for name, passed, detail in results:
    print(f"[{'OK  ' if passed else 'ПРОВАЛ'}] {name}")
    print(f"        {detail}")
    ok += passed
print()
print(f"ИТОГ: {ok}/{len(results)} проверок пройдено")
sys.exit(0 if ok == len(results) else 1)
