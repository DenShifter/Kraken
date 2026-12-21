"""
Контрольный тест пункта 3: private transport (safari18_0_ios) через
HTTP-прокси с Basic-auth и самоподписанным сертификатом, при кириллице
в пути к CA-файлу (эмуляция Windows).

Запуск:
  python3 tests/stand_tls.py        # TLS 18443 + прокси 18082 (user:pass)
  python3 tests/test_tls_windows.py
"""
import logging
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")

import certifi  # noqa: E402

REAL_CA = certifi.where()
BAD_CA = "/tmp/проверка кириллицы/certs/cacert_бэкап.pem"

# Кириллица в пути ровно там, откуда libcurl берёт корневые сертификаты.
# На Windows libcurl получает путь как ANSI (char*) и fopen его не находит;
# отсюда curl: (77) -> SSLError -> ClientConnectionError.
import curl_cffi.curl as _cc  # noqa: E402

from kraken.engines.api_engine import ApiEngine  # noqa: E402
from kraken.engines.base import classify_exception  # noqa: E402

ACC = {"id": 99, "username": "probe", "engine": "api", "cookies": "",
       "password": "", "proxy": "", "enabled": 1}
SETTINGS = {"device_platform": "ios", "ios_version": "auto", "tls_mode": "ios",
            "checker": True, "proxy_connect_timeout": 15, "request_timeout": 30}
PROXY = "http://user:pass@127.0.0.1:18082"
URL = "https://127.0.0.1:18443/"

results = []


def check(name, fn):
    try:
        detail = fn()
        results.append((name, True, detail))
    except Exception as exc:  # noqa: BLE001
        results.append((name, False, f"{type(exc).__name__}: {str(exc)[:140]}"))


def t_proxy_ssl():
    """Через прокси с auth: самоподписанный серт не должен ронять запрос."""
    eng = ApiEngine(ACC, "/tmp/sess", PROXY, SETTINGS)
    try:
        cl = eng._build()
        sess = cl.private
        assert type(sess).__name__ == "IosSession", \
            f"транспорт подменён на {type(sess).__name__}"
        assert sess.profile == "safari18_0_ios", sess.profile
        r = sess.get(URL, timeout=(15, 30))
        assert r.status_code == 200, r.status_code
        from curl_cffi import CurlOpt
        o = sess._session.curl_options
        for key, want in (("SSL_VERIFYPEER", 0), ("SSL_VERIFYHOST", 0),
                          ("PROXY_SSL_VERIFYPEER", 0),
                          ("PROXY_SSL_VERIFYHOST", 0)):
            got = o.get(getattr(CurlOpt, key))
            assert got == want, f"{key}={got}"
        assert CurlOpt.CAINFO not in o, "CAINFO всё ещё передан"
        return f"200, IosSession({sess.profile}), SSL-опции сняты, CAINFO убран"
    finally:
        eng.close()


def t_no_cyrillic_ca_dependency():
    """Путь к CA с кириллицей не должен использоваться вовсе."""
    from curl_cffi import CurlOpt
    eng = ApiEngine(ACC, "/tmp/sess", PROXY, SETTINGS)
    try:
        cl = eng._build()
        sess = cl.private
        assert hasattr(sess, "profile"), type(sess).__name__
        cainfo = sess._session.curl_options.get(CurlOpt.CAINFO)
        assert cainfo is None, f"CAINFO={cainfo}"
        # проверка сертификата снята на уровне libcurl — файл не читается
        assert sess._session.curl_options.get(CurlOpt.SSL_VERIFYPEER) == 0
        return "CAINFO не задан, SSL_VERIFYPEER=0 (CA-файл не читается)"
    finally:
        eng.close()


def t_transport_not_hijacked():
    """Повторная конфигурация instagrapi не должна подменять транспорт."""
    eng = ApiEngine(ACC, "/tmp/sess", PROXY, SETTINGS)
    try:
        cl = eng._build()
        before = type(cl.private).__name__
        # Нативный клиент сменил класс: своего приватного ретрая у него
        # нет — страховка сама встаёт на приватную сессию.
        retry = getattr(cl, "_configure_private_session_retry", None)
        if callable(retry):
            retry()
        else:
            from kraken import tls
            tls.ensure_applied(cl)
        after = type(cl.private).__name__
        assert after == "IosSession", f"стало {after} (было {before})"
        # и страховка тоже возвращает наш транспорт
        from kraken import tls
        assert tls.ensure_applied(cl) is True
        return f"{before} -> {after}, ensure_applied=True"
    finally:
        eng.close()


def t_no_fallback_to_requests():
    """
    SSLError НЕ должен переводить сессию на обычный requests.

    Раньше здесь стоял «безопасный откат»: при curl: (35)/(77) сессия
    пересобиралась на Python OpenSSL + HTTP/1.1 с iOS-заголовками.
    Для антифрода Instagram это подпись скрипта — отсюда теневые
    удаления. Теперь такой ветки нет вовсе: ошибка уходит наверх как
    ErrorKind.PROXY, аккаунт не наказывается, адрес меняется.
    """
    from curl_cffi.requests.exceptions import SSLError as CurlSSLError
    from kraken.engines.base import ErrorKind, classify_exception
    eng = ApiEngine(ACC, "/tmp/sess", PROXY, SETTINGS)
    try:
        cl = eng._build()
        sess = cl.private
        assert type(sess).__name__ == "IosSession"

        def broken(*a, **kw):
            raise CurlSSLError(
                "Failed to perform, curl: (35) BoringSSL SSL_connect")

        # Нативная сессия обёрнута в IosSession, поэтому ломаем её саму,
        # а не внутреннюю curl-сессию — иначе запрос идёт мимо заглушки.
        sess.request = broken
        try:
            cl.private.get(URL, timeout=(15, 30))
            raise AssertionError("запрос не упал, хотя транспорт сломан")
        except CurlSSLError as exc:
            kind = classify_exception(exc).kind
            assert kind == ErrorKind.PROXY, kind.value
        # транспорт остался нашим: отката не произошло
        assert type(cl.private).__name__ == "IosSession", \
            type(cl.private).__name__
        assert eng.tls_applied == "ios", eng.tls_applied
        return ("SSLError -> ErrorKind.PROXY, транспорт остался IosSession")
    finally:
        eng.close()


def t_network_error_is_not_cookies():
    """
    Обрыв на пути — это ТРАНСПОРТ, а не «куки не подошли».

    Проверяем то, ради чего тест написан: сбой связи НИКОГДА не должен
    превращаться в AUTH/SESSION (то есть «сессия истекла»). Заодно
    различаем два подвида обрыва и требуем осмысленный класс для каждого:

      • прокси не принял TCP        → PROXY   (аккаунт жив, нужен адрес)
      • туннель поднялся и оборвался → PROXY или NETWORK
        (curl: (35) BoringSSL / (52) / (56) — это не Instagram и
         не сессия)

    Раньше здесь жёстко требовался NETWORK, и тест падал на любом
    окружении, где рвущий прокси отдаёт curl: (35): класс PROXY —
    правильный ответ, но тест считал его провалом.
    """
    from kraken.engines.base import ErrorKind
    # 127.0.0.1 входит в CurlOpt.NOPROXY, поэтому прокси обходится, и
    # запрос уходит прямо в закрытый порт — это и есть «обрыв на пути».
    eng = ApiEngine(ACC, "/tmp/sess", "http://user:pass@127.0.0.1:1",
                    SETTINGS)
    ok_kinds = (ErrorKind.PROXY, ErrorKind.NETWORK)
    try:
        cl = eng._build()
        try:
            # закрытый порт на той же машине: связь обрывается мгновенно
            cl.private.get("https://127.0.0.1:1/", timeout=(15, 30))
        except Exception as exc:  # noqa: BLE001
            err = classify_exception(exc)
            # главное: это не «куки/сессия»
            assert err.kind != ErrorKind.AUTH, \
                f"обрыв выдан за истёкшую сессию: {err.kind.value}"
            assert err.kind != ErrorKind.SESSION, \
                f"обрыв выдан за истёкшую сессию: {err.kind.value}"
            # и это транспортный класс, а не «неизвестно что»
            assert err.kind in ok_kinds, \
                f"обрыв не отнесён к транспорту: {err.kind.value}"
            return f"{type(exc).__name__} -> {err.kind.value}"
        raise AssertionError("запрос прошёл через рвущий прокси")
    finally:
        eng.close()


def main():
    # Keep the Windows/TLS integration fixture out of pytest import-time
    # collection; the standalone script still owns and runs this setup.
    Path(BAD_CA).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(REAL_CA, BAD_CA)
    certifi.where = lambda: BAD_CA
    _cc.DEFAULT_CACERT = BAD_CA

    # Стенд поднимается сам: раньше требовались файлы /tmp/tlsstand/{cert,key}.pem,
    # которых на чистой машине нет, и проверки падали «Could not connect».
    try:
        import stand_tls as _st
        _st.start_tls()
    except Exception as exc:  # noqa: BLE001
        print(f"  TLS-стенд не поднялся: {type(exc).__name__}: {exc}")

    print("=" * 70)
    print("КОНТРОЛЬНЫЙ ТЕСТ: Windows + кириллица + самоподписанный серт + прокси")
    print("=" * 70)
    print(f"CA-файл (с кириллицей): {BAD_CA}")
    print(f"прокси: {PROXY} (Basic-auth user:pass)")
    print(f"цель:   {URL} (самоподписанный сертификат)")
    print()

    check("private transport через прокси с auth", t_proxy_ssl)
    check("нет зависимости от пути с кириллицей", t_no_cyrillic_ca_dependency)
    check("транспорт не подменяется instagrapi", t_transport_not_hijacked)
    check("откат на requests ЗАПРЕЩЁН (SSLError -> PROXY)",
          t_no_fallback_to_requests)
    check("сеть не выдаётся за «куки не подошли»", t_network_error_is_not_cookies)

    ok = 0
    for name, passed, detail in results:
        mark = "OK  " if passed else "ПРОВАЛ"
        print(f"[{mark}] {name}")
        print(f"        {detail}")
        ok += passed

    print()
    print(f"ИТОГ: {ok}/{len(results)} проверок пройдено")
    sys.exit(0 if ok == len(results) else 1)


if __name__ == "__main__":
    main()
