"""
Контрольный тест блока 2-3: изоляция прокси в 3 потока + стабильные uuids.

Проверяет:
  1. Три одновременных потока получают ТРИ РАЗНЫХ proxy_id.
  2. Ни один прокси не выдан двум аккаунтам одновременно.
  3. При пуле меньше потоков пишется предупреждение.
  4. uuids сохраняются в state.db и НЕ меняются при повторном входе.

Запуск: python3 tests/test_threads_proxy.py
"""
import json
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import logging
logging.basicConfig(level=logging.CRITICAL)

from kraken.proxies import ProxyLeaseRegistry  # noqa: E402

results = []


def check(name, fn):
    try:
        detail = fn()
        results.append((name, True, detail))
    except Exception as exc:  # noqa: BLE001
        results.append((name, False, f"{type(exc).__name__}: {str(exc)[:150]}"))


POOL = [
    {"id": 1, "dsn": "http://u:p@10.0.0.1:8080", "enabled": 1, "name": "P1"},
    {"id": 2, "dsn": "http://u:p@10.0.0.2:8080", "enabled": 1, "name": "P2"},
    {"id": 3, "dsn": "http://u:p@10.0.0.3:8080", "enabled": 1, "name": "P3"},
]


def t_three_threads_unique():
    """3 потока × 3 прокси — каждый получает свой, без пересечений."""
    reg = ProxyLeaseRegistry()
    got: dict[int, int] = {}
    lock = threading.Lock()
    barrier = threading.Barrier(3)
    errors = []

    def worker(acc_id: int):
        try:
            barrier.wait(timeout=5)          # стартуем одновременно
            p = reg.claim(acc_id, POOL, per_proxy=1)
            if p is None:
                errors.append(f"аккаунт {acc_id}: прокси не выдан")
                return
            with lock:
                got[acc_id] = int(p["id"])
            time.sleep(0.3)                  # держим прокси как при заливе
        finally:
            reg.release(acc_id)

    threads = [threading.Thread(target=worker, args=(a,))
               for a in (101, 102, 103)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)

    assert not errors, "; ".join(errors)
    assert len(got) == 3, f"выдано {len(got)} из 3"
    assert len(set(got.values())) == 3, f"ПЕРЕСЕЧЕНИЕ: {got}"
    names = {a: p for a, p in got.items()}
    return f"101→{names[101]}, 102→{names[102]}, 103→{names[103]} (все разные)"


def t_no_shared_proxy():
    """Пока аккаунт держит прокси, второй аккаунт его НЕ получает."""
    reg = ProxyLeaseRegistry()
    p1 = reg.claim(201, POOL[:1], per_proxy=1)     # пул из одного
    assert p1 is not None
    p2 = reg.claim(202, POOL[:1], per_proxy=1)
    assert p2 is None, f"второй аккаунт получил тот же прокси {p2}"
    reg.release(201)
    p3 = reg.claim(202, POOL[:1], per_proxy=1)
    assert p3 is not None, "после release прокси не отдался"
    reg.release(202)
    return "занятый прокси не выдаётся; после release — выдаётся"


def t_fewer_proxies_warns():
    """Прокси меньше, чем потоков — предупреждение в лог, делит по лимиту."""
    import io
    logger = logging.getLogger("igauto.proxies")  # имя из kraken/proxies.py
    buf = io.StringIO()
    h = logging.StreamHandler(buf)
    old_level = logger.level
    logger.addHandler(h)
    logger.setLevel(logging.WARNING)
    try:
        reg = ProxyLeaseRegistry()
        small = POOL[:2]
        a = reg.claim(301, small, per_proxy=1)
        b = reg.claim(302, small, per_proxy=1)
        c = reg.claim(303, small, per_proxy=1)
        assert a and b and c is None, "при per_proxy=1 третий не должен пройти"
        # с разрешённым делением — предупреждение
        d = reg.claim(303, small, per_proxy=2)
        assert d is not None, "per_proxy=2 должен позволить второй аккаунт"
        text = buf.getvalue()
        assert "делю" in text or "меньше" in text, f"нет предупреждения: {text}"
        reg.clear()
        return f"предупреждение записано: {text.strip().splitlines()[-1][:70]}"
    finally:
        logger.removeHandler(h)
        logger.setLevel(old_level)


def t_uuids_stable():
    """uuids сохраняются в БД и не меняются при повторных входах."""
    from kraken import device as dev
    from kraken.store import Store

    db = "/tmp/kraken_uuids_test.db"
    import os
    for suffix in ("", "-wal", "-shm"):
        try:
            os.unlink(db + suffix)
        except OSError:
            pass
    st = Store(db)
    aid = st.add_account("uniq_test", "uniq_test", password="x")
    acc = st.account(aid)
    assert acc.get("uuids") in (None, "", 0), f"поле uuids есть но не пусто: {acc.get('uuids')}"

    # первый вход — генерируем и сохраняем
    first, changed = dev.ensure("", ios=True)
    assert changed
    st.update_account(aid, uuids=dev.dump(first))

    # второй и третий вход — читаем из базы
    seen = []
    for _ in range(2):
        row = st.account(aid)
        again, ch2 = dev.ensure(row.get("uuids") or "", ios=True)
        seen.append(again)
        assert not ch2, "uuids перегенерировались"

    assert seen[0] == seen[1] == first, "uuids изменились между входами"
    # iOS: device_id не должен быть android-
    assert not dev.is_android_id(first["device_id"]), \
        f"android-идентификатор в iOS-профиле: {first['device_id']}"
    # формат UUID iOS — заглавные
    assert first["uuid"] == first["uuid"].upper(), "UUID не в формате iOS"
    st.conn.close()
    return (f"phone_id={first['phone_id'][:13]}… стабилен, "
            f"device_id не android-, 3 входа = одни uuids")


def t_uuids_partial_preserved():
    """Старая база: часть ключей потеряна — старые НЕ меняются."""
    from kraken import device as dev
    raw = json.dumps({"phone_id": "AAAA", "uuid": "BBBB"})
    got, changed = dev.ensure(raw, ios=True)
    assert changed, "недостающие ключи не добавились"
    assert got["phone_id"] == "AAAA" and got["uuid"] == "BBBB", \
        "старые значения перезаписаны — это уже новое устройство"
    assert "advertising_id" in got and "device_id" in got
    return "старые ключи сохранены, недостающие добавлены"



# Keep the standalone threading audit inert during pytest collection.
def main():
    print("=" * 70)
    print("ТЕСТ: изоляция прокси (3 потока) + стабильные uuids")
    print("=" * 70)
    check("3 потока × 3 прокси — без пересечений", t_three_threads_unique)
    check("занятый прокси не выдаётся второму", t_no_shared_proxy)
    check("прокси меньше потоков — предупреждение", t_fewer_proxies_warns)
    check("uuids стабильны в БД", t_uuids_stable)
    check("старые uuids не перезаписываются", t_uuids_partial_preserved)

    ok = 0
    for name, passed, detail in results:
        print(f"[{'OK  ' if passed else 'ПРОВАЛ'}] {name}")
        print(f"        {detail}")
        ok += passed
    print()
    print(f"ИТОГ: {ok}/{len(results)} проверок пройдено")
    sys.exit(0 if ok == len(results) else 1)


if __name__ == "__main__":
    main()
