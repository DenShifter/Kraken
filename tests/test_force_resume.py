"""Тест: ручной запуск без ожидания + классификация curl: (7).

Проверяет:
  • отказ локального прокси (curl: (7) over proxy) → PROXY, не NETWORK;
  • паузы после сетевых ошибок снимаются, паузы Instagram — нет;
  • «Запустить сейчас» обнуляет отложенный старт и ставит force_now;
  • задание с force_now выбирается планировщиком первым.

Запуск: python3 tests/test_force_resume.py
"""
import sys, time
sys.path.insert(0, '/home/user/kraken')
from kraken.store import Store
from kraken.engines.base import classify_exception, ErrorKind

DB = "/tmp/kr_test_force_resume.db"
import os
if os.path.exists(DB): os.remove(DB)
st = Store(DB)

print("═" * 62)
print("1. Отказ локального прокси → классификация")
exc = Exception("Failed to perform, curl: (7) Failed to connect to "
                "i.instagram.com:443 over proxy 127.0.0.1 after 0 ms")
err = classify_exception(exc)
print(f"   {err.kind.value.upper():<8} retryable={err.retryable}")
assert err.kind == ErrorKind.PROXY, "должно быть PROXY"
print("   ✓ аккаунт НЕ наказывается (PROXY, не NETWORK)")

print("\n2. Аккаунт с паузой после сетевой ошибки")
aid = st.add_account("acc_net", "acc_net", "p")
st.update_account(aid, cooldown_until=time.time() + 180*60, status="cooldown",
                  status_detail="сеть/прокси: curl: (7) ... over proxy 127.0.0.1")
acc = st.account(aid)
print(f"   природа паузы: {st.cooldown_nature(acc)}")
assert st.cooldown_nature(acc) == "network"

print("\n3. Аккаунт с паузой от Instagram")
aid2 = st.add_account("acc_thr", "acc_thr", "p")
st.update_account(aid2, cooldown_until=time.time() + 180*60, status="cooldown",
                  status_detail="throttle: please wait a few minutes")
print(f"   природа паузы: {st.cooldown_nature(st.account(aid2))}")
assert st.cooldown_nature(st.account(aid2)) == "instagram"

print("\n4. Задача с отложенным стартом на 2 часа")
cr = st._one("SELECT id FROM creatives LIMIT 1")
if not cr:
    st._exec("INSERT INTO creatives (filename,path,file_hash,enabled,created_at) VALUES ('a.mp4','/tmp/a.mp4','h1',1,?)",(time.time(),))
    cr = st._one("SELECT id FROM creatives LIMIT 1")
tid = st.create_task(0, "e2e", total=1, schedule_mode="now")
st.update_task(tid, status="running")
jid = st.add_job(aid, cr['id'], time.time() + 7200, task_id=tid)
j = st.job(jid)
print(f"   задание #{jid}: старт через {int((j['scheduled_at']-time.time())/60)} мин")

print("\n5. Кнопка «Запустить сейчас» (логика force_resume без HTTP)")
st._exec("UPDATE jobs SET scheduled_at=?, force_now=1 WHERE id=? AND status='pending'",
         (time.time(), jid))
res = st.reset_cooldowns([aid, aid2], reason="кнопка «запустить сейчас»")
print(f"   снято: {res['cleared']} · оставлено: {res['kept']}")
assert "acc_net" in res["cleared"] and "acc_thr" in res["kept"]

j = st.job(jid); a = st.account(aid); a2 = st.account(aid2)
now = time.time()
print(f"   старт задания : {'сейчас ✓' if j['scheduled_at'] <= now+2 else 'позже ✗'}")
print(f"   force_now     : {j['force_now']}")
print(f"   acc_net пауза : {'снята ✓' if (a['cooldown_until'] or 0) <= now else 'есть ✗'}")
print(f"   acc_thr пауза : {'оставлена ✓' if (a2['cooldown_until'] or 0) > now else 'снята ✗'}")
assert j['scheduled_at'] <= now+2 and j['force_now'] == 1
assert (a['cooldown_until'] or 0) <= now
assert (a2['cooldown_until'] or 0) > now

print("\n6. Задание реально выбирается планировщиком")
nxt = st.next_job()
print(f"   next_job → #{nxt['id']} (force_now={nxt.get('force_now')})")
assert nxt and nxt['id'] == jid

print("\n" + "═" * 62)
print("  ВСЁ ПРОШЛО")
print("═" * 62)
