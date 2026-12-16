"""Тесты сборки подписи и тегов (регресс «подпись · 0 симв.»).

Проверяет: текст+{tags}, ТОЛЬКО теги, дописывание в конец,
вычищение сырого макроса при выключенных тегах и пустом пуле.

Запуск: python3 tests/test_caption_tags.py
"""
import sys; sys.path.insert(0,'/home/user/kraken')
from kraken.store import Store
from kraken.worker import Runner
from kraken import captions
import threading

st = Store('/tmp/cap.db')
r = Runner.__new__(Runner); r.store = st; r._tls = threading.local()
acc = {"id": 1, "username": "acc", "hashtags": ""}
S = dict(st.settings())

def build(preset, idx=1):
    text = (preset.get("caption") or "") if preset.get("caption_on") else ""
    body = captions.render(text, account="acc", index=idx, filename="f",
                           use_spintax=False)
    return r._apply_tags(body, acc, S, preset=preset)

cases = [
    ("текст + {tags}, пул из файла",
     {"caption_on": 1, "caption": "Смотри {tags}", "tags_on": 1,
      "tags_text": "#кот #пёс #дом #лес #сад #море"}),
    ("ТОЛЬКО теги (нет текста)",
     {"caption_on": 1, "caption": "", "tags_on": 1,
      "tags_text": "#кот #пёс #дом #лес #сад #море"}),
    ("текст без {tags}, теги дописываются",
     {"caption_on": 1, "caption": "Привет мир", "tags_on": 1,
      "tags_text": "#кот #пёс #дом"}),
    ("теги выключены, но {tags} в шаблоне",
     {"caption_on": 1, "caption": "Текст {tags} конец", "tags_on": 0}),
    ("пул пуст, но {tags} в шаблоне",
     {"caption_on": 1, "caption": "Текст {tags} конец", "tags_on": 1}),
]
print("═" * 66)
ok = fail = 0
for name, pr in cases:
    pr = dict(pr); pr["id"] = 0
    out = build(pr)
    raw = "{tags}" in out or "{tagset}" in out
    good = (not raw) and bool(out.strip())
    ok, fail = (ok + 1, fail) if good else (ok, fail + 1)
    print(f"  [{'OK  ' if good else 'ПРОВАЛ'}] {name}")
    print(f"        → {len(out):>3} симв. {out[:60]!r}")
print()
print(f"ИТОГ: {ok} OK, {fail} провалов")
raise SystemExit(1 if fail else 0)
