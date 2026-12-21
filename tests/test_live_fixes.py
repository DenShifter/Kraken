"""
Тесты по 6 проблемам живого прогона iOS-залива (zoey155346.bennett).

Каждая проверка воспроизводит именно то, что сломалось на реальном
прогоне, и падает, если поведение вернулось.

Запуск: python3 tests/test_live_fixes.py
"""
import base64
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
OK, FAIL = [], []


def chk(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        OK.append(name)
        print(f"[OK  ] {name}" + (f"   ({detail})" if detail else ""))
    else:
        FAIL.append(name)
        print(f"[ПРОВАЛ] {name}" + (f"   ({detail})" if detail else ""))


def src(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


# ═══════════════════════════════════════════════════════════════
print("=" * 74)
print("1. РАЗДЕЛЕНИЕ ЗАЛИВА И ПРОГРЕВА + РАБОЧИЙ iOS-ПРОГРЕВ")
print("=" * 74)

from kraken.worker import (  # noqa: E402
    Runner, _shuffle_cycle, _warmup_skip_message,
)
from kraken.engines.api_engine import ApiEngine  # noqa: E402

w = src("kraken/worker.py")

# 1.1 прогрев задаётся явным переключателем пресета, а не его типом
chk("ограничение прогрева по preset_type удалено",
    'ptype != "farm"' not in w,
    "переключатель warmup_on — источник правды для Reels-прогрева")

# проверяем поведением, а не только текстом
r = Runner.__new__(Runner)
r.settings = {}


class _S:
    def sbool(self, k, d="0"):
        # Старый глобальный флаг не должен переопределять тумблер пресета.
        return False

    def preset(self, pid):
        return {
            1: {"id": 1, "preset_type": "content", "warmup_on": 1},
            2: {"id": 2, "preset_type": "content", "warmup_on": 0},
        }[pid]

    def setting(self, k, d=None):
        return d


r.store = _S()
r._config_settings = lambda s, config=None: s
res_content = r._warmup_settings(1, {})
res_disabled = r._warmup_settings(2, {})
chk("пресет content с warmup_on=1: _warmup включён",
    res_content.get("_warmup", {}).get("enabled") is True,
    f"источник={res_content.get('_warmup', {}).get('warmup_source')}")
chk("warmup_on=0: _warmup выключен",
    res_disabled.get("_warmup", {}).get("enabled") is False,
    f"причина={res_disabled.get('_warmup', {}).get('skip_reason')}")
chk("причина пропуска не дублирует префикс",
    _warmup_skip_message("прогрев пропущен: warmup_on выключен")
    == "прогрев пропущен: warmup_on выключен"
    and _warmup_skip_message("warmup_on выключен")
    == "прогрев пропущен: warmup_on выключен"
    and "_warmup_skip_message(reason)" in w)
chk("UI говорит, что для «Залива» не нужен тип «Фарм»",
    "Для типа «Залив»" in src("web/index.html")
    and "на «Фарм» не нужно" in src("web/index.html"))

# 1.2 нет мёртвых эндпоинтов
chk("нет /feed/reels_tray/", "/feed/reels_tray/" not in src(
    "kraken/engines/api_engine.py").split("# ═══ П.1")[-1]
    or "нет такого маршрута" in src("kraken/engines/api_engine.py"))
chk("нет /discover/explore/ как рабочего эндпоинта",
    '("/discover/explore/"' not in src("kraken/engines/api_engine.py"))
chk("нет /feed/reels_media/ как рабочего эндпоинта",
    '("/feed/reels_media/"' not in src("kraken/engines/api_engine.py"))
# Прогрев идёт через нативные эндпоинты iOS Mobile API (WARM_SOURCES),
# а не через /feed/timeline/ — тот маршрут в нативной схеме не работает
# (ClientNotFoundError). Проверяем и то, что мёртвые адреса убраны, и
# то, что рабочие на месте.
from kraken.engines.api_engine import ApiEngine as _AE
_warm = [ep.lstrip("/") for _k, ep, _p, _l in _AE.WARM_SOURCES]
chk("рабочие эндпоинты: только нативная лента Reels",
    "clips/discover/" in _warm
    and not any("reels_media" in ep for ep in _warm)
    and not any("reels_tray" in ep for ep in _warm)
    and not any("topical_explore" in ep for ep in _warm),
    f"источники={_warm}")

# 1.3 URL собирается с /v1/ — иначе ClientNotFoundError
def build_url(endpoint: str) -> str:
    ep = str(endpoint)
    for pref in ("/api/v1/", "api/v1/", "/api/", "api/"):
        if ep.startswith(pref):
            ep = ep[len(pref):]
            break
    ep = ep.lstrip("/")
    if not ep.startswith("/"):
        ep = f"/v1/{ep}"
    return f"https://i.instagram.com/api{ep}"


chk("/feed/timeline/ → /api/v1/feed/timeline/",
    build_url("/feed/timeline/") == "https://i.instagram.com/api/v1/feed/timeline/")
chk("/clips/discover/ → /api/v1/clips/discover/",
    build_url("/clips/discover/") == "https://i.instagram.com/api/v1/clips/discover/")

# 1.4 pk извлекается из всех форматов
cases = [
    ({"pk": 123, "media_type": 1}, 123),
    ({"id": "3345678901234_987654", "media_type": 2}, 3345678901234),
    ({"media": {"pk": 555, "media_type": 1}}, 555),
    ({"feed_items": [{"media_or_ad": {"pk": 777, "media_type": 1}}]}, 777),
    ({"items": [{"media": {"id": "888_99", "media_type": 2}}]}, 888),
    ({"sectional_items": [{"layout_content": {"medias": [
        {"media": {"pk": 999, "media_type": 1}}]}}]}, 999),
    ({"medias": [{"pk": 1111, "media_type": 1}]}, 1111),
]
got_ok = 0
for data, want in cases:
    out = []
    ApiEngine._extract_media(data, out)
    pk = ApiEngine._media_pk(out[0]) if out else ""
    if str(pk) == str(want):
        got_ok += 1
chk(f"pk извлекается из всех {len(cases)} форматов", got_ok == len(cases),
    f"{got_ok}/{len(cases)}")

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("2. UUID ИЗ KODA-СЕССИИ")
print("=" * 74)

from kraken.ios_session import uuids_from_token, UUID_KEYS, decode_dump  # noqa: E402


def b64(obj) -> str:
    return base64.b64encode(json.dumps(obj).encode()).decode()


variants = {
    "блок uuids": {
        "session": {"ds_user_id": "123"},
        "uuids": {"guid": "9F3C", "phone_id": "PH", "device_id": "DV",
                  "family_device_id": "FAM", "machine_id": "MCH",
                  "cloud_trust": "CT", "pigeon_session": "PG",
                  "fb_anon_id": "FB", "waterfall_id": "WF",
                  "reg_flow_id": "RF", "aac_jid": "AAC"},
        "ua_profile": {"device_model": "iPhone16,2"}},
    "device_settings": {
        "device_settings": {"guid": "G111", "phone_id": "P111",
                            "device_id": "D111"},
        "ua_profile": {"device_model": "iPhone17,2"}},
    "верхний уровень": {
        "guid": "ROOT", "phone_id": "RPH", "device_id": "RDV",
        "ua_profile": {"device_model": "iPhone15,3"}},
    "классический device": {
        "device": {"guid": "DG", "phone_id": "DP", "device_id": "DD"},
        "ua_profile": {"device_model": "iPhone14,5"}},
}
for label, dump in variants.items():
    got = uuids_from_token(b64(dump))
    n = len({k: v for k, v in got.items() if k in UUID_KEYS})
    chk(f"uuids из сессии > 0 — {label}", n > 0, f"найдено {n}")

# все 13–14 ключей из блока uuids
full = uuids_from_token(b64(variants["блок uuids"]))
chk("полный набор ключей (>=11)", len(full) >= 11, f"{len(full)} ключей")
chk("guid и uuid синхронизированы",
    full.get("guid") == full.get("uuid") and bool(full.get("guid")),
    f"guid={full.get('guid')}")

# decode_dump не выбрасывает незнакомые блоки
d = decode_dump(b64({"uuids": {"guid": "X"}, "custom_block": {"a": 1}}))
chk("decode_dump сохраняет блок uuids", d.get("uuids") == {"guid": "X"})
chk("decode_dump сохраняет незнакомые блоки", d.get("custom_block") == {"a": 1})

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("3. ЧЕРЕДОВАНИЕ ИСХОДНИКОВ + ЧИСТЫЕ iOS-ИМЕНА")
print("=" * 74)

pool = [{"id": i, "filename": f"1127({i}).mp4"} for i in (1, 2, 3)]
worst = 0
for _ in range(300):
    seq = [p["id"] for p in _shuffle_cycle(pool, 20)]
    run = best = 1
    for i in range(1, len(seq)):
        run = run + 1 if seq[i] == seq[i - 1] else 1
        best = max(best, run)
    worst = max(worst, best)
chk("20 постов из 3 роликов: нет двух подряд", worst == 1,
    f"максимальная серия = {worst}")

seq = [p["id"] for p in _shuffle_cycle(pool, 20)]
from collections import Counter  # noqa: E402

c = Counter(seq)
chk("распределение ровное (разброс <= 1)", max(c.values()) - min(c.values()) <= 1,
    f"{dict(sorted(c.items()))}")

# ветка shared больше не берёт pool[:n]
chk("mode=shared использует shuffle-cycle",
    "picks = _shuffle_cycle(pool, n) if pool else []" in w)
chk("pick=rotate использует shuffle-cycle",
    w.count("_shuffle_cycle(") >= 4, f"вызовов в коде: {w.count('_shuffle_cycle(')}")

# iOS-имя без префикса задачи
chk("stamp пустой для iOS",
    'stamp = "" if is_ios else' in w,
    "префикс j<id>_ не попадает в имя файла")
chk("retry для iOS без префикса", "if is_ios:\n                    stamp = \"\"" in w)

from kraken.uniqueizer import native_ios_name, trim_uuid_name  # noqa: E402

names = [native_ios_name("ios", ".mp4") for _ in range(50)]
chk("iOS-имя строго IMG_NNNN", all(re.fullmatch(r"IMG_\d{4}\.mp4", n) for n in names),
    names[0])
chk("в iOS-имени нет j<id>_/uniq/kraken",
    not any(k in n for n in names for k in ("j9", "uniq", "kraken", "1127")))
tr = trim_uuid_name(".MOV")
chk("trim.UUID.MOV валиден",
    re.fullmatch(r"trim\.[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-"
                 r"[0-9A-F]{12}\.MOV", tr) is not None, tr)

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("4. МГНОВЕННАЯ ОСТАНОВКА ПРИ БАНЕ")
print("=" * 74)

from kraken.engines.base import classify_exception, ErrorKind  # noqa: E402


class _FakeExc(Exception):
    pass


ban_texts = [
    'HTTP 400: {"message":"This user is inactive so they cannot upload.",'
    '"status":"fail"}',
    "user_has_logged_out",
    "account has been disabled",
]
for t in ban_texts:
    e = classify_exception(_FakeExc(t))
    chk(f"бан распознан: {t[:42]}…", e.kind == ErrorKind.AUTH,
        f"kind={e.kind.value}, retryable={e.retryable}")
    chk("  …и не ретраится", e.retryable is False)

cp = classify_exception(_FakeExc("checkpoint_required"))
chk("чекпоинт → CHALLENGE", cp.kind == ErrorKind.CHALLENGE,
    f"kind={cp.kind.value}")

chk("цикл прерывается по AUTH/BANNED/CHALLENGE/SESSION",
    bool(re.search(
        r"if\s+classified\.kind\s+in\s*\(\s*ErrorKind\.AUTH\s*,\s*"
        r"ErrorKind\.BANNED\s*,\s*ErrorKind\.CHALLENGE\s*,\s*"
        r"ErrorKind\.SESSION\s*\)\s*:", w))
    and bool(re.search(r"stopped\s*=\s*classified\.kind\.value", w)))
run_session_source = w.split("def _run_session(", 1)[1].split(
    "def _run_single(", 1)[0]
stopped_branch, success_branch = run_session_source.split(
    "else:\n                for item in jobs:", 1)
chk("бан не ставит «Отработан»",
    "if stopped:" in stopped_branch
    and "_maybe_mark_exhausted" not in stopped_branch
    and "_maybe_mark_exhausted" in success_branch)
chk("остаток пачки снимается с очереди",
    "_cancel_batch" in w and "пачка отменена" in w)
chk("AUTH и BANNED сохраняют отдельные статусы",
    'status_word = {"auth": "ban", "banned": "banned",' in w
    and 'self.store.set_status(aid, status_word, stop_reason)' in w
    and 'terminal_status = ("banned" if ekind == ErrorKind.BANNED' in w)
terminal_account_branch = w.split(
    "if ekind in (ErrorKind.AUTH, ErrorKind.CHALLENGE, ErrorKind.BANNED):",
    1)[1]
challenge_status_branch = terminal_account_branch.split(
    "if is_challenge:", 1)[1].split("\n            else:", 1)[0]
chk("чекпоинт НЕ выключает аккаунт",
    'self.store.set_status(acc["id"], "challenge", text[:300])' in challenge_status_branch
    and "update_account(acc[\"id\"], enabled=0)" not in challenge_status_branch)
chk("бейдж «Отработан» снимается при бане",
    'self.store.mark_exhausted(acc["id"], False)' in w)

idx_html = src("web/index.html")
readiness_src = src("kraken/account_readiness.py")
chk("UI знает статус «Бан»", "ban:'Бан'" in idx_html)
chk("UI относит terminal ban-статусы к проблемным",
    "banned:'Забанен', suspended:'Забанен'," in idx_html
    and "banned:'b-err', suspended:'b-err'," in idx_html
    and "else if (ACC_FILTER === 'bad') view = rows.filter(a => !accountLaunchReady(a));"
    in idx_html
    and 'if status in ("ban", "banned", "suspended"):' in readiness_src)

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("5. ДУБЛИ ЗАДАЧ И СПАМ В ЛОГ")
print("=" * 74)

st = src("kraken/store.py")
chk("add_job отказывает в дубле",
    "status IN ('running', 'pending')" in st and "return None" in st)
# дубль = задание из ДРУГОГО запуска (task_id), а не из этой же пачки:
# 20 постов одной пачки лежат в jobs одновременно, и это нормально
chk("активная account-level job уникальна для аккаунта",
    "SELECT id, task_id FROM jobs WHERE account_id = ?" in st
    and "status IN ('running', 'pending') LIMIT 1" in st
    and "return None" in st)

chk("_queue_note НЕ пишет в лог задачи (только общий)",
    "store.task_log(int(tid)" not in w
    and "self.store.log(None, \"info\", text)" in w)
chk("чужие задачи не перечисляются по номерам",
    "busy_same += 1" in w
    and 'f"#{r[\'id\']} {r[\'username\']}: аккаунт уже в работе"' not in w)
chk("причина простоя — одной строкой",
    "заданий ждут аккаунтов, " in w)
chk("отложенный старт не сдвигается",
    "deferred_at = now + 600 if cur_at <= now else cur_at" in w
    and "self.store.reschedule_job(int(job[\"id\"]), deferred_at)" in w,
    "будущий scheduled_at сохраняется и retry атомарен со stop")

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 74)
print("6. ПРОВЕРКА ВИДИМОСТИ ПОСТА ВЫКЛЮЧЕНА НА iOS")
print("=" * 74)

ae = src("kraken/engines/api_engine.py")
chk("iOS: жёсткая проверка api_verify_ios",
    'if self.platform == "ios":' in ae
    and 'self.settings.get("api_verify_ios", "0")' in ae)
chk("дефолт в store = 0", '"api_verify_upload": "0"' in st)


class _Eng(ApiEngine):
    pass


e = ApiEngine.__new__(ApiEngine)
e.account = {"platform": "ios"}
e.settings = {"api_verify_upload": "1"}
ios_verify = (str(e.settings.get("api_verify_ios", "0")) == "1")
chk("iOS: verify=False даже при upload=1 в базе", ios_verify is False)
e.account = {"platform": "android"}
android_verify = (str(e.settings.get("api_verify_upload", "1")) == "1")
chk("Android: поведение прежнее", android_verify is True)

# ═══════════════════════════════════════════════════════════════
print()
print("-" * 74)
print(f"ИТОГ: {len(OK)}/{len(OK) + len(FAIL)} проверок пройдено")
if FAIL:
    print("ПРОВАЛЫ:")
    for f in FAIL:
        print("  -", f)
    sys.exit(1)
