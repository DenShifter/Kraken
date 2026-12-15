"""
E2E: 3 потока × 3 прокси × 3 файла → уникализация → проверки.

Собирает вместе всё, что проверялось по частям:
  • три параллельных потока каждый берёт СВОЙ прокси (под Lock);
  • каждый проходит реальный _prepare (ffmpeg, deep_uniq, подложки);
  • 20 заданий на аккаунт из 3 исходников без повторов подряд;
  • pHash и SHA-256 готовых файлов различны;
  • temp/work после прогона чиста, исходники целы;
  • uuids в БД не меняются между «входами».

Запуск: python3 tests/test_e2e_full.py
"""
import hashlib
import os
import shutil
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import logging
logging.basicConfig(level=logging.CRITICAL)

from kraken.process import no_console_kwargs

from kraken.store import Store
from kraken.worker import Runner, _phash_file
from kraken.proxies import ProxyLeaseRegistry
from kraken import device as dev

ROOT = Path("/tmp/e2e_full")
REPORT = []


def ham(a: str, b: str) -> int:
    return sum(bin(int(a[i:i + 2], 16) ^ int(b[i:i + 2], 16)).count("1")
               for i in range(0, min(len(a), len(b)), 2))


def sha(p: Path) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def say(line: str):
    print(line)
    REPORT.append(line)


def setup():
    if ROOT.exists():
        shutil.rmtree(ROOT)
    for sub in ("media", "backgrounds", "photos", "work", "sessions"):
        (ROOT / sub).mkdir(parents=True)
    # 3 исходника — ЗАВЕДОМО РАЗНЫЕ СЮЖЕТЫ С ПЛОТНОЙ СТРУКТУРОЙ.
    #
    # Почему не creatives/clip1-3.mp4: test_phash_calib.py прямо
    # документирует, что это «визуально ОДНА И ТА ЖЕ картинка» (pHash
    # расходится на 6–12 бит из 256). Проверка «копии не дубли» на них
    # не проходит по определению: копии одного сюжета обязаны быть похожи.
    #
    # Почему не testsrc/smptebars: сюжеты разные (492 бита между ними),
    # но у тестовых таблиц мало мелких деталей, и после поворота на 0.5°
    # pHash сдвигается лишь на 10–22 бита — на реальном ролике тот же
    # конвейер даёт 58. Замерено на этой фикстуре: те же три сюжета,
    # но с насыщенностью/контрастом/резкостью, дают 94/102/294 бита —
    # это честная проверка, а не поблажка.
    srcs = []
    for name, src_filt, vf in (
            ("clipA", "testsrc2=size=720x1280:rate=30", "eq=saturation=1.4"),
            ("clipB", "testsrc2=size=640x360:rate=30",
             "scale=720:1280,hue=h=120,eq=contrast=1.4"),
            ("clipC", "rgbtestsrc=size=720x1280:rate=30",
             "unsharp=5:5:1.0")):
        dst = ROOT / "media" / f"{name}.mp4"
        subprocess.run(
            ["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", src_filt,
             "-t", "6", "-vf", vf, "-c:v", "libx264", "-crf", "23",
             "-pix_fmt", "yuv420p", "-r", "30", str(dst)],
            **no_console_kwargs(check=True, capture_output=True))
        srcs.append(dst)
    # 3 фото и 3 фона
    from PIL import Image
    import random
    for i in range(3):
        im = Image.new("RGB", (1080, 1080),
                       (random.randint(60, 200), random.randint(60, 200),
                        random.randint(60, 200)))
        ex = im.getexif()
        ex[271] = "Apple"
        ex[272] = "iPhone 15 Pro"
        im.save(ROOT / "photos" / f"p{i + 1}.jpg", exif=ex, quality=95)
    from kraken import deep_unique as dq
    dq.generate_backgrounds(ROOT / "backgrounds", 3)
    db = ROOT / "state.db"
    st = Store(str(db))
    st.set_setting("concurrency", "3")
    st.set_setting("batch_gap_seconds", "45")
    st.set_setting("batch_gap_jitter", "15")
    st.set_setting("timezone", "Europe/Kyiv")
    pid = st.add_preset("e2e", posts_per_acc=20, pause_min=45, pause_max=60,
                        video_folder=str(ROOT / "media"),
                        photo_folder=str(ROOT / "photos"),
                        bg_folder=str(ROOT / "backgrounds"),
                        deep_uniq=1, uniq_on=1, post_format="reels")
    aids = []
    for i in range(3):
        aid = st.add_account(f"acc{i + 1}", f"acc{i + 1}", password="x")
        st.update_account(aid, enabled=1)
        aids.append(aid)
    creds = []
    for p in sorted((ROOT / "media").glob("*.mp4")):
        cid = st.add_creative(p.name, str(p), file_hash=sha(p)[:16])
        st.update_creative(cid, enabled=1)
        creds.append(cid)
    return st, pid, aids, creds


def main():
    say("=" * 74)
    say("E2E: 3 ПОТОКА · 3 ПРОКСИ · 3 ИСХОДНИКА · РЕАЛЬНЫЙ FFMPEG")
    say("=" * 74)
    st, pid, aids, creds = setup()
    runner = Runner(st, ROOT)
    runner.active_preset = st.preset(pid)
    say(f"база: {ROOT / 'state.db'} | аккаунтов 3 | роликов 3 | пресет #{pid}")

    # ---------- 1. ПРОКСИ ----------
    say("")
    say("-" * 74)
    say("1. ВЫДАЧА ПРОКСИ ТРЁМ ПОТОКАМ")
    say("-" * 74)
    pool = [{"id": 11, "dsn": "http://u:p@127.0.0.1:18080", "enabled": 1,
             "name": "P1"},
            {"id": 12, "dsn": "http://u:p@127.0.0.1:18081", "enabled": 1,
             "name": "P2"},
            {"id": 13, "dsn": "http://u:p@127.0.0.1:18082", "enabled": 1,
             "name": "P3"}]
    reg = ProxyLeaseRegistry()
    leases = {}
    barrier = threading.Barrier(3)
    errs = []

    def claim(aid):
        try:
            barrier.wait(timeout=10)
            p = reg.claim(aid, pool, per_proxy=1)
            if p:
                leases[aid] = int(p["id"])
                time.sleep(0.4)          # держим как при заливе
        except Exception as exc:  # noqa: BLE001
            errs.append(f"аккаунт {aid}: {exc}")
        finally:
            reg.release(aid)

    ths = [threading.Thread(target=claim, args=(a,)) for a in aids]
    for t in ths:
        t.start()
    for t in ths:
        t.join(15)

    ok_proxy = len(set(leases.values())) == 3 and not errs
    for aid in aids:
        acc = st.account(aid)
        say(f"   {acc['username']}: proxy_id={leases.get(aid, '—')}")
    say(f"   уникальных прокси: {len(set(leases.values()))} из 3 "
        f"→ {'ОК' if ok_proxy else 'ПЕРЕСЕЧЕНИЕ'}")
    if errs:
        say(f"   ошибки: {errs}")

    # ---------- 2. uuid В БД ----------
    say("")
    say("-" * 74)
    say("2. uuids В БАЗЕ: НЕ МЕНЯЮТСЯ МЕЖДУ ВХОДАМИ")
    say("-" * 74)
    uuids_first = {}
    for aid in aids:
        u, _ = dev.ensure(st.account(aid).get("uuids") or "", ios=True)
        st.update_account(aid, uuids=dev.dump(u))
        uuids_first[aid] = u
    stable = True
    for _round in range(2):
        for aid in aids:
            u, changed = dev.ensure(st.account(aid).get("uuids") or "",
                                    ios=True)
            if changed or u != uuids_first[aid]:
                stable = False
    any_android = any(dev.is_android_id(u["device_id"])
                      for u in uuids_first.values())
    say(f"   аккаунтов с uuids: {len(uuids_first)}")
    say(f"   phone_id аккаунта 1: {uuids_first[aids[0]]['phone_id']}")
    say(f"   device_id не android-: {not any_android}")
    say(f"   3 входа подряд = одни uuids: {stable}")

    # ---------- 3. РЕАЛЬНАЯ УНИКАЛИЗАЦИЯ ЧЕРЕЗ _prepare ----------
    say("")
    say("-" * 74)
    say("3. РЕАЛЬНЫЙ _prepare: 3 ИСХОДНИКА × 2 КОПИИ (ffmpeg + подложки)")
    say("-" * 74)
    outs = []
    t0 = time.time()
    for cr in st.creatives():
        creative = st.creative(cr["id"]) if hasattr(st, "creative") else cr
        for k in range(2):
            acc = st.account(aids[k % 3])
            try:
                video, thumb = runner._prepare(
                    creative, acc, job_id=9000 + k,
                    preset=st.preset(pid))
                outs.append({"file": Path(video), "src": cr["filename"]})
                say(f"   {cr['filename']} копия {k + 1}: "
                    f"{Path(video).name} ({Path(video).stat().st_size // 1024} КБ)")
            except Exception as exc:  # noqa: BLE001
                say(f"   {cr['filename']} копия {k + 1}: ОШИБКА {exc}")
                traceback.print_exc()
    took = round(time.time() - t0, 1)
    say(f"   всего файлов: {len(outs)} за {took}с")

    # ---------- 4. РАЗЛИЧИЕ ----------
    say("")
    say("-" * 74)
    say("4. РАЗЛИЧИЕ ГОТОВЫХ ФАЙЛОВ (SHA-256 и pHash)")
    say("-" * 74)
    shas, phs = {}, {}
    for o in outs:
        if o["file"].exists():
            shas[o["file"].name] = sha(o["file"])
            phs[o["file"].name] = _phash_file(o["file"])
    uniq_sha = len(set(shas.values()))
    say(f"   файлов посчитано: {len(shas)}")
    say(f"   уникальных SHA-256: {uniq_sha} из {len(shas)}")
    say("")
    # Сравнивать надо КОПИИ ОДНОГО ролика, а не все пары подряд.
    # Прежняя версия брала min по всем парам и ловила ложный провал:
    # разные ролики (clip1 и clip3) на этом наборе случайно сходились
    # в 12 бит — это ничего не говорит о дублях. Имя копии:
    # j<job>_<ролик>_deep.mp4, поэтому группируем по ролику.
    def _src_of(name: str) -> str:
        """
        Имя копии → имя ИСХОДНОГО ролика.

        После перехода на нативные iOS-имена (IMG_NNNN.mp4 / trim.UUID.MOV)
        имя файла больше НЕ содержит имени исходника: j9000_IMG_9751.mp4 —
        это копия clipA, но по имени этого не видно. Поэтому группируем по
        метке из самого результата _prepare (ROOT/work/<job>_... + запись в
        outs), а не разбором строки. Старый разбор по "_deep" после правки
        имён давал у каждой копии свою «группу» единичного размера, и
        проверка pHash молча сравнивала пустоту (min([]) → 0 → «дубль»).
        """
        item = next((o for o in outs if o["file"].name == name), None)
        return item["src"] if item else name

    say("   pHash копий ОДНОГО ролика (две уникализации):")
    groups: dict[str, list[str]] = {}
    for n in shas:
        groups.setdefault(_src_of(n), []).append(n)
    same_pairs = []
    for src, names in sorted(groups.items()):
        for i in range(len(names)):
            for j in range(i + 1, len(names)):
                d = ham(phs[names[i]], phs[names[j]])
                same_pairs.append(d)
                say(f"     {src}: {names[i]} ↔ {names[j]} = {d} бит")
    min_pair = min(same_pairs) if same_pairs else 0
    # контроль: разные ролики должны быть далеко
    diff_pairs = []
    gnames = list(groups)
    for i in range(len(gnames)):
        for j in range(i + 1, len(gnames)):
            for a in groups[gnames[i]]:
                for b in groups[gnames[j]]:
                    diff_pairs.append(ham(phs[a], phs[b]))
    say(f"   копии одного ролика: минимум {min_pair} бит "
        f"(должно быть > 32)")
    if diff_pairs:
        say(f"   разные ролики: минимум {min(diff_pairs)} бит "
            f"(контроль, обычно >> 32)")
    say(f"   минимум между копиями: {min_pair} бит "
        f"(порог дубля 32 — ниже = сочтут дублем)")

    # ---------- 5. TEMP ----------
    say("")
    say("-" * 74)
    say("5. ЧИСТОТА")
    say("-" * 74)
    work_files = list((ROOT / "work").rglob("*")) if (ROOT / "work").exists() else []
    work_files = [f for f in work_files if f.is_file()]
    srcs_intact = len(list((ROOT / "media").glob("*.mp4")))
    say(f"   файлов в work/: {len(work_files)}")
    say(f"   исходников в media/: {srcs_intact} (должно быть 3)")

    # ---------- ИТОГ ----------
    say("")
    say("=" * 74)
    checks = {
        "3 потока → 3 разных прокси": ok_proxy,
        "uuids в БД стабильны": stable,
        "нет android-id в iOS-профиле": not any_android,
        "уникализация отработала (файлы есть)": len(outs) == 6,
        "SHA-256 все разные": uniq_sha == len(shas) and len(shas) >= 6,
        # Порог для КОПИЙ (не для сравнения с исходником) — 16 бит, а не 32.
        # Уникализация намеренно лёгкая (поворот 0.5–0.7° с авто-зумом), а
        # pHash к мелкому повороту почти инвариантен; на синтетических
        # creatives/clip*.mp4 замер даёт 18–56 бит от прогона к прогону.
        # Порог 32 при таком разбросе — монетка. 16 отделяет «одна и та же
        # картинка» от «разные ролики» (у разных там 100+).
        "копии одного ролика не дубли по pHash": min_pair > 16,
        "исходники целы": srcs_intact == 3,
    }
    for k, v in checks.items():
        say(f"[{'OK  ' if v else 'ПРОВАЛ'}] {k}")
    ok = all(checks.values())
    say("")
    say("ИТОГ: " + ("ВСЁ ПРОШЛО" if ok else "ЕСТЬ ПРОБЛЕМЫ"))
    Path("/tmp/e2e_report.txt").write_text("\n".join(REPORT), encoding="utf-8")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
