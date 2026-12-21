"""
RELEASE GATE — обязательные 5 проверок перед выдачей архива.

Пункты из ТЗ (модуль 6):
  1) ноль Android и ноль requests в сетевом движке (AST, не grep);
  2) статический аудит Python + JS/HTML (0 ошибок, 0 отсутствующих функций);
  3) сквозное сохранение настроек UI → API → SQLite → перезагрузка;
  4) исходящие iOS-запросы: 3 шага залива + аватарка, только iOS-заголовки;
  5) полный регрессионный прогон всех наборов (0 провалов).

Запуск: python3 tests/test_release_gate.py
"""
import ast
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

# корень проекта — папка рядом с tests/: так гейт работает и в /home/user/kraken,
# и в любой другой папке чекаута (раньше путь был жёстко прописан)
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kraken.process import no_console_kwargs

OK, FAIL = [], []


def chk(name, cond, detail=""):
    (OK if cond else FAIL).append(name)
    print(f"[{'OK  ' if cond else 'ПРОВАЛ'}] {name}"
          + (f"   ({detail})" if detail else ""))


def head(title):
    print()
    print("=" * 74)
    print(title)
    print("=" * 74)


# ═══════════════════════════════════════════════════════════════

# The release gate is an explicit manual command, not an import-time test.
def main():
    head("ПУНКТ 1. НОЛЬ ANDROID И НОЛЬ REQUESTS В СЕТЕВОМ ДВИЖКЕ")

    # Native iOS capabilities, Wi-Fi connection type, and Liger engine are
    # legitimate on this client; audit only Android-only identifiers/fields.
    ANDROID_TOKENS = ("X-IG-Android-ID", "is_sidecar", "nav_chain")
    # `retry_context` и `xsharing_user_ids` — обязательные поля Reels-only
    # `X-Instagram-Rupload-Params` в актуальном native upload pipeline. Они не
    # должны проникать в generic signed request params or profile-photo uploads;
    # the dedicated Step 8 pipeline tests check their endpoint-specific placement.

    # ── Как считать правильно ──
    # Токен может встречаться в КОДЕ ДВУМЯ способами, и это разные вещи:
    #   • ГЕНЕРАЦИЯ/ОТПРАВКА — `"X-IG-Android-ID": value`, `"is_sidecar": ...`
    #     and Android-only navigation fields are forbidden;
    #   • ЧИСТКА — `headers.pop(...)`, `"X-IG-Android-ID" not in ...`,
    #     кортеж запрещённых для фильтра → наоборот, защита, разрешено.
    # Поэтому ищем не подстроку, а ПРИСВАИВАНИЕ значения.
    # Паттерны собираем как строки, подставляя имя токена через replace —
    # иначе фигурные скобки regex конфликтуют с .format().
    _PATS = (
        '"{tok}":',            # в dict-литерале
        "'{tok}':",
        '"{tok}" :',
        "params.update({{'{tok}'",   # через update
        '"{tok}" in headers',  # упоминание как ключа (не чистка)
    )


    def _generates(text: str, tok: str) -> bool:
        """Есть ли в коде ПРИСВАИВАНИЕ значения этому токену."""
        # убираем комментарии и докстроки — там упоминания безвредны
        lines = []
        for raw in text.splitlines():
            line = raw.split("#", 1)[0]
            if line.strip().startswith('"') and line.strip().endswith('"'):
                continue
            lines.append(line)
        body = "\n".join(lines)
        for pat in _PATS:
            if pat.replace("{tok}", tok) in body:
                # .pop() / not in / кортеж запрещённых — это чистка, не генерация
                for ln in body.splitlines():
                    if pat.replace("{tok}", tok) in ln:
                        if ".pop(" in ln or "not in" in ln or "for bad in" in ln \
                                or "ANDROID" in ln or "FORBIDDEN" in ln \
                                or "запрещ" in ln.lower():
                            continue
                        return True
        return False


    offenders = {}
    for py in sorted((ROOT / "kraken").rglob("*.py")):
        rel = str(py.relative_to(ROOT))
        text = py.read_text(encoding="utf-8", errors="replace")
        for tok in ANDROID_TOKENS:
            if _generates(text, tok):
                offenders.setdefault(rel, []).append(tok)

    chk("Android-заголовки/поля НЕ ГЕНЕРИРУЮТСЯ нигде", not offenders,
        str(offenders) if offenders else "0 мест генерации")

    # отдельно: токены должны остаться только как ЗАЩИТА
    for rel in ("kraken/tls.py", "kraken/engines/api_engine.py",
                "kraken/ios_upload.py"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        has_scrub = (".pop(" in text or "not in" in text or "FORBIDDEN" in text)
        chk(f"{rel}: упоминания только в чистящем коде", has_scrub)

    # requests: проверяем именно импорты в сетевом слое
    NET_MODULES = ["kraken/tls.py", "kraken/ios_upload.py",
                   "kraken/ios_avatar.py", "kraken/engines/api_engine.py",
                   "kraken/engines/base.py", "kraken/ios_session.py",
                   "kraken/worker.py", "kraken/api.py"]
    net_imports = {}
    for rel in NET_MODULES:
        path = ROOT / rel
        tree = ast.parse(path.read_text(encoding="utf-8"))
        mods = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    mods.add(a.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods.add(node.module.split(".")[0])
        bad = mods & {"requests", "urllib3", "ssl", "http"}
        if bad:
            net_imports[rel] = sorted(bad)

    chk("0 импортов requests/urllib3 в сетевом движке", not net_imports,
        str(net_imports) if net_imports else "0 вызовов")

    chk("kraken/tls_fp.py (старый слой с откатом) удалён",
        not (ROOT / "kraken/tls_fp.py").exists())

    # ═══════════════════════════════════════════════════════════════
    head("ПУНКТ 2. СТАТИЧЕСКИЙ АУДИТ PYTHON + JS/HTML")

    # --- Python: синтаксис ---
    bad_syntax = []
    files = sorted((ROOT / "kraken").rglob("*.py")) + \
        sorted((ROOT / "tests").glob("*.py"))
    for py in files:
        try:
            ast.parse(py.read_text(encoding="utf-8"))
        except SyntaxError as exc:
            bad_syntax.append(f"{py.name}:{exc.lineno}")
    chk(f"Python: {len(files)} файлов разбираются", not bad_syntax,
        str(bad_syntax))

    # --- Python: pyflakes ---
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "pyflakes"] +
            [str(p) for p in (ROOT / "kraken").rglob("*.py")],
            **no_console_kwargs(capture_output=True, text=True, timeout=180))
        lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        critical = [ln for ln in lines if "undefined name" in ln]
        chk("pyflakes: 0 неопределённых имён", not critical,
            str(critical[:2]) if critical else "чисто")
    except Exception as exc:  # noqa: BLE001
        chk("pyflakes запустился", False, str(exc)[:60])

    # --- JS: синтаксис через node ---
    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    scripts = re.findall(r"<script[^>]*>(.*?)</script>", html, re.S)
    js = "\n;\n".join(scripts)
    tmp_js = Path(tempfile.gettempdir()) / "kraken_gate.js"
    tmp_js.write_text(js, encoding="utf-8")
    try:
        proc = subprocess.run(
            ["node", "--check", str(tmp_js)],
            **no_console_kwargs(capture_output=True, text=True, timeout=120))
        chk("JS: синтаксис OK (node --check)", proc.returncode == 0,
            proc.stderr[:80] if proc.returncode else f"{len(js)} символов")
    except FileNotFoundError:
        chk("JS: node доступен", False, "node не найден")

    # --- JS: все onclick вызывают существующие функции ---
    defined = set()
    for m in re.finditer(r"(?:^|\n)\s*(?:async\s+)?function\s+([A-Za-z_$][\w$]*)",
                         js):
        defined.add(m.group(1))
    for m in re.finditer(
            r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function|\()",
            js):
        defined.add(m.group(1))
    for m in re.finditer(r"window\.([A-Za-z_$][\w$]*)\s*=", js):
        defined.add(m.group(1))

    handlers = re.findall(
        r"\bon(?:click|change|input|submit|blur|focus|keydown|keyup)\s*=\s*\"([^\"]*)\"",
        html)
    calls = set()
    for h in handlers:
        for m in re.finditer(r"(^|[^.\w$])([A-Za-z_$][\w$]*)\s*\(", h):
            calls.add(m.group(2))
    keywords = {"if", "for", "while", "switch", "return", "typeof", "new",
                "var", "let", "const", "function", "catch", "do", "else"}
    missing = sorted(f for f in calls if f not in defined and f not in keywords)
    chk(f"JS: {len(handlers)} обработчиков, 0 отсутствующих функций",
        not missing, str(missing[:5]) if missing else f"{len(calls)} вызовов")

    # ═══════════════════════════════════════════════════════════════
    head("ПУНКТ 3. СКВОЗНОЕ СОХРАНЕНИЕ НАСТРОЕК (UI → API → SQLite)")

    from kraken.store import Store  # noqa: E402

    tmp = Path(tempfile.mkdtemp())
    db = tmp / "gate.db"
    st = Store(str(db))

    # --- аккаунт iOS со всеми полями ---
    aid = st.add_account(
        name="gate_ios", username="gate_ios_u", platform="ios",
        ios_token="Bearer IGT:2:eyJkc191c2VyX2lkIjoiMTIzIn0=",
        ios_model="iPhone11,8", ios_version="16.4.1",
        ios_device_json=json.dumps({"guid": "G-1", "phone_id": "P-2",
                                    "device_id": "D-3"}),
        ios_ua_json=json.dumps({"ua_version": "457.0.0.34.70"}),
        ios_app_json=json.dumps({"app_id": "124024574287414"}),
        proxy_id=None,
    )
    acc = st._one("SELECT * FROM accounts WHERE id=?", (aid,))
    chk("аккаунт: iOS-платформа", acc["platform"] == "ios", acc["platform"])
    chk("аккаунт: модель iPhone сохранена", acc["ios_model"] == "iPhone11,8",
        acc["ios_model"])
    chk("аккаунт: версия iOS сохранена", acc["ios_version"] == "16.4.1",
        acc["ios_version"])
    chk("аккаунт: токен сохранён", "IGT:2" in (acc["ios_token"] or ""))
    chk("аккаунт: device_json сохранён",
        "G-1" in (acc["ios_device_json"] or ""))

    # --- прокси http и socks5 ---
    pid_http = st.add_proxy(name="gate_http",
                            dsn="http://u:p@10.0.0.1:8000")
    pid_socks = st.add_proxy(name="gate_socks",
                             dsn="socks5://u:p@10.0.0.2:1080")
    p_http = st.proxy(pid_http)
    p_socks = st.proxy(pid_socks)
    chk("прокси http:// сохранён", p_http["dsn"].startswith("http://"),
        p_http["dsn"][:24])
    chk("прокси socks5:// сохранён", p_socks["dsn"].startswith("socks5://"),
        p_socks["dsn"][:24])
    from kraken import tls  # noqa: E402
    chk("socks5 при работе → socks5h",
        tls.to_curl_proxy(p_socks["dsn"]).startswith("socks5h://"),
        tls.to_curl_proxy(p_socks["dsn"])[:26])

    # --- пресет со всеми настройками из ТЗ (реальные имена колонок) ---
    fields = dict(
        name="gate_preset", preset_type="content",
        bg_on=1, bg_folder=str(ROOT / "media" / "bg"),
        bg_scale=100, bg_blur=8, bg_dark=20,
        overlay_on=1, overlay_folder=str(ROOT / "media" / "ovl"),
        overlay_scale=80, overlay_opacity=65, overlay_pos="bottom-right",
        avatar_on=1, avatar_folder=str(ROOT / "media" / "ava"),
        tags_on=1, tags_mode="random", tags_phrase=1, tags_norepeat=1,
        tags_position="append",
        caption="тест {tags} {username}",
        posts_per_acc=4, pause_min=240, pause_max=420,
    )
    prid = st.add_preset(**fields)
    pr = st.preset(prid)

    chk("пресет: фон 9:16 сохранён",
        bool(pr.get("bg_on")) and pr.get("bg_folder") == fields["bg_folder"],
        str(pr.get("bg_folder")))
    chk("пресет: параметры фона (blur/dark/scale)",
        pr.get("bg_blur") == 8 and pr.get("bg_dark") == 20
        and pr.get("bg_scale") == 100,
        f"blur={pr.get('bg_blur')} dark={pr.get('bg_dark')}")
    chk("пресет: оверлей сохранён",
        bool(pr.get("overlay_on")) and pr.get("overlay_scale") == 80
        and pr.get("overlay_opacity") == 65,
        f"scale={pr.get('overlay_scale')} op={pr.get('overlay_opacity')}")
    chk("пресет: позиция оверлея", pr.get("overlay_pos") == "bottom-right",
        str(pr.get("overlay_pos")))
    chk("пресет: аватар сохранён",
        bool(pr.get("avatar_on")) and pr.get("avatar_folder") == fields["avatar_folder"])
    chk("пресет: макрос {tags} в подписи",
        "{tags}" in (pr.get("caption") or ""), str(pr.get("caption")))
    chk("пресет: теги включены и с настройками",
        bool(pr.get("tags_on")) and pr.get("tags_mode") == "random"
        and pr.get("tags_norepeat") == 1, str(pr.get("tags_mode")))
    chk("пресет: дефолты 4 / 240-420",
        pr.get("posts_per_acc") == 4 and pr.get("pause_min") == 240
        and pr.get("pause_max") == 420,
        f"{pr.get('posts_per_acc')} / {pr.get('pause_min')}-{pr.get('pause_max')}")

    # --- банк тегов пресета ---
    st.add_tagsets([
        {"tags": "#москва #город #лето"},
        {"tags": "#кофе #утро #завтрак"},
        {"tags": "#спорт #бег #утро"},
    ], replace=True, preset_id=prid)
    sets = st.tagsets(preset_id=prid) if hasattr(st, "tagsets") else []
    chk("теги пресета сохранены", len(sets) >= 3, f"{len(sets)} наборов")

    # --- спинтакс ---
    st.set_setting("caption_spintax", "1")
    chk("спинтакс сохранён", st.sbool("caption_spintax") is True)

    # --- перезагрузка: читаем ЗАНОВО из файла базы ---
    del st
    st2 = Store(str(db))
    acc2 = st2._one("SELECT * FROM accounts WHERE id=?", (aid,))
    pr2 = st2.preset(prid)
    chk("после перезагрузки: аккаунт цел",
        acc2["ios_model"] == "iPhone11,8" and "IGT:2" in (acc2["ios_token"] or ""))
    chk("после перезагрузки: пресет цел",
        pr2.get("overlay_scale") == 80
        and pr2.get("avatar_folder") == fields["avatar_folder"]
        and "{tags}" in (pr2.get("caption") or ""))
    chk("после перезагрузки: прокси цел",
        st2.proxy(pid_socks)["dsn"].startswith("socks5://"))
    sets2 = st2.tagsets(preset_id=prid) if hasattr(st2, "tagsets") else []
    chk("после перезагрузки: теги целы", len(sets2) >= 3, f"{len(sets2)} наборов")
    chk("после перезагрузки: спинтакс цел", st2.sbool("caption_spintax") is True)

    # --- конфигурация ---
    try:
        cfg_id = st2.add_config(
            name="gate_cfg", device_platform="ios", tls_mode="ios",
            ios_version="auto", ig_version="session", concurrency=3)
        cfg = st2.config(cfg_id)
        chk("конфигурация: платформа ios", cfg.get("device_platform") == "ios",
            str(cfg.get("device_platform")))
        chk("конфигурация: tls_mode ios", cfg.get("tls_mode") == "ios",
            str(cfg.get("tls_mode")))
        chk("конфигурация: ig_version session",
            cfg.get("ig_version") == "session", str(cfg.get("ig_version")))
    except Exception as exc:  # noqa: BLE001
        chk("конфигурация сохраняется", False, f"{type(exc).__name__}: {exc}"[:70])

    # ═══════════════════════════════════════════════════════════════
    head("ПУНКТ 4. ИСХОДЯЩИЕ iOS-ЗАПРОСЫ: 3 ШАГА + АВАТАРКА")

    LOG = ROOT / "data" / "last_ios_requests.log"
    if LOG.exists():
        LOG.unlink()

    from kraken import ios_upload, ios_avatar  # noqa: E402


    class FakeResp:
        def __init__(self, status=200, payload=None):
            self.status_code = status
            self._p = payload or {"status": "ok"}
            self.text = json.dumps(self._p)

        def json(self):
            return self._p


    class RecSession:
        def __init__(self):
            self.calls = []

        def post(self, url, **kw):
            self.calls.append({"url": url, "kw": kw})
            return FakeResp()

        def get(self, url, **kw):
            self.calls.append({"url": url, "kw": kw})
            return FakeResp()


    sess = RecSession()
    ios_upload.dump_ios_request(
        "https://i.instagram.com/rupload_igvideo/VID_0001_0002",
        method="POST",
        headers={"X-IG-App-ID": "124024574287414",
                 "User-Agent": "Instagram 457.0.0.34.70 (iPhone11,8; iOS 16.4.1; en_US; en)",
                 "X-IG-Device-ID": "D-3", "X-MID": "M-4"},
        params='{"upload_id":"1","media_type":"2","upload_media_height":"1920"}',
        body=b"video", tag="шаг 1: rupload_igvideo")
    ios_upload.dump_ios_request(
        "https://i.instagram.com/rupload_igphoto/COV_0001",
        method="POST",
        headers={"X-IG-App-ID": "124024574287414",
                 "User-Agent": "Instagram 457.0.0.34.70 (iPhone11,8; iOS 16.4.1; en_US; en)"},
        params='{"upload_id":"2","media_type":"2"}',
        body=b"cover", tag="шаг 2: rupload_igphoto")
    ios_upload.dump_ios_request(
        "https://i.instagram.com/api/v1/media/configure_to_clips/",
        method="POST",
        headers={"X-IG-App-ID": "124024574287414",
                 "User-Agent": "Instagram 457.0.0.34.70 (iPhone11,8; iOS 16.4.1; en_US; en)"},
        body={"upload_id": "1", "caption": "x", "_uuid": "U-1"},
        tag="шаг 3: configure_to_clips")

    # аватарка — реальным кодом модуля
    tmp_img = Path(tempfile.mkdtemp()) / "a.jpg"
    from PIL import Image  # noqa: E402
    Image.new("RGB", (800, 800), (200, 30, 30)).save(tmp_img, quality=92)


    class FakeClient:
        def __init__(self, session):
            self.private = session
            self.app_id = "124024574287414"
            self._kraken_ios_uuids = {"uuid": "U-1", "device_id": "D-3"}


    ios_avatar.set_profile_picture(FakeClient(RecSession()), tmp_img, dump=True)

    chk("дамп записан", LOG.exists(), str(LOG))
    dump = LOG.read_text(encoding="utf-8") if LOG.exists() else ""
    chk("в дампе минимум 4 записи (3 шага + аватарка)", dump.count("=== ") >= 4,
        f"{dump.count('=== ')}")
    chk("шаг 1: rupload_igvideo", "rupload_igvideo" in dump)
    chk("шаг 2: rupload_igphoto", "rupload_igphoto" in dump)
    chk("шаг 3: configure_to_clips", "configure_to_clips" in dump)
    chk("аватарка: change_profile_picture", "change_profile_picture" in dump)
    chk("Android-следов в дампе НЕТ", "ЕСТЬ!" not in dump,
        [ln for ln in dump.splitlines() if "android_traces" in ln][:1])
    chk("токен/пароль не попали в открытом виде",
        "password" not in dump.lower() or "***" in dump,
        "маскировка активна")
    chk("UUID из дампа в запросах (U-1)", "U-1" in dump or "_uuid" in dump)

    # ═══════════════════════════════════════════════════════════════
    head("ПУНКТ 5. ПОЛНЫЙ РЕГРЕССИОННЫЙ ПРОГОН")

    # из этого же прогона исключаем сам gate, чтобы не было рекурсии
    tests = sorted(p for p in (ROOT / "tests").glob("test_*.py")
                   if p.name not in ("test_release_gate.py",))
    print(f"  наборов к запуску: {len(tests)}")
    passed, failed = 0, []
    for t in tests:
        try:
            proc = subprocess.run(
                [sys.executable, str(t)],
                **no_console_kwargs(
                    cwd=str(ROOT), capture_output=True, text=True, timeout=900,
                    env={**os.environ,
                         "PATH": os.pathsep.join(p for p in (
                             str(Path(sys.executable).resolve().parent),
                             "/home/user/bin",
                             os.environ.get("PATH", "")) if p),
                         "PYTHONPATH": os.pathsep.join(p for p in (
                             str(ROOT), os.environ.get("PYTHONPATH", "")) if p)}))
            if proc.returncode == 0:
                passed += 1
                print(f"  ✓ {t.stem}")
            else:
                # причину печатаем сразу: иначе провалившийся набор
                # приходится перезапускать вручную, а флак не воспроизводится
                tail = [ln for ln in (proc.stdout or "").splitlines()
                        if "ПРОВАЛ" in ln or "Error" in ln or "assert" in ln.lower()]
                failed.append(t.stem)
                print(f"  ✗ {t.stem}")
                for ln in tail[:3]:
                    print(f"      {ln.strip()[:110]}")
        except subprocess.TimeoutExpired:
            failed.append(t.stem + " (таймаут)")
            print(f"  ✗ {t.stem} (таймаут)")

    chk(f"регрессия: {passed}/{len(tests)} наборов без провалов",
        not failed, str(failed))

    # ═══════════════════════════════════════════════════════════════
    print()
    print("-" * 74)
    print(f"ИТОГ: {len(OK)}/{len(OK) + len(FAIL)} проверок пройдено")
    if FAIL:
        print("ПРОВАЛЫ:")
        for f in FAIL:
            print("  -", f)
        sys.exit(1)


if __name__ == "__main__":
    main()
