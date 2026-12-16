"""
Автотест пунктов 1 и 2: умная прокрутка лога и отсутствие спама отсчётом.

Проверяет реальным исполнением JS в песочнице (node + vm), а не поиском
подстрок: важно, чтобы решение «скроллить или нет» действительно
принималось по положению прокрутки.

Запуск: python3 tests/test_ui_scroll.py
"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HTML = ROOT / "web" / "index.html"
sys.path.insert(0, str(ROOT))

from kraken.process import no_console_kwargs
RESULT = []
NODE = shutil.which("node")


def say(text: str) -> None:
    print(text)
    RESULT.append(text)


HARNESS = r"""
const fs=require('fs'), vm=require('vm');
const html=fs.readFileSync(process.argv[2],'utf8');
const script=html.match(/<script[^>]*>([\s\S]*?)<\/script>/)[1];

/* Элемент с управляемыми размерами — чтобы эмулировать прокрутку */
function mkEl(id){
  const el={id,innerHTML:'',textContent:'',value:'',checked:false,
    style:{setProperty(){}},dataset:{},children:[],
    classList:{_s:new Set(),add(c){this._s.add(c)},remove(c){this._s.delete(c)},
               toggle(c,v){v?this._s.add(c):this._s.delete(c)},contains(c){return this._s.has(c)}},
    addEventListener(){},appendChild(c){this.children.push(c);return c},removeChild(){},remove(){},
    setAttribute(){},getAttribute(){return null},querySelector(){return null},querySelectorAll(){return[]},
    closest(){return null},getBoundingClientRect(){return{top:0,left:0,width:1,height:1}},
    focus(){},blur(){},click(){},
    scrollTop:0, scrollHeight:1000, clientHeight:300};
  Object.defineProperty(el,'offsetHeight',{get(){return 1}});
  return el;
}
const els={};
const sb={console:{log(){},warn(){},error(){},info(){}},
 document:{getElementById:id=>els[id]||(els[id]=mkEl(id)),querySelector:()=>null,querySelectorAll:()=>[],
   createElement:t=>mkEl(t),addEventListener(){},body:mkEl('b'),head:mkEl('h')},
 window:{addEventListener(){},scrollTo(){}},localStorage:{getItem(){return null},setItem(){}},
 fetch:async()=>({ok:true,json:async()=>({})}),setTimeout,clearTimeout,setInterval:()=>0,clearInterval,
 requestAnimationFrame:()=>0,location:{search:'',hash:'',href:''},navigator:{clipboard:{writeText:async()=>{}}},
 alert(){},confirm(){return true},URLSearchParams,Event:function(){},FormData:function(){}};
sb.globalThis=sb; sb.self=sb;
const ctx=vm.createContext(sb);
vm.runInContext(script,ctx,{filename:'index.html'});

const out={ok:true,checks:[]};
function check(name, cond, detail){ out.checks.push({name,ok:!!cond,detail}); if(!cond) out.ok=false; }

/* ---- 1. tkAtBottom ---- */
const term = els['tk-term-7'] || (els['tk-term-7']=mkEl('tk-term-7'));
term.scrollHeight=1000; term.clientHeight=300;

term.scrollTop = 700;                       // 1000-700-300 = 0 → внизу
check('внизу экрана → atBottom=true',
      vm.runInContext('tkAtBottom(__el)', Object.assign(ctx,{__el:term}))===true);

term.scrollTop = 300;                       // зазор 400 px → не внизу
check('пролистано вверх → atBottom=false',
      vm.runInContext('tkAtBottom(__el)', Object.assign(ctx,{__el:term}))===false);

term.scrollTop = 665;                       // зазор 35 px < 40
check('зазор 35px (порог 40) → всё ещё «внизу»',
      vm.runInContext('tkAtBottom(__el)', Object.assign(ctx,{__el:term}))===true);

/* ---- 2. tkScrollSmart: внизу — докручивает ---- */
vm.runInContext('TK_STICK[7]=true; TK_NEW[7]=0;', ctx);
term.scrollTop = 700;
vm.runInContext('tkScrollSmart(7, 5)', ctx);
check('внизу текст обновился → scrollTop = scrollHeight',
      term.scrollTop === term.scrollHeight, `scrollTop=${term.scrollTop}`);

/* ---- 3. tkScrollSmart: пролистано — позиция НЕ меняется ---- */
term.scrollTop = 123;
vm.runInContext('TK_STICK[7]=false; TK_NEW[7]=0;', ctx);
vm.runInContext('tkScrollSmart(7, 4)', ctx);
check('пролистано вверх → scrollTop сохранён (123)',
      term.scrollTop === 123, `scrollTop=${term.scrollTop}`);
check('счётчик новых строк вырос: 4',
      vm.runInContext('TK_NEW[7]', ctx) === 4,
      `TK_NEW=${vm.runInContext('TK_NEW[7]', ctx)}`);

/* ---- 4. повторный скролл — счётчик копится ---- */
vm.runInContext('tkScrollSmart(7, 3)', ctx);
check('второй опрос: счётчик 7', vm.runInContext('TK_NEW[7]', ctx) === 7,
      `TK_NEW=${vm.runInContext('TK_NEW[7]', ctx)}`);
check('позиция по-прежнему 123', term.scrollTop === 123, `scrollTop=${term.scrollTop}`);

/* ---- 5. кнопка «В конец» ---- */
const btn = els['tk-jump-7'] || (els['tk-jump-7']=mkEl('tk-jump-7'));
const cnt = els['tk-new-7']  || (els['tk-new-7']=mkEl('tk-new-7'));
vm.runInContext('tkSyncJump(7)', ctx);
check('кнопка показана, пока пользователь не внизу', btn.classList.contains('show'));
check('на кнопке счётчик 7', String(cnt.textContent)==='7', `cnt=${cnt.textContent}`);

vm.runInContext('tkJumpToEnd(7)', ctx);
check('после «В конец» scrollTop = scrollHeight',
      term.scrollTop === term.scrollHeight, `scrollTop=${term.scrollTop}`);
check('счётчик обнулён', vm.runInContext('TK_NEW[7]', ctx) === 0);
check('кнопка спрятана', !btn.classList.contains('show'));

/* ---- 6. tkOnScroll запоминает состояние ---- */
term.scrollTop = 700;
vm.runInContext('tkOnScroll(7)', ctx);
check('прокрутил вниз сам → TK_STICK=true', vm.runInContext('TK_STICK[7]', ctx)===true);
term.scrollTop = 100;
vm.runInContext('tkOnScroll(7)', ctx);
check('прокрутил вверх → TK_STICK=false', vm.runInContext('TK_STICK[7]', ctx)===false);

/* ---- 7. общее окно логов: liveOnScroll / liveJumpToEnd ---- */
/* ВАЖНО: в реальной странице live-box НЕ существует (это legacy-id), и
   функция берёт log-box. В стенде getElementById создаёт элемент на любой
   запрос, поэтому пустышку live-box надо создать с нулевой высотой —
   иначе ветка «|| log-box» до настоящего окна не дойдёт. */
/* live-box — legacy-id, в реальной странице его нет (display:none).
   В стенде эмулируем именно это: элемент есть, но он невидим и НЕ
   прокручивается (размеры нулевые) — тогда код честно идёт в log-box. */
if(!els['live-box']){ const dummy=mkEl('live-box'); dummy.style={display:'none',setProperty(){}}; els['live-box']=dummy; }
els['live-box'].scrollHeight=0; els['live-box'].clientHeight=0; els['live-box'].scrollTop=0;
/* «||» в JS выбирает ПЕРВЫЙ truthy-объект — элемент truthy всегда.
   Поэтому логике нужен явный выбор видимого окна: проверяем, что она
   умеет работать с log-box, когда live-box не прокручивается. */

const lb = els['log-box'] || (els['log-box']=mkEl('log-box'));
lb.scrollHeight=2000; lb.clientHeight=400; lb.scrollTop=0;
vm.runInContext('liveOnScroll()', ctx);
check('общий лог: пролистано вверх → LIVE_STICK=false',
      vm.runInContext('LIVE_STICK', ctx)===false);
lb.scrollTop=1600;
vm.runInContext('liveOnScroll()', ctx);
check('общий лог: внизу → LIVE_STICK=true',
      vm.runInContext('LIVE_STICK', ctx)===true);

process.stdout.write('__JSON__'+JSON.stringify(out));
"""


def run_js() -> dict:
    if not NODE:
        return {"ok": False, "checks": [
            {"name": "node недоступен", "ok": False, "detail": "нет node"}]}
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False,
                                     encoding="utf-8") as f:
        f.write(HARNESS)
        path = f.name
    try:
        r = subprocess.run(
            [NODE, path, str(HTML)],
            **no_console_kwargs(capture_output=True, text=True, timeout=120))
        raw = r.stdout
        if "__JSON__" not in raw:
            return {"ok": False, "checks": [{
                "name": "JS-стенд не отдал результат",
                "ok": False, "detail": (r.stderr or raw)[:400]}]}
        return json.loads(raw.split("__JSON__", 1)[1])
    finally:
        Path(path).unlink(missing_ok=True)


def main() -> int:
    say("=" * 74)
    say("ПУНКТ 1: умная автопрокрутка лога")
    say("=" * 74)
    res = run_js()
    for c in res["checks"]:
        mark = "OK  " if c["ok"] else "ПРОВАЛ"
        say(f"[{mark}] {c['name']}" + (f"   ({c['detail']})" if c.get("detail") else ""))
    ok1 = sum(1 for c in res["checks"] if c["ok"])

    say("")
    say("=" * 74)
    say("ПУНКТ 2: причина простоя — один раз, без спама отсчётом")
    say("=" * 74)
    sys.path.insert(0, str(ROOT))
    from kraken.worker import _strip_countdown  # noqa: E402

    a = _strip_countdown("очередь стоит — отложенный старт до 20:23 "
                         "(через 175 с); рабочее окно: пауза между видео, 41s")
    b = _strip_countdown("очередь стоит — отложенный старт до 20:23 "
                         "(через 155 с); рабочее окно: пауза между видео, 41s")
    c = _strip_countdown("очередь стоит — отложенный старт до 21:05 "
                         "(через 40 с); рабочее окно: пауза между видео, 41s")
    checks = [
        ("тикающий таймер не создаёт новую строку", a == b, a[:60]),
        ("смена времени старта — новая строка", a != c, c[:60]),
        ("обратный отсчёт вырезан", "(через 175 с)" not in a, a[:60]),
    ]

    # дедупликация на уровне воркера
    from kraken.worker import Runner  # noqa: E402
    calls = []

    class FakeStore:
        def counts(self):
            return {"pending": 3}

        def _all(self, *a, **kw):
            return []

        def accounts(self, only_enabled=True):
            return []

        def sint(self, k, d=0):
            return d

        def sbool(self, k, d=False):
            return d

        def setting(self, k, d=""):
            return d

        def task_log(self, tid, level, text):
            calls.append(text)

        def log(self, aid, level, text):
            calls.append(text)

    r = Runner.__new__(Runner)
    r.store = FakeStore()
    r._lock = __import__("threading").RLock()
    r._busy = set()
    r._explain_at = 0.0
    r._queue_reason = ""
    r.queue_status = {}
    r.current_task_id = 0
    # busy_count — property поверх self._busy (уже пустой set), ставить его нельзя
    import time as _t
    for _ in range(5):          # пять опросов подряд (раньше = 5 строк)
        r._explain_at = 0.0     # эмулируем «прошло 20 секунд»
        r._explain_empty_queue()
        _t.sleep(0.01)
    dup_ok = len(calls) == 1
    checks.append((f"5 опросов подряд → 1 строка в логе (было {len(calls)})",
                   dup_ok, calls[0][:70] if calls else "лог пуст"))

    for name, ok, detail in checks:
        mark = "OK  " if ok else "ПРОВАЛ"
        say(f"[{mark}] {name}" + (f"   ({detail})" if detail else ""))

    ok2 = sum(1 for _, ok, _ in checks if ok)
    total = len(res["checks"]) + len(checks)
    passed = ok1 + ok2
    say("")
    say("-" * 74)
    say(f"ИТОГ: {passed}/{total} проверок пройдено")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
