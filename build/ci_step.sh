#!/usr/bin/env bash
# Запускает один шаг релизной сборки и при падении публикует хвост лога
# в issue. Нужно потому, что логи GitHub Actions снаружи раннера недоступны
# (blob-хосты), а изнутри прогона — только после его завершения.
#
# Использование: bash build/ci_step.sh "1/5 PyInstaller" <команда...>
#
# Переменные окружения (необязательно):
#   GH_TOKEN  токен для gh (иначе issue не создаётся)
#   REPO      репозиторий вида owner/name
#   RUN_URL   ссылка на прогон
set -u

step="$1"
shift

log="build/ci_step.log"
mkdir -p build

"$@" 2>&1 | tee "$log"
code=${PIPESTATUS[0]}

if [ "$code" -ne 0 ]; then
    echo "[$step] упало, код $code" >&2
    tail -n 60 "$log" >&2
    {
        echo "Шаг: \`$step\`"
        echo "Прогон: ${RUN_URL:-н/д}"
        echo
        echo '```text'
        grep -nE "ERROR|Error|Traceback|error:|Exception|FAILED|failed" \
            "$log" | tail -n 30
        echo
        tail -n 80 "$log"
        echo '```'
    } > build/ci_issue.md
    if [ -n "${GH_TOKEN:-}" ] && [ -n "${REPO:-}" ]; then
        gh issue create --repo "$REPO" --title "CI: упал шаг $step" \
            --body-file build/ci_issue.md || true
    fi
fi

exit "$code"
