#!/usr/bin/env bash
# KRAKEN — запуск на Linux / macOS
set -e
cd "$(dirname "$0")"

echo
echo "  🐙 KRAKEN — автозалив Reels"
echo "  ==========================="
echo

command -v python3 >/dev/null 2>&1 || { echo "[ERROR] нужен python3"; exit 1; }

if ! command -v ffmpeg >/dev/null 2>&1; then
  echo "[WARN] ffmpeg не найден — нормализация видео будет отключена."
  echo "       macOS:  brew install ffmpeg"
  echo "       Linux:  sudo apt install ffmpeg"
  echo
fi

if [ ! -d ".venv" ]; then
  echo "[1/3] Создаю виртуальное окружение..."
  python3 -m venv .venv
fi

# shellcheck disable=SC1091
source .venv/bin/activate

echo "[2/3] Проверяю зависимости..."
if ! python -c "import fastapi, uvicorn, instagrapi" >/dev/null 2>&1; then
  echo "      Устанавливаю пакеты, это займёт пару минут..."
  python -m pip install --upgrade pip --quiet
  pip install -r requirements.txt
fi

echo "[3/3] Запускаю сервер..."
echo
echo "  Браузер откроется сам."
echo "  Если порт 8000 занят — KRAKEN возьмёт свободный и напишет какой."
echo "  Ctrl+C для остановки"
echo
exec python run.py
