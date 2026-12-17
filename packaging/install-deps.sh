#!/usr/bin/env bash
set -euo pipefail

echo "=== SaveTorrent beta 0.1.3 — Установка системных зависимостей ==="

if command -v pacman >/dev/null 2>&1; then
  echo "[Arch Linux / CachyOS] Установка пакетов через pacman..."
  sudo pacman -S --needed webkit2gtk-4.1 gtk3 clamav bubblewrap wine 7zip innoextract strace
elif command -v apt-get >/dev/null 2>&1; then
  echo "[Debian / Ubuntu] Установка пакетов через apt..."
  sudo apt-get update
  sudo apt-get install -y libwebkit2gtk-4.1-0 libgtk-3-0 clamav clamav-daemon bubblewrap wine p7zip-full innoextract strace
elif command -v dnf >/dev/null 2>&1; then
  echo "[Fedora] Установка пакетов через dnf..."
  sudo dnf install -y webkit2gtk4.1 gtk3 clamav clamav-update bubblewrap wine p7zip p7zip-plugins innoextract strace
else
  echo "Неизвестный пакетный менеджер. Установите вручную:"
  echo "  webkit2gtk-4.1, gtk3, clamav, bubblewrap (bwrap), wine, 7z, innoextract, strace"
  exit 1
fi

if command -v freshclam >/dev/null 2>&1; then
  echo "Обновление антивирусных баз ClamAV (freshclam)..."
  sudo freshclam || echo "Предупреждение: freshclam завершился с ошибкой (возможно демон clamd-freshclam уже обновляет базы)."
fi

echo "Готово! Теперь запустите: ./savetorrent"
