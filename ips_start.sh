#!/bin/sh
# Inicia los dos demonios y los reinicia si fallan. En produccion usar systemd/ (ver README).
# Para detenerlos: rm /tmp/ips_mikrotik.pid
cd "$(dirname "$0")" || exit 1
for daemon in mikrotik-ips-cron.php mikrotik-ips-clean.php; do
    ( until php -f "$daemon"; do sleep 5; done ) &
done
