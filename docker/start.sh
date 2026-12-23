#!/bin/sh
set -eu
umask 077

: "${DATABASE_USERNAME:?Set DATABASE_USERNAME}"
: "${DATABASE_PASSWORD:?Set DATABASE_PASSWORD}"
: "${DATABASE_URL:?Set DATABASE_URL to a PostgreSQL URL}"

# Render supplies a private URI. Keep credentials out of JDBC URLs and logs.
case "$DATABASE_URL" in
    postgres://*|postgresql://*|jdbc:postgresql://*)
        endpoint=${DATABASE_URL#*://}
        endpoint=${endpoint##*@}
        ;;
    *) echo "Expected a PostgreSQL database URL" >&2; exit 1 ;;
esac
case "$endpoint" in
    /*|*/|*'@'*) echo "Invalid PostgreSQL endpoint" >&2; exit 1 ;;
    */*) export DATABASE_URL="jdbc:postgresql://$endpoint" ;;
    *) echo "The database URL must include a database name" >&2; exit 1 ;;
esac

if ! mkdir -p /app/runtime/jobs || [ ! -w /app/runtime/jobs ]; then
    echo "Mount /app/runtime with write access for UID 10001" >&2
    exit 1
fi

exec java -XX:MaxRAMPercentage=40 -XX:+ExitOnOutOfMemoryError -jar /app/app.jar
