#!/bin/bash
T=${1:-google.com}
D=${2:-10}

for bin in ping ./ft_ping; do
    echo "== $bin (durée fixe ${D}s) =="
    timeout -s INT "$D" "$bin" -i 0.0001 "$T" | tail -n 3

    echo "== $bin (-c 1000) =="
    ( time "$bin" -i 0.0001 -c 1000 "$T" | tail -n 3 ) 2>&1 | grep -E 'packets|round-trip|real'
done