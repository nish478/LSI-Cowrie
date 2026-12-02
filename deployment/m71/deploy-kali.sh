#!/bin/sh
set -eu

PROJECT=/media/sf_LSI-COWRIE/LSI-Cowrie-Milestone1-Starter/LSI-Cowrie-Starter
cd "$PROJECT"
echo 'Baseline before:'
docker ps -a --filter name='^/cowrie-pilot$' --format '{{.Names}} {{.Image}} {{.Status}} {{.Ports}}'
echo 'Building separate lsi-cowrie-demo image:'
docker compose -f deployment/m71/compose.yaml build
echo 'Starting localhost-only demo:'
docker compose -f deployment/m71/compose.yaml up -d --no-deps
docker ps --filter name='^/lsi-cowrie-demo$' --format '{{.Names}} {{.Image}} {{.Status}} {{.Ports}}'
docker inspect lsi-cowrie-demo --format 'image={{.Image}} ports={{json .NetworkSettings.Ports}}'
echo 'Baseline after:'
docker ps -a --filter name='^/cowrie-pilot$' --format '{{.Names}} {{.Image}} {{.Status}} {{.Ports}}'
