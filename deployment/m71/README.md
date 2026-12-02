# M7.1 Kali localhost deployment

This deployment creates only `lsi-cowrie-demo`. Its Compose port mapping is
`127.0.0.1:2224:2222`; it is not reachable through the VM's public or host-only
interface unless Kali is reconfigured later. Do not configure forwarding yet.

From Kali, with the VirtualBox shared folder mounted:

```sh
cd /media/sf_LSI-COWRIE/LSI-Cowrie-Milestone1-Starter/LSI-Cowrie-Starter
sh deployment/m71/deploy-kali.sh
docker logs --tail 100 lsi-cowrie-demo
docker exec lsi-cowrie-demo python -m pip show cowrie
docker image inspect lsi-cowrie-demo:3.1.8-local --format '{{.Id}} {{json .RepoDigests}}'
```

The build installs the published `cowrie==3.1.8` package and this local
project. It initializes Cowrie's state as an unprivileged user, then installs
an operator config. `PYTHONPATH` causes Python to load the demo-only
`sitecustomize.py` before Cowrie starts. That hook patches only
`HoneyPotBaseProtocol.connectionMade`: it calls Cowrie's original method,
checks the authenticated avatar, command registry and filesystem interface,
then binds one process-wide `CowrieAdapter` and virtual machine. The existing
adapter overlays supported commands and `/proc` reads per channel; Cowrie
owns authentication, other commands and JSON logging. On disconnect, the
adapter wraps Cowrie's original `connectionLost` to reap LSI session state.

## Local SSH smoke test

First inspect `docker logs` for startup errors and confirm that `docker ps`
shows `127.0.0.1:2224->2222/tcp`. Use an account allowed by the container's
`etc/userdb.txt`; inspect it with `docker exec lsi-cowrie-demo cat
/home/cowrie/demo/etc/userdb.txt`. Do not paste credentials into reports.
From Kali, run each command in its own local SSH exec channel, entering the
password when prompted. Replace `root` with the allowed username if needed:

```sh
ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -p 2224 root@127.0.0.1 'hostname'
ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -p 2224 root@127.0.0.1 'date -u'
ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -p 2224 root@127.0.0.1 'uptime'
ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -p 2224 root@127.0.0.1 'cat /proc/uptime'
ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -p 2224 root@127.0.0.1 'ps aux'
ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -p 2224 root@127.0.0.1 'free -m'
ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -p 2224 root@127.0.0.1 'echo stock-command-still-works'
```

The hostname must be `lsi-demo-m71`, and `uname -a` should report it as the
node. Check `/proc/uptime` against the rounded duration in `uptime`, and
`free -m` against `cat /proc/meminfo`. These observations establish behavior;
the configured hostname alone does not. Inspect JSON events with:

```sh
docker exec lsi-cowrie-demo sh -c 'tail -n 30 /home/cowrie/demo/var/log/cowrie/cowrie.json'
```

The exact installed wheel source revision and resulting image digest must be
recorded from the Kali commands above. No Kali Docker build or SSH test has
been run by Codex on Windows.

## Version-specific assumptions to verify in Kali

The tag source for `v3.1.8` shows `HoneyPotBaseProtocol.__init__` creating
`commands` and `fs`; base `connectionMade` sets client IP and generated
`/proc` entries; exec and interactive paths call it before running commands.
`HoneyPotCommand` provides `call`, `write`, and `errorWrite`. Runtime checks
reject changed shapes. Still unverified against the built package and live
channels: the avatar's `username` attribute, launcher's retention of the
startup patch, `cat`'s exact filesystem read path, whether each SSH exec
channel reaches the wrapped `connectionLost`, and stock JSON logging. The
smoke test is required before calling integration successful.

## Clean shutdown and rollback

```sh
cd /media/sf_LSI-COWRIE/LSI-Cowrie-Milestone1-Starter/LSI-Cowrie-Starter
docker compose -f deployment/m71/compose.yaml stop lsi-cowrie-demo
docker compose -f deployment/m71/compose.yaml down
```

These commands target only the demo service. To rebuild after a fix, rerun
`sh deployment/m71/deploy-kali.sh`. Leave `cowrie-pilot` in place.
