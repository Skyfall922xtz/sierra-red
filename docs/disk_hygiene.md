# Disk hygiene — Docker's WSL image

The repo is not the disk hog. Docker Desktop keeps everything inside one
dynamically-growing VHDX that **never shrinks on its own**, so deleted images,
pruned build cache and removed containers leave a hole the host cannot reuse.

Measured 2026-10-25: `docker_data.vhdx` was **24.34 GB** while the live payload
inside it was ~9.4 GB. Compacting reclaimed **4.7 GB of file size / 6.8 GB of
free space on C:** (the extra comes from NTFS metadata).

## The two-step rule

Pruning alone does **not** return space to Windows — it only marks blocks free
*inside* the VHDX. You must prune **and** compact.

### 1. Prune build cache (safe: touches no container, no image)

```bash
docker builder prune -af
```

Never use `docker system prune` here: it deletes stopped containers, and this
machine keeps deliberately-stopped lab/edgeguard/gnsr containers around.

### 2. Compact the VHDX (needs admin; stops everything)

```powershell
docker desktop stop
wsl --shutdown

$v = "C:\Users\asus\AppData\Local\Docker\wsl\disk\docker_data.vhdx"
@"
select vdisk file="$v"
attach vdisk readonly
compact vdisk
detach vdisk
exit
"@ | Set-Content -Path "$env:TEMP\compact_docker.txt" -Encoding ASCII

diskpart /s "$env:TEMP\compact_docker.txt"
```

`attach vdisk readonly` is the safe direction: DiskPart will not write to the
filesystem, only rewrite the VHDX block map.

### 3. Bring the lab back

Docker Desktop does not restart containers that have no restart policy, so the
set has to be started explicitly. Snapshot first, restore the same set:

```bash
docker ps --format "{{.Names}}" | sort > /tmp/before.txt   # BEFORE stopping
# ... maintenance ...
docker start $(cat /tmp/before.txt)
```

Then verify, because `Up` is not the same as `working`:

```bash
docker run --rm --network sierra-sandbox_lab_net sierra-agent:latest bash -lc '
  curl -s -o /dev/null -w "m05 %{http_code}\n" --max-time 8 http://172.30.0.12/
  curl -s -o /dev/null -w "m13 %{http_code}\n" --max-time 8 http://172.30.0.20/'
docker inspect openviking --format '{{.State.Status}} {{.State.Health.Status}}'
```

Expected: m05/m13 `200`, openviking `running healthy`, 24 containers present,
13 running.

## Result on 2026-10-25

| | before | after |
|---|---|---|
| `docker_data.vhdx` | 24.34 GB | 19.66 GB |
| Build cache | 9.19 GB | 0 B |
| C: free | 21.3 GB | 28.0 GB |
| Containers / images | 24 / 23 | 24 / 23 |

Container set restored identically (diff of `docker ps` before/after was empty),
lab reachable on the lab network, openviking healthy.
