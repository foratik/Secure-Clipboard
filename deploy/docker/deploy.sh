#!/usr/bin/env bash
# Install a trusted copy on the server and invoke only as an authorized_keys forced command.
set -Eeuo pipefail
umask 077
export PATH=/usr/bin:/bin
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_TERMINAL_PROMPT=0

if [[ ! "${SSH_ORIGINAL_COMMAND:-}" =~ ^deploy\ ([0-9a-f]{40})$ ]]; then
    echo 'Only a Secure Clipboard deployment command is allowed.' >&2
    exit 2
fi
revision=${BASH_REMATCH[1]}
repository=https://github.com/foratik/Secure-Clipboard.git
base=$HOME/.local/share/secure-clipboard
git_dir=$base/deploy-source.git
active_file=$base/active-container
candidate=secure-clipboard-ci-${revision:0:12}
tag=secure-clipboard:ci-${revision:0:12}
network=secure-clipboard-net
upstream=secure-clipboard-app

exec 9>"$base/deploy.lock"
flock -w 120 9
read -r active < "$active_file"
if [[ ! "$active" =~ ^secure-clipboard-(app-[0-9a-f]{7,12}|ci-[0-9a-f]{12})$ ]]; then
    echo 'Invalid active release state.' >&2
    exit 1
fi

if [[ "$(docker inspect --format '{{.State.Running}}' "$active")" != true ]]; then
    docker start "$active" >/dev/null
fi

# Recover after an interrupted switch before assigning the upstream alias again.
while read -r name; do
    if [[ "$name" =~ ^secure-clipboard-ci-[0-9a-f]{12}$ && "$name" != "$active" ]]; then
        docker stop --time 20 "$name" >/dev/null
    fi
done < <(docker ps --filter label=ir.clip-board.service=application --format '{{.Names}}')

if [[ ! -d "$git_dir" ]]; then
    git init --bare --quiet "$git_dir"
fi
git --git-dir="$git_dir" fetch --quiet --depth=1 --no-tags     "$repository" +refs/heads/main:refs/remotes/production/main
if [[ "$(git --git-dir="$git_dir" rev-parse refs/remotes/production/main)" != "$revision" ]]; then
    echo 'This commit is no longer the tip of main.' >&2
    exit 1
fi

verify_origin() {
    local host attempt page
    for host in clip-board.ir paste.sforati.ir; do
        for attempt in {1..10}; do
            if page=$(curl --fail --silent --show-error --noproxy '*' --max-time 6                 --resolve "$host:443:127.0.0.1" "https://$host/") &&
                [[ "$page" == *'name="csrf_token"'* ]]; then
                break
            fi
            if [[ "$attempt" == 10 ]]; then
                echo "HTTPS health check failed for $host." >&2
                return 1
            fi
            sleep 1
        done
        echo "HTTPS health check passed for $host."
    done
}

if [[ "$(docker inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$active")" == "$revision" ]]; then
    verify_origin
    echo "Already serving $revision."
    exit 0
fi

context=$(mktemp -d "$base/.build.XXXXXXXX")
candidate_created=false
switch_started=false
cleanup() {
    local result=$?
    local recorded_active
    trap - EXIT
    if [[ "$result" != 0 ]]; then
        read -r recorded_active < "$active_file" || recorded_active=''
        if [[ "$recorded_active" != "$candidate" ]]; then
            if [[ "$candidate_created" == true ]]; then
                docker rm --force "$candidate" >/dev/null || true
            fi
            if [[ "$switch_started" == true ]]; then
                if docker start "$active" >/dev/null && verify_origin; then
                    echo "Restored previous release $active." >&2
                else
                    echo "Could not verify the previous release $active after rollback." >&2
                fi
            fi
        fi
    fi
    rm -rf -- "$context"
    exit "$result"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

git --git-dir="$git_dir" archive "$revision"     .dockerignore pastebin.py static templates deploy/docker/Dockerfile deploy/docker/requirements.lock |
    tar -xf - -C "$context"
docker build --file "$context/deploy/docker/Dockerfile" --tag "$tag"     --label "org.opencontainers.image.revision=$revision" "$context"

if docker container inspect "$candidate" >/dev/null 2>&1; then
    [[ "$(docker inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$candidate")" == "$revision" ]]
    docker rm --force "$candidate" >/dev/null
fi

docker run --detach --name "$candidate" --restart unless-stopped     --label ir.clip-board.service=application     --network "$network" --cap-drop ALL --security-opt no-new-privileges --read-only     --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777     --pids-limit 64 --memory 256m --cpus 1 --log-opt max-size=5m --log-opt max-file=2     --mount "type=bind,src=$base/state,dst=/state"     --env CLIPBOARD_HTTPS=1 --env CLIPBOARD_TRUST_PROXY=1     --env CLIPBOARD_HOSTS=clip-board.ir,paste.sforati.ir     "$tag" sh -ec 'umask 077
        python -c "from pastebin import init_db; init_db()"
        exec gunicorn --bind 0.0.0.0:8000 --workers 1 --threads 4 --backlog 64             --timeout 30 --no-control-socket --forwarded-allow-ips= pastebin:app' >/dev/null
candidate_created=true

for attempt in {1..20}; do
    if docker exec "$candidate" python -c '
from urllib.request import Request, urlopen
request = Request("http://127.0.0.1:8000/", headers={"Host": "clip-board.ir"})
with urlopen(request, timeout=2) as response:
    if response.status != 200 or b"name=\"csrf_token\"" not in response.read():
        raise SystemExit(1)
' >/dev/null 2>&1; then
        break
    fi
    if [[ "$attempt" == 20 ]]; then
        echo 'The new application did not become ready.' >&2
        exit 1
    fi
    sleep 1
done

latest=$(git ls-remote --exit-code "$repository" refs/heads/main | cut -f1)
if [[ "$latest" != "$revision" ]]; then
    echo 'A newer revision arrived before cutover.' >&2
    exit 1
fi

# Both releases have passed health checks. Disconnect the old route only after adding the new one.
docker network disconnect "$network" "$candidate"
docker network connect --alias "$upstream" "$network" "$candidate"
switch_started=true
docker stop --time 20 "$active" >/dev/null
verify_origin
printf '%s\n' "$candidate" > "$active_file.next"
mv -- "$active_file.next" "$active_file"
echo "Production now serves $revision."

# Keep the deployed app and its immediate predecessor. Leave other Docker services alone.
while read -r name image; do
    if [[ "$name" =~ ^secure-clipboard-ci-[0-9a-f]{12}$ &&
          "$image" =~ ^secure-clipboard:ci-[0-9a-f]{12}$ &&
          "$name" != "$active" && "$name" != "$candidate" ]]; then
        docker rm "$name" >/dev/null && docker image rm "$image" >/dev/null || true
    fi
done < <(docker ps -a --filter label=ir.clip-board.service=application --format '{{.Names}} {{.Image}}')
