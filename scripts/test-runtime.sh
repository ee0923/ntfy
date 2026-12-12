#!/bin/sh
set -eu

tmp=$(mktemp -d)
base=http://127.0.0.1:8080
cat >"$tmp/server.yml" <<'YAML'
listen-http: 127.0.0.1:8080
log-level: trace
YAML
ntfy serve --config "$tmp/server.yml" >"$tmp/server.log" 2>&1 &
server_pid=$!
auth_pid=
trap 'if [ -n "$auth_pid" ]; then kill "$auth_pid" 2>/dev/null || :; wait "$auth_pid" 2>/dev/null || :; fi; kill "$server_pid" 2>/dev/null || :; wait "$server_pid" 2>/dev/null || :; rm -rf "$tmp"' EXIT

for attempt in $(seq 1 30); do
    if wget -q -O "$tmp/health" "$base/v1/health" 2>/dev/null; then
        break
    fi
    if ! kill -0 "$server_pid" 2>/dev/null || [ "$attempt" -eq 30 ]; then
        cat "$tmp/server.log" >&2
        exit 1
    fi
    sleep 1
done

wget -q -O "$tmp/published" --header 'Authorization: Bearer probe-header-secret' \
    --post-data 'probe-message-secret' "$base/patch-test?auth=probe-query-secret"
wget -q -O "$tmp/poll" "$base/patch-test/json?poll=1"
grep -q 'probe-message-secret' "$tmp/published"
grep -q 'probe-message-secret' "$tmp/poll"

wget -q -O "$tmp/app" "$base/account/email/verify/probe-email-secret"
wget -q -O /dev/null "$base/account/password/reset/probe-reset-secret"

grep -Fq 'Received message' "$tmp/server.log"
if grep -Eq 'probe-(header|query|message|email|reset)-secret' "$tmp/server.log"; then
    echo 'A test credential or notification payload appeared in the trace log' >&2
    exit 1
fi
grep -Fq '/account/email/verify/{token}' "$tmp/server.log"
grep -Fq '/account/password/reset/{token}' "$tmp/server.log"

ntfy publish --trace --token cli-header-secret "$base/cli-probe" cli-message-secret \
    </dev/null >"$tmp/cli-published" 2>"$tmp/cli.log"
ntfy subscribe --trace --poll "$base/cli-probe" 'printf "%s\n" "$NTFY_MESSAGE"' \
    </dev/null >"$tmp/cli-output" 2>>"$tmp/cli.log"
grep -Fq 'cli-message-secret' "$tmp/cli-published"
grep -Fxq 'cli-message-secret' "$tmp/cli-output"
if grep -Eq 'cli-(header|message)-secret|NTFY_MESSAGE=' "$tmp/cli.log"; then
    echo 'A credential or notification payload appeared in CLI diagnostics' >&2
    exit 1
fi
grep -Fq 'Subscription event received' "$tmp/cli.log"

for status in 0 7; do
    ntfy publish --trace --wait-cmd "$base/cli-command" sh -c \
        'echo cli-child-output-secret; echo cli-child-error-secret >&2; exit "$1"' \
        cli-command-argument-secret "$status" </dev/null >"$tmp/command.json" 2>>"$tmp/cli.log"
    grep -q 'cli-command-argument-secret' "$tmp/command.json"
    test "$(wc -l <"$tmp/command.json")" -eq 1
done
if ntfy publish --trace --wait-cmd "$base/cli-command" /nonexistent/cli-command-argument-secret \
    </dev/null >"$tmp/missing-command" 2>>"$tmp/cli.log"; then
    echo 'A missing command must fail' >&2
    exit 1
fi
if grep -Eq 'cli-(command-argument|child-output|child-error)-secret' "$tmp/cli.log"; then
    echo 'A command argument or child output appeared in CLI diagnostics' >&2
    exit 1
fi

asset=$(sed -n 's@.*<script type="module"[^>]* src="\(/static/media/[^"]*\.js\)".*@\1@p' "$tmp/app")
test -n "$asset"
wget -q -O "$tmp/web.js" "$base$asset"
test -s "$tmp/web.js"
if grep -Fq 'whatismyipaddress.com' "$tmp/web.js"; then
    echo 'The Web bundle still includes the third-party IP lookup' >&2
    exit 1
fi

# Exercise the authentication-enabled path; short invalid tokens return before its logger.
cat >"$tmp/auth.yml" <<YAML
listen-http: 127.0.0.1:8081
log-level: trace
auth-file: $tmp/auth.db
auth-default-access: deny-all
enable-login: true
YAML
ntfy serve --config "$tmp/auth.yml" >"$tmp/auth.log" 2>&1 &
auth_pid=$!
for attempt in $(seq 1 30); do
    if wget -q -O /dev/null http://127.0.0.1:8081/v1/health 2>/dev/null; then break; fi
    if ! kill -0 "$auth_pid" 2>/dev/null || [ "$attempt" -eq 30 ]; then exit 1; fi
    sleep 1
done
NTFY_PASSWORD=auth-password-secret ntfy user --config "$tmp/auth.yml" add audituser </dev/null >"$tmp/user.out" 2>&1 || { cat "$tmp/user.out" >&2; exit 1; }
auth_request() {
    printf '%s %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: %s\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}' "$1" "$2" "$3" |
        nc -w 5 127.0.0.1 8081
}
invalid_token=tk_00000000000000000000000000000
test "${#invalid_token}" -eq 32
auth_request GET /v1/account "Bearer $invalid_token" >"$tmp/invalid.http"
grep -q '^HTTP/1.1 401' "$tmp/invalid.http"
basic=$(printf '%s' 'audituser:auth-password-secret' | base64 | tr -d '\n')
auth_request POST /v1/account/token "Basic $basic" >"$tmp/token.http"
grep -q '^HTTP/1.1 200' "$tmp/token.http"
token=$(sed -n 's/.*"token":"\([^"]*\)".*/\1/p' "$tmp/token.http")
test "${#token}" -eq 32
auth_request GET /v1/account "Bearer $token" >"$tmp/account.http"
grep -q '^HTTP/1.1 200' "$tmp/account.http"
auth_request DELETE /v1/account/token "Bearer $token" >"$tmp/delete.http"
grep -q '^HTTP/1.1 200' "$tmp/delete.http"
auth_request GET /v1/account "Bearer $token" >"$tmp/revoked.http"
grep -q '^HTTP/1.1 401' "$tmp/revoked.http"
grep -q 'Authentication of token failed' "$tmp/auth.log"
grep -q 'Deleted token for user' "$tmp/auth.log"
if grep -Fq -e "$invalid_token" -e "$token" -e auth-password-secret "$tmp/auth.log"; then
    echo 'Authentication diagnostics exposed a credential' >&2
    exit 1
fi

echo 'ntfy authentication, health, publish/poll, Web bundle and server/CLI trace privacy checks passed'
