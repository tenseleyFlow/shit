# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Shared helpers for the DR smoke matrix.
#
# Sources from a per-tool script (e.g. tests/smoke/apt.sh). Stays
# POSIX-ish but uses bash for arrays. Designed to run on a fresh
# GitHub Actions runner with sudo available.
#
# Conventions:
# - SHIT_SMOKE_TMP — root tempdir for this run; one per smoke job.
# - shitd runs in the foreground in the background (yes, bash) with
#   XDG_* overrides pointing into SHIT_SMOKE_TMP.
# - State dir: $XDG_STATE_HOME/shit (per config.rs::default_state_dir).
# - Ctl socket: $XDG_RUNTIME_DIR/shit-ctl.sock (per the helper's default).
# - Hook socket: $XDG_RUNTIME_DIR/shit-hook.sock.

set -euo pipefail

: "${SHIT_REPO_ROOT:?must be set to the repo root}"
: "${SHIT_SMOKE_BIN_DIR:=${SHIT_REPO_ROOT}/target/release}"

# Per-run tempdir. Cleaned by smoke_cleanup on exit.
SHIT_SMOKE_TMP="$(mktemp -d -t shit-smoke.XXXXXX)"
export XDG_STATE_HOME="${SHIT_SMOKE_TMP}/state"
export XDG_RUNTIME_DIR="${SHIT_SMOKE_TMP}/runtime"
export XDG_CONFIG_HOME="${SHIT_SMOKE_TMP}/config"
mkdir -p "${XDG_STATE_HOME}" "${XDG_RUNTIME_DIR}" "${XDG_CONFIG_HOME}"
chmod 0700 "${XDG_RUNTIME_DIR}"

SHIT_INDEX_DB="${XDG_STATE_HOME}/shit/index.sqlite"
SHIT_CTL_SOCK="${XDG_RUNTIME_DIR}/shit-ctl.sock"
# Matches shitd::config::default_hook_socket_path when XDG_RUNTIME_DIR
# is set: `${XDG_RUNTIME_DIR}/shit.sock` (no `-hook` infix).
SHIT_HOOK_SOCK="${XDG_RUNTIME_DIR}/shit.sock"
SHITD_PID=""

# Append every started bg process into here; smoke_cleanup kills them.
SHIT_SMOKE_PIDS=()
# Helper pids spawned under this smoke's shitd; reaped at stop.
SHIT_HELPER_PIDS=()

smoke_log() {
    printf '[smoke %s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2
}

smoke_fail() {
    smoke_log "FAIL: $*"
    # Stop the daemon so its tracing-appender's WorkerGuard drops
    # and the JSON log is fully flushed to disk. Then dump it so the
    # failure surfaces the daemon-side breadcrumbs.
    smoke_stop_shitd || true
    smoke_dump_daemon_logs
    exit 1
}

# Dump the daemon's rolling JSON log on failure. The `info`-level
# breadcrumbs the daemon emits (`pkg-event Pre stashed by command`,
# `net-pre stashed`, etc.) land only here, not in shitd.log.
smoke_dump_daemon_logs() {
    local log_dir="${XDG_STATE_HOME}/shit/log"
    if [ -d "${log_dir}" ]; then
        smoke_log "daemon JSON log:"
        find "${log_dir}" -name 'daemon.jsonl*' -type f -print 2>/dev/null \
            | while read -r f; do
                echo "    --- ${f} ---" >&2
                tail -100 "${f}" 2>/dev/null | sed 's/^/    /' >&2 || true
            done
    fi
    # shitd.log carries the helper's stderr (helper inherits the
    # daemon's fd 2). Helper-side tracing — kqueue dispatch, dir-diff,
    # symlink-target decisions — only lands here, NOT in the daemon
    # JSON log. Dump the tail on failure so CI surfaces it.
    if [ -f "${SHIT_SMOKE_TMP}/shitd.log" ]; then
        smoke_log "shitd.log (stdout/stderr, includes helper tracing):"
        echo "    --- ${SHIT_SMOKE_TMP}/shitd.log ---" >&2
        tail -200 "${SHIT_SMOKE_TMP}/shitd.log" 2>/dev/null | sed 's/^/    /' >&2 || true
    fi
}

# Print the pids of every descendant of $1 (children, grandchildren, ...).
# Uses pgrep -P, available on Linux, FreeBSD and macOS. Scoping by parent
# pid keeps concurrent smokes on one host from touching each other's
# helpers (a host-wide `pkill -f shit-helper` did, see issue 207).
smoke_descendants() {
    local parent="$1" child
    for child in $(pgrep -P "${parent}" 2>/dev/null || true); do
        printf '%s\n' "${child}"
        smoke_descendants "${child}"
    done
}

# Record this smoke's own shit-helper pids (descendants of shitd whose
# command name is shit-helper) into SHIT_HELPER_PIDS. Called while shitd
# is still alive, since an orphaned helper is reparented away from it.
smoke_snapshot_helpers() {
    [ -n "${SHITD_PID:-}" ] || return 0
    local pid comm
    for pid in $(smoke_descendants "${SHITD_PID}"); do
        comm="$(ps -p "${pid}" -o comm= 2>/dev/null || true)"
        case "${comm##*/}" in
            shit-helper*)
                case " ${SHIT_HELPER_PIDS[*]:-} " in
                    *" ${pid} "*) ;;
                    *) SHIT_HELPER_PIDS+=("${pid}") ;;
                esac
                ;;
        esac
    done
}

# Sweep orphaned helpers exec'd from this smoke's own bin dir. Two
# mechanisms keep helpers from leaking, each covering a gap in the other:
#  1. pid reaping (smoke_snapshot_helpers): exact, so concurrent smokes on
#     one host never touch each other's helper (issue 207).
#  2. this path-anchored sweep: catches orphans that pid tracking misses,
#     e.g. shitd was SIGKILLed or timed out before the snapshot ran and the
#     helper was reparented away. An orphan keeps its BPF LSM programs
#     attached and steals events from the next smoke, producing flaky
#     "timed out waiting for event" failures on the self-hosted LSM runner.
# The pattern matches the helper's argv[0] (shitd execs the path it was
# given, SHIT_HELPER_BIN=${SHIT_SMOKE_BIN_DIR}/shit-helper), anchored at both
# ends so another worktree's bin dir sharing a prefix does not match.
# Lanes use separate bin dirs; CI shares one dir per job, where the sweep
# clears orphans left by earlier smokes.
smoke_sweep_helpers() {
    local d esc
    for d in "$(cd "${SHIT_SMOKE_BIN_DIR}" 2>/dev/null && pwd -P || true)" "${SHIT_SMOKE_BIN_DIR}"; do
        [ -n "${d}" ] || continue
        esc="$(printf '%s' "${d}" | sed 's/[][\\.^$*+?(){}|]/\\&/g')"
        pkill -KILL -f "^${esc}/shit-helper( |\$)" 2>/dev/null || true
    done
}

# Start shitd in the background. Blocks until the ctl socket appears
# (or 10s have passed, at which point we bail).
smoke_start_shitd() {
    local shitd="${SHIT_SMOKE_BIN_DIR}/shitd"
    if [ ! -x "${shitd}" ]; then
        smoke_fail "shitd binary missing at ${shitd}"
    fi
    smoke_sweep_helpers
    # Brief settle for the kernel to detach an orphan's BPF links.
    sleep 0.1
    smoke_log "starting shitd (state=${XDG_STATE_HOME}/shit)"
    # Pin RUST_LOG=debug for the daemon so per-tier handlers' debug
    # breadcrumbs (`net-pre stashed`, `svc-pre stashed`, etc.) land
    # in the JSON log — they're the most reliable signal that a
    # helper-side send_event reached the daemon at all.
    # `</dev/null` is load-bearing under cross-platform-actions
    # FreeBSD VMs: without it, shitd inherits the smoke shell's
    # stdin, shit-helper inherits it from shitd, and the SSH session
    # the CI action runs over waits for every fd-holder to close
    # before terminating — surfacing as a 5-minute hang at smoke
    # exit. Local interactive ssh hides this because the terminal
    # fd is implicitly closed when the user closes the session.
    RUST_LOG="${SHIT_SMOKE_RUST_LOG:-debug}" \
        "${shitd}" --foreground \
        </dev/null \
        >"${SHIT_SMOKE_TMP}/shitd.log" 2>&1 &
    SHITD_PID=$!
    SHIT_SMOKE_PIDS+=("${SHITD_PID}")
    for _ in $(seq 1 100); do
        if [ -S "${SHIT_CTL_SOCK}" ]; then
            smoke_log "shitd ctl socket up (pid=${SHITD_PID})"
            return 0
        fi
        sleep 0.1
    done
    smoke_log "shitd log:"
    sed 's/^/    /' "${SHIT_SMOKE_TMP}/shitd.log" >&2 || true
    smoke_fail "shitd ctl socket never appeared at ${SHIT_CTL_SOCK}"
}

# Block until the LSM tier's BPF programs are loaded + readers spawned.
# Required after PreExec on LSM-pinned smokes: the helper's BPF load
# is asynchronous wrt the daemon's PreExec ack, and on a cold start
# (no kernel BTF cache, slow I/O) the helper takes ~700-1000 ms to
# attach all 6 hooks. If the smoke's mutating command runs before
# the hooks are live, the kernel processes the operation without
# firing any of our LSM programs and no FilePreImage event is ever
# captured -- see AR00.5 forensics in .docs/audits/ar00-runner-ops.md.
#
# We poll the shitd log for the helper's INFO line
# "ebpf-lsm readers spawned: ..." which is emitted exactly once after
# all hooks are attached. Falls back to a 3-second cap so a missed
# signal doesn't hang the smoke indefinitely (smoke_fail still gets
# a chance to fire).

# AU09 — four-step graceful shutdown:
#   (1) `shit doctor --shutdown-daemon` via the ctl socket.
#   (2) SIGTERM after the ctl path's 2s grace window.
#   (3) SIGKILL after another 1s.
#   (4) verify via `kill -0`; log ZOMBIE + return non-zero on survival.
# The pre-AU09 instrumentation (B04.6c) is preserved: every transition
# logs a timestamped breadcrumb so cross-platform-actions runs can be
# reconstructed from the captured stderr alone.
smoke_stop_shitd() {
    local zombie=0
    local shit_bin="${SHIT_SMOKE_BIN_DIR}/shit"
    printf '[stop-shitd %s] enter (SHITD_PID=%s)\n' "$(date -u +%H:%M:%S)" "${SHITD_PID:-unset}" >&2
    # Remember our helper before shitd goes away and orphans it.
    smoke_snapshot_helpers

    if [ -z "${SHITD_PID:-}" ] || ! kill -0 "${SHITD_PID}" 2>/dev/null; then
        printf '[stop-shitd %s] not alive (no SHITD_PID or kill -0 failed)\n' "$(date -u +%H:%M:%S)" >&2
    else
        local i
        # Step 1 — graceful ctl-shutdown. `shit doctor --shutdown-daemon`
        # is idempotent (exits 0 whether the daemon acked or was already
        # gone), so we treat its non-zero return as advisory and fall
        # through to SIGTERM regardless.
        if [ -x "${shit_bin}" ]; then
            printf '[stop-shitd %s] step1 ctl-shutdown\n' "$(date -u +%H:%M:%S)" >&2
            "${shit_bin}" doctor --shutdown-daemon >&2 2>&1 || \
                printf '[stop-shitd %s] step1 ctl non-zero (advisory)\n' "$(date -u +%H:%M:%S)" >&2
            for i in $(seq 1 20); do
                kill -0 "${SHITD_PID}" 2>/dev/null || \
                    { printf '[stop-shitd %s] step1 gone after ctl (i=%d)\n' "$(date -u +%H:%M:%S)" "${i}" >&2; break; }
                sleep 0.1
            done
        else
            printf '[stop-shitd %s] step1 skipped (no shit bin at %s)\n' "$(date -u +%H:%M:%S)" "${shit_bin}" >&2
        fi

        # Step 2 — SIGTERM.
        if kill -0 "${SHITD_PID}" 2>/dev/null; then
            printf '[stop-shitd %s] step2 SIGTERM\n' "$(date -u +%H:%M:%S)" >&2
            kill -TERM "${SHITD_PID}" 2>/dev/null || true
            for i in $(seq 1 10); do
                kill -0 "${SHITD_PID}" 2>/dev/null || \
                    { printf '[stop-shitd %s] step2 gone after TERM (i=%d)\n' "$(date -u +%H:%M:%S)" "${i}" >&2; break; }
                sleep 0.1
            done
        fi

        # Step 3 — SIGKILL.
        if kill -0 "${SHITD_PID}" 2>/dev/null; then
            printf '[stop-shitd %s] step3 SIGKILL\n' "$(date -u +%H:%M:%S)" >&2
            kill -KILL "${SHITD_PID}" 2>/dev/null || true
            for i in $(seq 1 10); do
                kill -0 "${SHITD_PID}" 2>/dev/null || \
                    { printf '[stop-shitd %s] step3 gone after KILL (i=%d)\n' "$(date -u +%H:%M:%S)" "${i}" >&2; break; }
                sleep 0.1
            done
        fi

        # Step 4 — verify. Zombie ⇒ non-zero return; callers that care
        # (the graceful-shutdown smoke) check it. smoke_cleanup wraps
        # `|| true` because it must remain idempotent.
        if kill -0 "${SHITD_PID}" 2>/dev/null; then
            zombie=1
            printf '[stop-shitd %s] ZOMBIE — pid %s alive after ctl+TERM+KILL\n' "$(date -u +%H:%M:%S)" "${SHITD_PID}" >&2
            if command -v procstat >/dev/null 2>&1; then
                procstat -k "${SHITD_PID}" 2>&1 | sed 's/^/  /' >&2 || true
            fi
            ps -o pid,stat,wchan,command -p "${SHITD_PID}" 2>&1 | sed 's/^/  /' >&2 || true
        fi
    fi
    # Reap any orphaned shit-helper subprocesses. shitd spawns
    # shit-helper as a child on handshake; if shitd dies via SIGKILL
    # before completing graceful teardown, the helper may briefly
    # outlive its parent. On the cross-platform-actions FreeBSD VM,
    # an orphaned helper keeps bash's exit blocked (the SSH session
    # waits for tty-fd-sharing processes). Wait for `wait` to reap
    # the shitd job, then kill the helper pids recorded above
    # (not by name: other smokes on the host have helpers of their own).
    printf '[stop-shitd %s] before wait\n' "$(date -u +%H:%M:%S)" >&2
    wait "${SHITD_PID}" 2>/dev/null || true
    printf '[stop-shitd %s] after wait; reaping own helpers (%s)\n' "$(date -u +%H:%M:%S)" "${SHIT_HELPER_PIDS[*]:-none}" >&2
    if [ "${#SHIT_HELPER_PIDS[@]}" -gt 0 ]; then
        local hp
        for hp in "${SHIT_HELPER_PIDS[@]}"; do
            kill -KILL "${hp}" 2>/dev/null || true
        done
    fi
    smoke_sweep_helpers
    printf '[stop-shitd %s] return (zombie=%d)\n' "$(date -u +%H:%M:%S)" "${zombie}" >&2
    return "${zombie}"
}

# B6 - the ZFS snapshots this smoke's daemon took. They back undo
# until the command is pruned, so a stopped daemon leaves them; the
# smoke's state dir (and so their owner) goes away with the smoke.
smoke_zfs_snapshots() {
    local identities="${XDG_STATE_HOME}/shit/zfs-snapshot-identities"
    local record dataset guid snap
    [ -x /sbin/zfs ] && [ -d "${identities}" ] || return 0
    for record in "${identities}"/shitd-*; do
        [ -f "${record}" ] || continue
        IFS=$'\t' read -r dataset guid < "${record}" || continue
        snap="${dataset}@${record##*/}"
        if [ -n "${guid}" ] && [ "$(/sbin/zfs get -Hp -o value guid "${snap}" 2>/dev/null)" = "${guid}" ]; then
            printf '%s\n' "${snap}"
        fi
    done
}

smoke_release_zfs_snapshots() {
    local snap
    for snap in $(smoke_zfs_snapshots); do
        /sbin/zfs destroy "${snap}" 2>/dev/null \
            || printf '[cleanup %s] could not destroy %s\n' "$(date -u +%H:%M:%S)" "${snap}" >&2
    done
}

smoke_cleanup() {
    local prior_rc=$?
    local rc="${1:-${prior_rc}}"
    printf '[cleanup %s] enter (rc=%d)\n' "$(date -u +%H:%M:%S)" "${rc}" >&2
    # AU09 — smoke_stop_shitd returns non-zero on a zombie daemon; in
    # cleanup we always continue (the original exit code drives the
    # smoke's final disposition, not the cleanup's).
    smoke_stop_shitd || true
    smoke_release_zfs_snapshots
    printf '[cleanup %s] smoke_stop_shitd returned; iterating SHIT_SMOKE_PIDS\n' "$(date -u +%H:%M:%S)" >&2
    # Iterate guarded: precondition-skip paths exit before populating
    # the array, and `set -u` would explode on `"${arr[@]}"` then.
    if [ "${#SHIT_SMOKE_PIDS[@]}" -gt 0 ]; then
        for pid in "${SHIT_SMOKE_PIDS[@]}"; do
            kill -KILL "${pid}" 2>/dev/null || true
        done
    fi
    printf '[cleanup %s] SHIT_SMOKE_PIDS killed; about to rm -rf tmpdir\n' "$(date -u +%H:%M:%S)" >&2
    if [ "${SMOKE_KEEP_TMP:-0}" != "1" ]; then
        # Time-bound the rm so a stuck filesystem (open helper fd, an
        # active kqueue watch still being torn down) can't block bash
        # from exiting. If rm doesn't finish in 5 sec, give up — the
        # CI runner reclaims the FS anyway.
        if command -v timeout >/dev/null 2>&1; then
            timeout 5 rm -rf "${SHIT_SMOKE_TMP}" 2>&1 \
                || printf '[cleanup %s] rm timed-out or errored on %s — leaking tmpdir\n' "$(date -u +%H:%M:%S)" "${SHIT_SMOKE_TMP}" >&2
        else
            rm -rf "${SHIT_SMOKE_TMP}"
        fi
    else
        smoke_log "SMOKE_KEEP_TMP=1; tmpdir preserved at ${SHIT_SMOKE_TMP}"
    fi
    printf '[cleanup %s] rm done; sampling exit-time state (rc=%d)\n' "$(date -u +%H:%M:%S)" "${rc}" >&2
    # === B04.6c FINAL-EXIT INSTRUMENTATION ===
    # All other smokes hit `exit $rc` here and bash terminates within
    # ms. service-restart on cross-platform-actions FBSD hangs at the
    # exit call itself. Dump open fds + any shit-* process state +
    # any process referencing the tmpdir.
    printf '[cleanup %s] open fds for $$=%s (procstat -f):\n' "$(date -u +%H:%M:%S)" "$$" >&2
    procstat -f $$ 2>&1 | sed 's/^/  /' >&2 || true
    printf '[cleanup %s] any shit-* processes anywhere:\n' "$(date -u +%H:%M:%S)" >&2
    pgrep -lf 'shit' 2>&1 | sed 's/^/  /' >&2 || echo "  (none)" >&2
    printf '[cleanup %s] doas processes anywhere:\n' "$(date -u +%H:%M:%S)" >&2
    pgrep -lf 'doas' 2>&1 | sed 's/^/  /' >&2 || echo "  (none)" >&2
    printf '[cleanup %s] cron processes anywhere:\n' "$(date -u +%H:%M:%S)" >&2
    pgrep -lf 'cron' 2>&1 | sed 's/^/  /' >&2 || echo "  (none)" >&2
    # If cron is alive, dump ITS open fds — confirms whether it's
    # the one holding bash's stdout/stderr pipe. `|| true` matters:
    # macOS bash 3.2 + `set -e` + `set -o pipefail` aborts the
    # script on command-substitution-failure-in-assignment when
    # pgrep finds no match (it pipes to head whose exit-0 normally
    # papers over the failure, but pipefail surfaces pgrep's exit-1).
    cron_pid=$(pgrep -x cron 2>/dev/null | head -1 || true)
    if [ -n "${cron_pid}" ]; then
        printf '[cleanup %s] cron(%s) open fds:\n' "$(date -u +%H:%M:%S)" "${cron_pid}" >&2
        procstat -f "${cron_pid}" 2>&1 | sed 's/^/  /' >&2 || true
    fi
    # Safety-net: if `exit $rc` hangs (FBSD CI fd-inheritance quirk
    # we couldn't isolate), force-kill bash in 10 sec. Plain
    # backgrounded subshell — `setsid` isn't in FreeBSD base; using
    # it silently fails on the CI VM. The other smokes exit cleanly
    # with this exact arm pattern, proving the subshell doesn't pin
    # bash at exit. PID-reuse-safe: re-check PID's comm+ppid before
    # killing — otherwise the PID was freed by clean exit and reused.
    target_pid=$$
    target_ppid=$PPID
    safety_net_log="/tmp/safety-net.${target_pid}.log"
    (
        sleep 10
        cur_comm=$(ps -p "${target_pid}" -o comm= 2>/dev/null || true)
        cur_ppid=$(ps -p "${target_pid}" -o ppid= 2>/dev/null | tr -d ' ' || true)
        {
            echo "[safety-net $(date -u +%H:%M:%S)] woke up: comm='${cur_comm}' ppid='${cur_ppid}' (want bash/${target_ppid})"
            if [ "${cur_comm##*/}" = "bash" ] && [ "${cur_ppid}" = "${target_ppid}" ]; then
                echo "[safety-net $(date -u +%H:%M:%S)] FIRING SIGKILL on pid=${target_pid}"
                kill -KILL "${target_pid}" 2>&1
            else
                echo "[safety-net $(date -u +%H:%M:%S)] skip — PID's identity changed"
            fi
        } >>"${safety_net_log}" 2>&1
    ) </dev/null >/dev/null 2>&1 &
    disown 2>/dev/null || true
    printf '[cleanup %s] safety-net armed (pid=%d ppid=%d, 10 sec); about to exit %d\n' \
        "$(date -u +%H:%M:%S)" "${target_pid}" "${target_ppid}" "${rc}" >&2
    exit "${rc}"
}
trap smoke_cleanup EXIT

# Locate the sqlite3 binary. NixOS doesn't ship sqlite3 at any default
# user-PATH location; the binary is somewhere under /nix/store/. PATH
# discovery first, nix-store fallback, env-var override last (operator
# can set SHIT_SMOKE_SQLITE3 in the runner if neither finds it).
smoke_resolve_sqlite3() {
    if [ -n "${SHIT_SMOKE_SQLITE3:-}" ] && [ -x "${SHIT_SMOKE_SQLITE3}" ]; then
        echo "${SHIT_SMOKE_SQLITE3}"
        return 0
    fi
    if command -v sqlite3 >/dev/null 2>&1; then
        command -v sqlite3
        return 0
    fi
    # NixOS: pick the first sqlite3 binary in the store. Multiple
    # generations may coexist; any of them is fine for our read-only
    # query path.
    if [ -d /nix/store ]; then
        local s
        s="$(find /nix/store -maxdepth 4 -name sqlite3 -type f -executable 2>/dev/null | head -1)"
        if [ -n "${s}" ]; then
            echo "${s}"
            return 0
        fi
    fi
    return 1
}

# Run a sqlite query against the index db. Returns stdout; non-zero
# exit means the file doesn't exist yet (the daemon hasn't initialized
# its db) or the query failed.
smoke_journal_query() {
    if [ ! -f "${SHIT_INDEX_DB}" ]; then
        return 1
    fi
    local s
    s="$(smoke_resolve_sqlite3)" || {
        smoke_log "WARN: sqlite3 not found on PATH and not in /nix/store"
        return 1
    }
    "${s}" -readonly "${SHIT_INDEX_DB}" "$@"
}

# Count rows in the events table matching `WHERE <predicate>`. Returns
# the count via stdout; on error prints 0.
smoke_journal_count() {
    local predicate="${1:-1=1}"
    local count
    if ! count="$(smoke_journal_query "SELECT COUNT(*) FROM events WHERE ${predicate};")"; then
        printf '0'
        return
    fi
    printf '%s' "${count}"
}

# Poll the journal for up to `timeout_secs` seconds, waiting for the
# event count under `predicate` to reach at least `min`. Exits with
# success when satisfied, failure when the timeout expires.
smoke_wait_for_event() {
    local predicate="$1"
    local min="${2:-1}"
    local timeout="${3:-10}"
    local elapsed=0
    while [ "${elapsed}" -lt $((timeout * 10)) ]; do
        local n
        n="$(smoke_journal_count "${predicate}")"
        if [ "${n}" -ge "${min}" ]; then
            smoke_log "journal: ${n} events matching '${predicate}' (>= ${min})"
            return 0
        fi
        sleep 0.1
        elapsed=$((elapsed + 1))
    done
    smoke_log "journal contents:"
    smoke_journal_query "SELECT id, discriminant, path FROM events;" 2>/dev/null \
        | sed 's/^/    /' >&2 || true
    smoke_log "shitd log:"
    sed 's/^/    /' "${SHIT_SMOKE_TMP}/shitd.log" >&2 || true
    smoke_fail "timed out waiting for ${min}+ events matching '${predicate}'"
}

# AU15 — assert that running `shit undo` for a refused class
# produces the expected refusal output: exit non-zero, log
# contains "Refused"/"out of scope" wording, log names the
# class. Pre-AU26 the refuse-list catalog was unreachable at
# runtime; this helper validates the wire is alive end-to-end.
#
# Args:
#   $1 = class name (e.g. "remote-push") — must match
#        crates/shit-planner/src/refuse.rs::CATALOG[].class.
#   $2 = cmdline to feed PreExec via --cmdline. Must be one
#        of the catalog patterns for that class (e.g.
#        "git push origin main" for remote-push).
#
# Assumes:
#   - `smoke_start_shitd` has been called.
#   - $SHIT_BIN, $SHIT_HOOK_SOCK are set.
#   - cwd is somewhere safe (the smoke's scratch dir).
#
# Side effects:
#   - Sends one full SessionOpen → PreExec → PostExec →
#     SessionClose cycle with seq=1.
#   - Runs `shit undo --yes` and tees the log to
#     $SHIT_SMOKE_TMP/undo-${class}.log.
#   - Calls smoke_fail on any mismatch.
smoke_refuse_assert() {
    local class="$1"
    local cmdline="$2"
    if [ -z "${class}" ] || [ -z "${cmdline}" ]; then
        smoke_fail "smoke_refuse_assert: usage <class> <cmdline>"
    fi
    local session
    session="$(python3 -c 'import uuid; print(uuid.uuid4())')"
    local pid="$$"
    local log="${SHIT_SMOKE_TMP}/undo-${class}.log"

    "${SHIT_BIN}" hook-send session-open \
        --session "${session}" --pid "${pid}" --shell bash \
        --tty "$(tty 2>/dev/null || echo /dev/null)" \
        --sock "${SHIT_HOOK_SOCK}"
    "${SHIT_BIN}" hook-send pre-exec \
        --session "${session}" --seq 1 --pid "${pid}" \
        --cwd "$(pwd)" --shell bash --depth 1 \
        --cmdline "${cmdline}" \
        --sock "${SHIT_HOOK_SOCK}"
    "${SHIT_BIN}" hook-send post-exec \
        --session "${session}" --seq 1 --exit-code 0 \
        --sock "${SHIT_HOOK_SOCK}"

    smoke_log "running: shit undo --yes (refused class=${class}, cmdline='${cmdline}')"
    local rc=0
    "${SHIT_BIN}" undo --yes 2>&1 | tee "${log}" || rc=$?

    if [ "${rc}" -eq 0 ]; then
        sed 's/^/    /' "${log}" >&2
        smoke_fail "shit undo exited 0 for refused class=${class}; refusal didn't fire"
    fi
    if ! grep -qiE "refuse|out of scope" "${log}"; then
        sed 's/^/    /' "${log}" >&2
        smoke_fail "shit undo for ${class} exited ${rc} but log doesn't mention refuse / out of scope"
    fi
    if ! grep -qF "${class}" "${log}"; then
        sed 's/^/    /' "${log}" >&2
        smoke_fail "shit undo for ${class} exited ${rc} but log doesn't name the class"
    fi

    "${SHIT_BIN}" hook-send session-close \
        --session "${session}" --sock "${SHIT_HOOK_SOCK}"

    smoke_log "refused as expected: class=${class}, exit=${rc}"
}

# Print every CaptureRefused row to stderr: seq, path, and the readable
# strings of its postcard payload (class, path, detail). Fails the smoke
# if the query or the decode fails, so a schema change cannot turn the
# dump into silence.
smoke_dump_refusals() {
    local rows decoded
    if ! rows="$(smoke_journal_query "SELECT seq, path, hex(payload) FROM events WHERE discriminant = 'CaptureRefused';")"; then
        smoke_fail "CaptureRefused dump query failed against ${SHIT_INDEX_DB}"
    fi
    if ! decoded="$(printf '%s\n' "${rows}" | python3 -c '
import re, sys
for line in sys.stdin:
    line = line.rstrip("\n")
    if not line:
        continue
    seq, path, payload = line.split("|", 2)
    runs = [m.decode() for m in re.findall(rb"[ -~]{4,}", bytes.fromhex(payload))]
    print(seq, path, " / ".join(runs))
')"; then
        smoke_fail "CaptureRefused dump could not decode the payload column"
    fi
    printf '%s\n' "${decoded}" | sed 's/^/    refused: /' >&2
}
