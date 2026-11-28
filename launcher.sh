#!/usr/bin/env bash
# launcher.sh — start echoeye from releases/current with the guard of
# DECISIONS.md §5 (binary-releases).
#
# The daemon switches `current` to the candidate and restarts the unit. If
# the candidate crashes BEFORE main, the health gate never ran and the
# daemon cannot count it — this script is the one that notices: every start
# with a live `releases/.pending` marker increments `releases/.attempt`,
# and from the second attempt on `current` is switched back to `previous`
# BEFORE the exec. The markers are left alone: the daemon removes them when
# it starts on the previous release.
#
# Working directory is the directory of this script (the unit's
# WorkingDirectory), never the caller's cwd. Errors are handled explicitly,
# so no `set -e`; an unset variable is an error (`set -u`).

set -u

bin=echoeye

fail() {
    echo "launcher: $*" >&2
    exit 1
}

self=$(readlink -f "$0") || fail "cannot resolve $0"
here=$(dirname "$self") || fail "cannot resolve the script directory"
cd "$here" || fail "cannot cd to $here"

# 1. Resolve `current`. `readlink -f` prints a path for a missing or
#    dangling link too, so the binary is checked for real: starting blind
#    is worse than staying down with a message.
cur=$(readlink -f releases/current) || fail "releases/current is missing or broken"
[ -n "$cur" ] || fail "releases/current is missing or broken"
[ -x "$cur/$bin" ] || fail "no executable $cur/$bin: releases/current is broken"

if [ ! -f releases/.pending ]; then
    # 2. Normal start, no candidate marker: the counter must not pile up
    #    over ordinary restarts.
    rm -f releases/.attempt || fail "cannot remove releases/.attempt"
else
    # 3. Candidate start: count it BEFORE the binary runs. The counter is
    #    written only here, tmp + mv, like every other file of the guard.
    n=$(cat releases/.attempt 2>/dev/null || echo 0)
    case "$n" in
        ''|*[!0-9]*) fail "releases/.attempt is not a number: '$n'" ;;
    esac
    n=$(( n + 1 ))
    echo "$n" > releases/.attempt.tmp || fail "cannot write releases/.attempt.tmp"
    mv -f releases/.attempt.tmp releases/.attempt || fail "cannot move releases/.attempt.tmp"
    if [ "$n" -ge 2 ]; then
        # 4. Second attempt: the candidate does not come up — switch
        #    `current` back to `previous` before the exec (temp link +
        #    mv -T: one rename, like the daemon's switch_current). No
        #    previous release → stop and say so: nothing to fall back to.
        prev=$(readlink -f releases/previous) || prev=
        [ -n "$prev" ] && [ -x "$prev/$bin" ] \
            || fail "candidate failed before main $n times and there is no previous release to fall back to"
        ln -sfn "$prev" releases/.current.tmp || fail "cannot create releases/.current.tmp"
        mv -Tf releases/.current.tmp releases/current || fail "cannot switch releases/current to previous"
        cur=$(readlink -f releases/current) || fail "releases/current is missing after the switch"
    fi
fi

# 5. exec: the pid stays, the unit's arguments ("run .") go through as is.
exec "$cur/$bin" "$@"
