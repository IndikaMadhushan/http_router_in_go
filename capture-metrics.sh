#!/bin/bash
# ----------------------------------------------------------------------------
# Sample CPU and memory of a process (default: gateway listening on a port)
# plus system-wide CPU usage and load average, writing timestamped rows to a
# CSV file. Sampling stops automatically after a fixed duration, or earlier
# if the process disappears. The output can be merged into summary.csv via
# create-jmeter-summary.sh.
#
# CSV columns: timestamp, gateway_cpu_pct, gateway_rss_mb,
#              sys_cpu_user_pct, sys_cpu_sys_pct, sys_cpu_idle_pct, load_avg_1m
#
# System-wide CPU comes from one long-running `top -l 0` stream so each value
# covers an accurate sampling window. Timing uses millisecond precision, and
# gateway CPU% divides cputime deltas by the actual elapsed time.
# ----------------------------------------------------------------------------

set -u

export LC_ALL=C

default_port=8080
default_duration=900
default_interval=2
default_filename="metrics.csv"

port=$default_port
pid=""
duration=$default_duration
interval=$default_interval
filename=$default_filename

function usage() {
    echo ""
    echo "Usage: "
    echo "$0 [-p <port>] [-P <pid>] [-d <duration_s>] [-i <interval_s>] [-o <metrics.csv>] [-h]"
    echo ""
    echo "-p: Port of the process to monitor (looked up via lsof). Default: $default_port"
    echo "-P: Process ID to monitor directly. Overrides -p."
    echo "-d: Total sampling duration in seconds. Default: $default_duration"
    echo "-i: Sampling interval in seconds. Default: $default_interval"
    echo "-o: Output CSV filename. Default: $default_filename"
    echo "-h: Display this help and exit."
    echo ""
}

while getopts "p:P:d:i:o:h" opts; do
    case $opts in
    p) port=${OPTARG} ;;
    P) pid=${OPTARG} ;;
    d) duration=${OPTARG} ;;
    i) interval=${OPTARG} ;;
    o) filename=${OPTARG} ;;
    h) usage; exit 0 ;;
    \?) usage; exit 1 ;;
    esac
done

for v in "port:$port" "duration:$duration" "interval:$interval"; do
    name=${v%%:*}
    value=${v#*:}
    if [[ ! $value =~ ^[0-9]+$ ]]; then
        echo "$name must be a positive integer (got: $value)"
        exit 1
    fi
done
if [[ -n $pid && ! $pid =~ ^[0-9]+$ ]]; then
    echo "pid must be a positive integer (got: $pid)"
    exit 1
fi
if [[ -f $filename ]]; then
    echo "$filename already exists"
    exit 1
fi
if [[ $interval -lt 1 || $duration -lt 1 ]]; then
    echo "interval and duration must be at least 1 second"
    exit 1
fi

# Millisecond clock (macOS date lacks %N).
function now() {
    perl -MTime::HiRes=time -e 'printf "%.3f", time'
}

# Convert ps cputime ("M:SS.hh" or "H:MM:SS") to seconds.
function cputime_to_secs() {
    awk -F: '{s = 0; for (i = 1; i <= NF; i++) s = s * 60 + $i; printf "%.3f", s}' <<<"$1"
}

# Resolve the PID(s): either the fixed one from -P or whoever listens on the port.
function resolve_pids() {
    if [[ -n $pid ]]; then
        echo "$pid"
    else
        lsof -ti tcp:"$port" -sTCP:LISTEN 2>/dev/null
    fi
}

if [[ -z $(resolve_pids) ]]; then
    if [[ -n $pid ]]; then
        echo "No such process: $pid"
    else
        echo "No process listening on port $port"
    fi
    exit 1
fi

tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/capture-metrics.XXXXXX")
stream="${tmpdir}/top_stream.txt"
/usr/bin/top -l 0 -s "$interval" -n 0 2>/dev/null | grep --line-buffered '^CPU usage' >"$stream" &
top_pid=$!
trap 'kill "$top_pid" 2>/dev/null; rm -rf "$tmpdir"' EXIT

echo "Sampling every ${interval}s for ${duration}s -> $filename"

echo "timestamp,gateway_cpu_pct,gateway_rss_mb,sys_cpu_user_pct,sys_cpu_sys_pct,sys_cpu_idle_pct,load_avg_1m" >"$filename"

# Latest unread "CPU usage" line from the top stream, if any.
consumed_lines=0
sys_user=""
sys_sys=""
sys_idle=""
function poll_system_cpu() {
    local total line
    total=$(wc -l <"$stream" | tr -d ' ')
    if [[ $total -gt $consumed_lines ]]; then
        line=$(tail -n 1 "$stream")
        consumed_lines=$total
        read -r sys_user sys_sys sys_idle <<<"$(awk '{gsub(/%/, ""); print $3, $5, $7}' <<<"$line")"
    fi
}

start=$(now)
end_wk=$(awk -v s="$start" -v d="$duration" 'BEGIN {printf "%.3f", s + d}')
next_tick=$(awk -v s="$start" -v iv="$interval" 'BEGIN {printf "%.3f", s + iv}')
prev_cputime=""
prev_ts=""
samples=0

while :; do
    ts=$(now)
    if awk -v t="$ts" -v e="$end_wk" 'BEGIN {exit !(t >= e)}'; then
        break
    fi

    # ---- Gateway CPU / memory ----
    gw_cpu=""
    gw_rss=""
    total_rss_kb=0
    total_ct=""
    found=false
    for proc_pid in $(resolve_pids); do
        stats=$(/bin/ps -o cputime= -o rss= -p "$proc_pid" 2>/dev/null) || continue
        [[ -z $stats ]] && continue
        ct=$(awk '{print $1}' <<<"$stats")
        rss=$(awk '{print $2}' <<<"$stats")
        total_rss_kb=$((total_rss_kb + rss))
        ct_secs=$(cputime_to_secs "$ct")
        if [[ -z $total_ct ]]; then
            total_ct=$ct_secs
        else
            total_ct=$(awk -v a="$total_ct" -v b="$ct_secs" 'BEGIN {printf "%.3f", a + b}')
        fi
        found=true
    done

    if [[ $found == true ]]; then
        gw_rss=$(awk -v kb="$total_rss_kb" 'BEGIN {printf "%.0f", kb / 1024}')
        if [[ -n $prev_cputime && -n $prev_ts ]]; then
            pct=$(awk -v a="$total_ct" -v b="$prev_cputime" -v t="$ts" -v p="$prev_ts" \
                'BEGIN {r = (a - b) / (t - p) * 100; printf "%.1f", (r >= 0 ? r : -1)}')
            if [[ $(awk -v v="$pct" 'BEGIN {print (v < 0)}') == 1 ]]; then
                prev_cputime=""   # process restarted between samples; resync
            else
                gw_cpu=$pct
            fi
        fi
        [[ -n $gw_cpu ]] && prev_cputime=$total_ct
        [[ -z $prev_cputime && -n $total_ct ]] && prev_cputime=$total_ct
        prev_ts=$ts
    else
        prev_cputime=""
        prev_ts=""
    fi

    # ---- System-wide CPU + load average ----
    poll_system_cpu
    load1=$(sysctl -n vm.loadavg 2>/dev/null | awk -F'[ {}]+' '{print $2}')

    echo "$(date +%s),${gw_cpu},${gw_rss},${sys_user:-},${sys_sys:-},${sys_idle:-},${load1}" >>"$filename"
    samples=$((samples + 1))

    # Catch up the schedule if a tick overshot, then sleep out the remainder.
    while awk -v n="$next_tick" -v t="$(now)" 'BEGIN {exit !(n <= t)}'; do
        next_tick=$(awk -v n="$next_tick" -v iv="$interval" 'BEGIN {printf "%.3f", n + iv}')
    done
    remain=$(awk -v n="$next_tick" -v t="$(now)" 'BEGIN {printf "%.3f", n - t}')
    awk -v r="$remain" 'BEGIN {exit !(r > 0)}' && sleep "$remain"
done

echo "Wrote $samples samples to $filename."

