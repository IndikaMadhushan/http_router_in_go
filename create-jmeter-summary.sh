#!/bin/bash
# ----------------------------------------------------------------------------
# Create a summary report (CSV) directly from JMeter JTL result files.
#
# Extracts the same JMeter metrics as the WSO2 performance summary script:
# sample/error counts, throughput, response time average, standard deviation,
# min/max, 75th-99.9th percentiles and received/sent transfer rates.
# One row is written per request label, plus an aggregate "Total" row.
# ----------------------------------------------------------------------------

set -eu -o pipefail

export LC_ALL=C

default_input="results.jtl"
default_filename="summary.csv"
input="$default_input"
filename="$default_filename"

function usage() {
    echo ""
    echo "Usage: "
    echo "$0 [-i <results.jtl>] [-o <summary.csv>] [-h]"
    echo ""
    echo "-i: Input JMeter JTL results file. Default: $default_input"
    echo "-o: Output CSV filename. Default: $default_filename"
    echo "-h: Display this help and exit."
    echo ""
}

while getopts "i:o:h" opts; do
    case $opts in
    i)
        input=${OPTARG}
        ;;
    o)
        filename=${OPTARG}
        ;;
    h)
        usage
        exit 0
        ;;
    \?)
        usage
        exit 1
        ;;
    esac
done

if [[ ! -f $input ]]; then
    echo "Input file not found: $input"
    exit 1
fi

if [[ -f $filename ]]; then
    echo "$filename already exists"
    exit 1
fi

tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/jmeter-summary.XXXXXX")
trap 'rm -rf "$tmpdir"' EXIT

stats_file="${tmpdir}/stats.txt"
pct_label_file="${tmpdir}/pct_labels.txt"
pct_total_file="${tmpdir}/pct_total.txt"

# JMeter writes CRLF line endings and quotes fields containing special
# characters (e.g. error messages with commas). Remove commas inside quoted
# fields so the CSV can safely be split on commas; strip \r inside awk.
clean() {
    sed -E -e ':loop' -e 's/("[^"]*),([^"]*")/\1\2/g' -e 'tloop' "$input"
}

extract_rows() {
    awk -F',' 'NR == 1 && $1 !~ /^[0-9]+$/ {next} {sub(/\r$/, ""); print $2 "," $3}'
}

extract_elapsed() {
    awk -F',' 'NR == 1 && $1 !~ /^[0-9]+$/ {next} {sub(/\r$/, ""); print $2}'
}

echo "Reading results from ${input}..."

# Pass 1: per-label counters (count, errors, sum, sum of squares, min, max,
# start/end timestamps, received/sent bytes). "__TOTAL__" aggregates all labels.
clean | awk -F',' '
    NR == 1 && $1 !~ /^[0-9]+$/ { next }
    {
        sub(/\r$/, "")
        nf = split($0, f, ",")
        if (nf < 11) next
        elapsed = f[2] + 0
        ts      = f[1] + 0
        bytes   = f[10] + 0
        sent    = f[11] + 0
        ok      = (f[8] == "true")
        add(f[3])
        add("__TOTAL__")
    }
    function add(l) {
        cnt[l]++
        if (!ok) err[l]++
        sum[l] += elapsed
        ssq[l] += elapsed * elapsed
        if (!(l in mn) || elapsed < mn[l]) mn[l] = elapsed
        if (elapsed > mx[l]) mx[l] = elapsed
        end = ts + elapsed
        if (!(l in st) || ts < st[l]) st[l] = ts
        if (end > en[l]) en[l] = end
        rcv[l] += bytes
        snt[l] += sent
    }
    END {
        for (l in cnt)
            printf "%s|%d|%d|%f|%f|%f|%f|%d|%d|%f|%d\n", \
                l, cnt[l], err[l] + 0, sum[l], ssq[l], mn[l], mx[l], st[l], en[l], rcv[l], snt[l] + 0
    }
' >"$stats_file"
if [[ ! -s $stats_file ]]; then
    echo "No samples found in $input"
    exit 1
fi

# Pass 2a: nearest-rank percentiles per label. Target ranks are known from
# pass 1, so the sorted stream only needs a single O(1)-memory sweep.
clean | extract_rows | sort -t',' -k2,2 -k1,1n | awk -F',' -v stats="$stats_file" '
    function ceil(x) { r = int(x); return (r < x) ? r + 1 : r }
    BEGIN {
        while ((getline line < stats) > 0) {
            split(line, a, "|")
            l = a[1]
            c = a[2] + 0
            t75[l]  = ceil(c * 0.75)
            t90[l]  = ceil(c * 0.90)
            t95[l]  = ceil(c * 0.95)
            t98[l]  = ceil(c * 0.98)
            t99[l]  = ceil(c * 0.99)
            t999[l] = ceil(c * 0.999)
        }
        close(stats)
    }
    {
        l = $2
        if (!(l in t75)) next
        pos[l]++
        if (pos[l] == t75[l])  v75[l] = $1
        if (pos[l] == t90[l])  v90[l] = $1
        if (pos[l] == t95[l])  v95[l] = $1
        if (pos[l] == t98[l])  v98[l] = $1
        if (pos[l] == t99[l])  v99[l] = $1
        if (pos[l] == t999[l]) v999[l] = $1
    }
    END {
        for (l in t75)
            printf "%s|%d|%d|%d|%d|%d|%d\n", l, v75[l] + 0, v90[l] + 0, v95[l] + 0, v98[l] + 0, v99[l] + 0, v999[l] + 0
    }
' >"$pct_label_file" &
p2=$!

# Pass 2b: nearest-rank percentiles for the aggregate "Total" row.
clean | extract_elapsed | sort -n | awk -v stats="$stats_file" '
    function ceil(x) { r = int(x); return (r < x) ? r + 1 : r }
    BEGIN {
        c = 0
        while ((getline line < stats) > 0) {
            split(line, a, "|")
            if (a[1] == "__TOTAL__") c = a[2] + 0
        }
        close(stats)
        t[1] = ceil(c * 0.75)
        t[2] = ceil(c * 0.90)
        t[3] = ceil(c * 0.95)
        t[4] = ceil(c * 0.98)
        t[5] = ceil(c * 0.99)
        t[6] = ceil(c * 0.999)
    }
    {
        i++
        for (k = 1; k <= 6; k++) if (i == t[k]) v[k] = $1
    }
    END {
        printf "__TOTAL__"
        for (k = 1; k <= 6; k++) printf "|%d", v[k] + 0
        printf "\n"
    }
' >"$pct_total_file" &
p3=$!

status=0
wait "$p2" || status=1
wait "$p3" || status=1
if [[ $status -ne 0 ]]; then
    echo "Failed to process $input"
    exit 1
fi

# Merge pass 1 and pass 2 results into the final CSV.
awk -v stats="$stats_file" -v pl="$pct_label_file" -v pt="$pct_total_file" '
    function emit(out, l,  d, secs, thr, mean, sd, users) {
        d = EN[l] - ST[l]
        if (d < 1) d = 1
        secs = d / 1000
        thr = C[l] / secs
        mean = SM[l] / C[l]
        sd = SSQ[l] / C[l] - mean * mean
        if (sd < 0) sd = 0
        sd = sqrt(sd)
        users = int(thr * mean / 1000)
        printf "%s,%d,%d,%.2f,%.2f,%.2f,%d,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f\r\n", \
            out, C[l], E[l], E[l] * 100 / C[l], thr, mean, users, sd, MN[l], MX[l], \
            P75[l], P90[l], P95[l], P98[l], P99[l], P999[l], RCV[l] / 1024 / secs, SNT[l] / 1024 / secs
    }
    BEGIN {
        FS = "|"
        while ((getline line < stats) > 0) {
            split(line, a, "|")
            l = a[1]
            C[l] = a[2]; E[l] = a[3]; SM[l] = a[4]; SSQ[l] = a[5]; MN[l] = a[6]
            MX[l] = a[7]; ST[l] = a[8]; EN[l] = a[9]; RCV[l] = a[10]; SNT[l] = a[11]
        }
        close(stats)
        while ((getline line < pl) > 0) {
            split(line, a, "|")
            P75[a[1]] = a[2]; P90[a[1]] = a[3]; P95[a[1]] = a[4]
            P98[a[1]] = a[5]; P99[a[1]] = a[6]; P999[a[1]] = a[7]
        }
        close(pl)
        while ((getline line < pt) > 0) {
            split(line, a, "|")
            P75[a[1]] = a[2]; P90[a[1]] = a[3]; P95[a[1]] = a[4]
            P98[a[1]] = a[5]; P99[a[1]] = a[6]; P999[a[1]] = a[7]
        }
        close(pt)

        printf "Label,# Samples,Error Count,Error %%,Throughput (Requests/sec),Average Response Time (ms),Average Users in the System,Standard Deviation of Response Time (ms),Minimum Response Time (ms),Maximum Response Time (ms),75th Percentile of Response Time (ms),90th Percentile of Response Time (ms),95th Percentile of Response Time (ms),98th Percentile of Response Time (ms),99th Percentile of Response Time (ms),99.9th Percentile of Response Time (ms),Received (KB/sec),Sent (KB/sec)\r\n"

        if (!("__TOTAL__" in C)) {
            printf "No samples found in %s\n", stats > "/dev/stderr"
            exit 1
        }
        emit("Total", "__TOTAL__")
        n = 0
        for (l in C)
            if (l != "__TOTAL__") labels[++n] = l
        for (i = 1; i <= n; i++)
            for (j = i + 1; j <= n; j++)
                if (labels[j] < labels[i]) { t = labels[i]; labels[i] = labels[j]; labels[j] = t }
        for (i = 1; i <= n; i++)
            emit(labels[i], labels[i])
    }
' >"$filename"

echo "Wrote summary statistics to $filename."
