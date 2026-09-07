import csv
import sys
import glob
import math
import os

def analyze_jtl(file_path, warmup_seconds=180, output_csv="summary_results.csv"):
    latencies = []
    total_requests = 0
    error_count = 0
    start_time = None
    end_time = None

    try:
        with open(file_path, 'r') as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            if not rows:
                print(f"Skipping empty file: {file_path}")
                return

            first_timestamp = int(rows[0]['timeStamp'])
            warmup_cutoff = first_timestamp + (warmup_seconds * 1000)

            for row in rows:
                ts = int(row['timeStamp'])
                if ts < warmup_cutoff:
                    continue

                elapsed = int(row['elapsed'])
                success = row['success'].lower() == 'true'

                latencies.append(elapsed)
                total_requests += 1
                if not success:
                    error_count += 1

                if start_time is None or ts < start_time:
                    start_time = ts
                if end_time is None or ts > end_time:
                    end_time = ts
    except FileNotFoundError:
        print(f"Error: File '{file_path}' not found.")
        return

    if not latencies:
        print(f"No data remaining in {file_path} after stripping {warmup_seconds}s warm-up.")
        return

    latencies.sort()
    duration_sec = (end_time - start_time) / 1000.0 if end_time > start_time else 1.0
    tps = total_requests / duration_sec
    avg_latency = sum(latencies) / len(latencies)
    err_pct = (error_count / total_requests) * 100.0

    def percentile(p):
        k = (len(latencies) - 1) * (p / 100.0)
        f = math.floor(k)
        c = math.ceil(k)
        if f == c:
            return latencies[int(k)]
        d0 = latencies[int(f)] * (c - k)
        d1 = latencies[int(c)] * (k - f)
        return d0 + d1

    p50 = percentile(50)
    p90 = percentile(90)
    p95 = percentile(95)
    p99 = percentile(99)

    # 1. Print to Terminal Screen
    print(f"\n==================================================")
    print(f" Summary for {file_path} (Warm-up {warmup_seconds}s Stripped)")
    print(f"==================================================")
    print(f"Total Requests Analyzed : {total_requests}")
    print(f"Test Duration Analyzed  : {duration_sec:.2f} seconds")
    print(f"Throughput (TPS)        : {tps:.2f} req/sec")
    print(f"Average Latency         : {avg_latency:.2f} ms")
    print(f"Min Latency             : {latencies[0]} ms")
    print(f"Max Latency             : {latencies[-1]} ms")
    print(f"50th Percentile (p50)   : {p50:.2f} ms")
    print(f"90th Percentile (p90)   : {p90:.2f} ms")
    print(f"95th Percentile (p95)   : {p95:.2f} ms")
    print(f"99th Percentile (p99)   : {p99:.2f} ms")
    print(f"Error Rate              : {err_pct:.2f}%")

    # 2. Append/Write to summary_results.csv
    file_exists = os.path.isfile(output_csv)
    with open(output_csv, mode='a', newline='') as csv_file:
        fieldnames = [
            'File', 'Total_Requests', 'Duration_Sec', 'Throughput_TPS',
            'Avg_Latency_ms', 'Min_Latency_ms', 'Max_Latency_ms',
            'p50_ms', 'p90_ms', 'p95_ms', 'p99_ms', 'Error_Rate_Pct'
        ]
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)

        if not file_exists:
            writer.writeheader()

        writer.writerow({
            'File': file_path,
            'Total_Requests': total_requests,
            'Duration_Sec': round(duration_sec, 2),
            'Throughput_TPS': round(tps, 2),
            'Avg_Latency_ms': round(avg_latency, 2),
            'Min_Latency_ms': latencies[0],
            'Max_Latency_ms': latencies[-1],
            'p50_ms': round(p50, 2),
            'p90_ms': round(p90, 2),
            'p95_ms': round(p95, 2),
            'p99_ms': round(p99, 2),
            'Error_Rate_Pct': round(err_pct, 2)
        })
    print(f"Results appended to '{output_csv}'")

if __name__ == "__main__":
    if len(sys.argv) > 1:
        files = [sys.argv[1]]
    else:
        files = sorted(glob.glob("results_*.jtl"))

    if not files:
        print("No JTL files provided or found.")
    else:
        for jtl in files:
            analyze_jtl(jtl, warmup_seconds=180)