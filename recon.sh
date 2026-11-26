
#!/usr/bin/env bash
#
# recon.sh
# Nmap -> Nuclei -> ffuf
#

set -Eeuo pipefail

VERSION="2.0.0"
NAME="recon"

TARGET=""
OUTBASE="recon-output"
WORDLIST=""
MODE="default"
RATE=5
THREADS=10
ASSUME_YES=0
DRY_RUN=0

# --------------------------------------------------------------- appearance

if [[ -t 1 ]]; then
    RED=$'\033[31m'
    GREEN=$'\033[32m'
    YELLOW=$'\033[33m'
    BLUE=$'\033[34m'
    CYAN=$'\033[36m'
    BOLD=$'\033[1m'
    DIM=$'\033[2m'
    RESET=$'\033[0m'
else
    RED="" GREEN="" YELLOW="" BLUE="" CYAN=""
    BOLD="" DIM="" RESET=""
fi

banner() {
    printf '%s' "$CYAN"
    cat <<'EOF'
     ____  _____ ____ ___  _   _
    |  _ \| ____/ ___/ _ \| \ | |
    | |_) |  _|| |  | | | |  \| |
    |  _ <| |__| |__| |_| | |\  |
    |_| \_\_____\____\___/|_| \_|

            RECON TOOLKIT
          NMAP / NUCLEI / FFUF
EOF
    printf '%s\n\n' "$RESET"
}

timestamp() {
    date '+%H:%M:%S'
}

info() {
    printf '%s %s[*]%s %s\n' \
        "$(timestamp)" "$BLUE" "$RESET" "$*"
}

success() {
    printf '%s %s[+]%s %s\n' \
        "$(timestamp)" "$GREEN" "$RESET" "$*"
}

notice() {
    printf '%s %s[!]%s %s\n' \
        "$(timestamp)" "$YELLOW" "$RESET" "$*" >&2
}

error() {
    printf '%s %s[-]%s %s\n' \
        "$(timestamp)" "$RED" "$RESET" "$*" >&2
    exit 1
}

# ------------------------------------------------------------------- usage

usage() {
    cat <<EOF
${NAME} v${VERSION}

Automated recon for private lab targets.

USAGE
    ${NAME} -t <IPv4> [options]

OPTIONS
    -t, --target <IPv4>    Target address (required)
    -o, --output <dir>     Output directory
    -w, --wordlist <file>  ffuf wordlist
    -m, --mode <mode>      fast | default
    -r, --rate <n>         Request rate (1-10)
        --threads <n>      ffuf threads (1-10)
    -y, --yes              Skip confirmation
    -n, --dry-run          Show the scan plan
    -h, --help             Show this screen
    -V, --version          Show version

MODES
    fast       Top 100 ports
    default    Top 1000 ports

EXAMPLE
    ${NAME} -t 192.168.56.10 -m fast

Only use against systems you own or are explicitly
authorized to test.
EOF
}

# --------------------------------------------------------------- arguments

while (($#)); do
    case "$1" in
        -t|--target)
            (($# >= 2)) || error "Missing target."
            TARGET="$2"
            shift 2
            ;;
        -o|--output)
            (($# >= 2)) || error "Missing output directory."
            OUTBASE="$2"
            shift 2
            ;;
        -w|--wordlist)
            (($# >= 2)) || error "Missing wordlist."
            WORDLIST="$2"
            shift 2
            ;;
        -m|--mode)
            (($# >= 2)) || error "Missing mode."
            MODE="$2"
            shift 2
            ;;
        -r|--rate)
            (($# >= 2)) || error "Missing rate."
            RATE="$2"
            shift 2
            ;;
        --threads)
            (($# >= 2)) || error "Missing thread count."
            THREADS="$2"
            shift 2
            ;;
        -y|--yes)
            ASSUME_YES=1
            shift
            ;;
        -n|--dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        -V|--version)
            echo "${NAME} v${VERSION}"
            exit 0
            ;;
        *)
            usage >&2
            error "Unknown option: $1"
            ;;
    esac
done

# ---------------------------------------------------------- input checks

[[ -n "$TARGET" ]] || {
    usage >&2
    error "No target supplied."
}

[[ "$MODE" == "fast" || "$MODE" == "default" ]] \
    || error "Invalid mode. Use fast or default."

[[ "$RATE" =~ ^[0-9]+$ ]] \
    && (( 10#$RATE >= 1 && 10#$RATE <= 10 )) \
    || error "Rate must be between 1 and 10."

[[ "$THREADS" =~ ^[0-9]+$ ]] \
    && (( 10#$THREADS >= 1 && 10#$THREADS <= 10 )) \
    || error "Threads must be between 1 and 10."

# ------------------------------------------------------- target validation

# Keep this build limited to private IPv4 lab addresses.

[[ "$TARGET" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] \
    || error "Use a private IPv4 address, not a hostname or URL."

IFS='.' read -r A B C D <<< "$TARGET"

for octet in "$A" "$B" "$C" "$D"; do
    [[ "$octet" =~ ^[0-9]{1,3}$ ]] \
        || error "Invalid IPv4 address."

    (( 10#$octet <= 255 )) \
        || error "Invalid IPv4 octet."
done

A=$((10#$A))
B=$((10#$B))

PRIVATE=0

if (( A == 10 )); then
    PRIVATE=1
elif (( A == 172 && B >= 16 && B <= 31 )); then
    PRIVATE=1
elif (( A == 192 && B == 168 )); then
    PRIVATE=1
elif (( A == 127 )); then
    PRIVATE=1
fi

(( PRIVATE )) || error "Target is outside the allowed private IPv4 ranges."

# ------------------------------------------------------------- wordlist

if [[ -z "$WORDLIST" ]]; then
    for candidate in \
        /usr/share/seclists/Discovery/Web-Content/common.txt \
        /usr/share/wordlists/seclists/Discovery/Web-Content/common.txt \
        /usr/share/wordlists/dirb/common.txt \
        /usr/share/dirb/wordlists/common.txt
    do
        if [[ -r "$candidate" ]]; then
            WORDLIST="$candidate"
            break
        fi
    done
fi

if (( ! DRY_RUN )); then
    [[ -n "$WORDLIST" && -r "$WORDLIST" ]] \
        || error "No readable wordlist. Pass one with -w."

    for tool in nmap nuclei ffuf; do
        command -v "$tool" >/dev/null 2>&1 \
            || error "Missing dependency: $tool"
    done
fi

HAVE_JQ=0
command -v jq >/dev/null 2>&1 && HAVE_JQ=1

# ---------------------------------------------------------- authorization

if (( ! ASSUME_YES && ! DRY_RUN )); then
    printf '\n'
    notice "Authorized lab testing only."
    read -r -p "Start recon against $TARGET? [y/N] " answer

    [[ "$answer" =~ ^[Yy]$ ]] || error "Scan cancelled."
fi

# --------------------------------------------------------------- output

STAMP="$(date '+%Y%m%d_%H%M%S')"

if (( DRY_RUN )); then
    OUT="$OUTBASE/${TARGET}_${STAMP}"
else
    mkdir -p "$OUTBASE"
    OUT="$(mktemp -d "$OUTBASE/${TARGET}_${STAMP}_XXXXXX")"

    mkdir -p \
        "$OUT/nmap" \
        "$OUT/nuclei" \
        "$OUT/ffuf"

    exec > >(tee -a "$OUT/recon.log") 2>&1
fi

START=$(date +%s)

case "$MODE" in
    fast) PORTS=(--top-ports 100) ;;
    default) PORTS=(--top-ports 1000) ;;
esac

# --------------------------------------------------------------- dry run

if (( DRY_RUN )); then
    banner

    info "Target: $TARGET"
    info "Mode: $MODE"
    info "Rate: $RATE req/s"
    info "Threads: $THREADS"
    info "Output: $OUT"

    printf '\n'
    info "Scan plan"

    printf '  Nmap: '
    printf '%q ' nmap -Pn -sV -T3 "${PORTS[@]}" --open \
        -oA "$OUT/nmap/scan" "$TARGET"
    printf '\n'

    printf '  Nuclei: '
    printf '%q ' nuclei -l "$OUT/web_urls.txt" \
        -severity medium,high,critical -rl "$RATE" \
        -silent -jsonl -o "$OUT/nuclei/findings.jsonl"
    printf '\n'

    printf '  ffuf: '
    printf '%q ' ffuf -u '<discovered-url>/FUZZ' \
        -w "${WORDLIST:-<wordlist>}" \
        -t "$THREADS" -rate "$RATE"
    printf '\n\n'

    success "Dry run complete. Nothing was executed."
    exit 0
fi

# ---------------------------------------------------------- stage 1: nmap

banner

info "Target locked: $TARGET"
info "Mode: $MODE | Rate: $RATE | Threads: $THREADS"
info "Output: $OUT"

printf '\n'
info "01 / 03  PORT DISCOVERY"

if ! nmap -Pn -sV -T3 "${PORTS[@]}" --open \
    -oA "$OUT/nmap/scan" "$TARGET"; then
    error "Nmap failed. Check the output."
fi

GNMAP="$OUT/nmap/scan.gnmap"

[[ -s "$GNMAP" ]] || error "Nmap output is missing."

# ---------------------------------------------------------- parse results

awk -F'\t' '
{
    for (i = 1; i <= NF; i++) {
        if ($i ~ /^Ports: /) {
            sub(/^Ports: /, "", $i)
            print $i
        }
    }
}' "$GNMAP" |
tr ',' '\n' |
awk -F/ '
{
    gsub(/^[ \t]+/, "", $1)
}
$2 == "open" && $1 ~ /^[0-9]+$/ {
    print $1 "\t" $5
}' > "$OUT/open_ports.tsv"

OPEN_COUNT=$(wc -l < "$OUT/open_ports.tsv")
success "Found $OPEN_COUNT open ports."

# ------------------------------------------------------ discover web URLs

info "Looking for web services..."

while IFS=$'\t' read -r port svc; do
    [[ "$svc" =~ http ]] || continue

    scheme="http"

    if [[ "$svc" =~ (ssl|https) ]] \
        || [[ "$port" == "443" || "$port" == "8443" ]]; then
        scheme="https"
    fi

    if [[ "$scheme" == "http" && "$port" == "80" ]] \
        || [[ "$scheme" == "https" && "$port" == "443" ]]; then
        printf '%s://%s\n' "$scheme" "$TARGET"
    else
        printf '%s://%s:%s\n' "$scheme" "$TARGET" "$port"
    fi

done < "$OUT/open_ports.tsv" |
sort -u > "$OUT/web_urls.txt"

WEB_COUNT=$(wc -l < "$OUT/web_urls.txt")

success "Identified $WEB_COUNT web endpoints."

# ---------------------------------------------------------- stage 2: nuclei

printf '\n'
info "02 / 03  NUCLEI"

: > "$OUT/nuclei/findings.jsonl"

if (( WEB_COUNT > 0 )); then
    if nuclei \
        -l "$OUT/web_urls.txt" \
        -severity medium,high,critical \
        -rl "$RATE" \
        -silent \
        -jsonl \
        -o "$OUT/nuclei/findings.jsonl"; then

        success "Nuclei finished."
    else
        notice "Nuclei exited with an error. Check recon.log."
    fi
else
    notice "No web endpoints. Skipping Nuclei."
fi

# ------------------------------------------------------------- stage 3: ffuf

printf '\n'
info "03 / 03  DIRECTORY DISCOVERY"

if (( WEB_COUNT > 0 )); then
    while IFS= read -r url; do
        safe="$(printf '%s' "$url" | sed 's/[^A-Za-z0-9]/_/g')"

        info "Checking $url"

        if ffuf \
            -u "${url}/FUZZ" \
            -w "$WORDLIST" \
            -t "$THREADS" \
            -rate "$RATE" \
            -ac \
            -s \
            -mc 200,204,301,302,307,401,403 \
            -of json \
            -o "$OUT/ffuf/${safe}.json"; then

            success "Finished: $url"
        else
            notice "ffuf failed on $url."
        fi

    done < "$OUT/web_urls.txt"
else
    notice "No web endpoints. Skipping ffuf."
fi

# --------------------------------------------------------------- reporting

info "Building report..."

SUMMARY="$OUT/summary.md"

{
    echo "# Recon Report"
    echo
    echo "- Target: $TARGET"
    echo "- Date: $(date '+%Y-%m-%d %H:%M:%S')"
    echo "- Mode: $MODE"
    echo "- Duration: $(( $(date +%s) - START )) seconds"
    echo

    echo "## Open Ports"
    echo

    if [[ -s "$OUT/open_ports.tsv" ]]; then
        echo "| Port | Service |"
        echo "|------|---------|"

        while IFS=$'\t' read -r port svc; do
            printf '| %s | %s |\n' "$port" "${svc:-unknown}"
        done < "$OUT/open_ports.tsv"
    else
        echo "No open ports found."
    fi

    echo
    echo "## Web Endpoints"
    echo

    if [[ -s "$OUT/web_urls.txt" ]]; then
        sed 's/^/- /' "$OUT/web_urls.txt"
    else
        echo "None found."
    fi

    echo
    echo "## Nuclei Findings"
    echo

    if [[ -s "$OUT/nuclei/findings.jsonl" ]]; then
        if (( HAVE_JQ )); then
            echo "### Severity breakdown"
            echo

            jq -r '.info.severity // "unknown"' \
                "$OUT/nuclei/findings.jsonl" |
                sort |
                uniq -c |
                while read -r count severity; do
                    echo "- $severity: $count"
                done

            echo
            echo "### Details"
            echo

            jq -r '
                "- [" + (.info.severity // "unknown") +
                "] " + (."template-id" // "unknown") +
                " -> " + (."matched-at" // .host // "unknown")
            ' "$OUT/nuclei/findings.jsonl"
        else
            echo "Total findings: $(wc -l < "$OUT/nuclei/findings.jsonl")"
            echo "Install jq for a detailed breakdown."
        fi
    else
        echo "No findings recorded."
    fi

    echo
    echo "## ffuf Results"
    echo

    shopt -s nullglob
    files=("$OUT"/ffuf/*.json)

    if (( ${#files[@]} )); then
        if (( HAVE_JQ )); then
            for file in "${files[@]}"; do
                url="$(jq -r '.config.url // "unknown"' "$file")"
                hits="$(jq '.results | length' "$file")"
                echo "- $url: $hits hits"
            done
        else
            echo "${#files[@]} result files generated."
        fi
    else
        echo "No results recorded."
    fi

} > "$SUMMARY"

# ------------------------------------------------------------------ done

DURATION=$(( $(date +%s) - START ))

printf '\n'
printf '%s========================================%s\n' "$CYAN" "$RESET"

printf '%s%s  RECON COMPLETE%s\n' "$BOLD" "$GREEN" "$RESET"

printf '%s========================================%s\n' "$CYAN" "$RESET"

printf '  Target      : %s\n' "$TARGET"
printf '  Mode        : %s\n' "$MODE"
printf '  Open ports  : %s\n' "$OPEN_COUNT"
printf '  Web URLs    : %s\n' "$WEB_COUNT"
printf '  Duration    : %ss\n' "$DURATION"

printf '\n'
printf '  Output      : %s\n' "$OUT"
printf '  Report      : %s\n' "$SUMMARY"
printf '\n'

success "Results are saved. Go read your loot."
