
#!/usr/bin/env bash

set -o pipefail
export LC_ALL=C

PROGRAM=${0##*/}
LOG_DIR=${SYSDASH_LOG_DIR:-/var/log}

usage() {
    cat <<EOF
Utilisation : bash $PROGRAM [--help|-h]
Lance le tableau de bord interactif sysdash.
Options : --help, -h affiche cette aide.
Pour tester les logs : SYSDASH_LOG_DIR=/chemin bash $PROGRAM
EOF
}

on_interrupt() {
    printf '\nInterruption reçue. Fermeture de sysdash.\n'
    exit 130
}

trap on_interrupt INT TERM

cpu_usage() {
    local label user nice system idle iowait irq softirq steal rest
    local total_before total_after idle_before idle_after delta_total delta_idle

    read -r label user nice system idle iowait irq softirq steal rest < /proc/stat || return 1
    [[ $label == cpu ]] || return 1

    total_before=$((user + nice + system + idle + iowait + irq + softirq + steal))
    idle_before=$((idle + iowait))

    sleep 1

    read -r label user nice system idle iowait irq softirq steal rest < /proc/stat || return 1

    total_after=$((user + nice + system + idle + iowait + irq + softirq + steal))
    idle_after=$((idle + iowait))

    delta_total=$((total_after - total_before))
    delta_idle=$((idle_after - idle_before))

    (( delta_total > 0 && delta_idle >= 0 && delta_idle <= delta_total )) || return 1

    printf '%d\n' "$((100 * (delta_total - delta_idle) / delta_total))"
}

show_processes() {
    local sort_mode=$1

    case $sort_mode in
        pid)
            printf 'PID      RAM (Kio) COMMANDE           ETAT\n'
            ps -eo pid=,rss=,comm=,stat= --sort=pid 2>/dev/null | head -n 10
            ;;
        name)
            printf 'COMMANDE         PID      RAM (Kio) ETAT\n'
            ps -eo comm=,pid=,rss=,stat= --sort=comm 2>/dev/null | head -n 10
            ;;
        *)
            printf 'RAM (Kio) PID       COMMANDE          ETAT\n'
            ps -eo rss=,pid=,comm=,stat= --sort=-rss 2>/dev/null | head -n 10
            ;;
    esac
}

monitor() {
    local key sort_mode=mem total available used swap_total swap_free load1 load5 load15 cpu

    while :; do
        printf '\033[2J\033[H=== Moniteur système (Linux) ===\n'

        if [[ -r /proc/meminfo ]]; then
            total=$(awk '$1=="MemTotal:" {print $2; found=1} END {if (!found) exit 1}' /proc/meminfo) || total=
            available=$(awk '$1=="MemAvailable:" {print $2; found=1} END {if (!found) exit 1}' /proc/meminfo) || available=

            if [[ $total =~ ^[0-9]+$ && $available =~ ^[0-9]+$ ]]; then
                used=$((total - available))
                printf 'RAM totale : %s Kio | disponible : %s Kio | utilisée (estim.) : %s Kio\n' "$total" "$available" "$used"
            else
                printf 'Mémoire : données indisponibles dans /proc/meminfo\n'
            fi

            read -r swap_total swap_free < <(awk '$1=="SwapTotal:" {t=$2} $1=="SwapFree:" {f=$2} END {print t+0, f+0}' /proc/meminfo)
            printf 'Swap : %s Kio totale | %s Kio libre\n' "$swap_total" "$swap_free"
        else
            printf 'Mémoire : /proc/meminfo illisible\n'
        fi

        if [[ -r /proc/loadavg ]]; then
            read -r load1 load5 load15 _ < /proc/loadavg
            printf 'Charge moyenne : 1 min %s | 5 min %s | 15 min %s\n' "$load1" "$load5" "$load15"
        else
            printf 'Charge : /proc/loadavg illisible\n'
        fi

        if cpu=$(cpu_usage); then
            printf 'CPU : %s%% (mesure sur 1 seconde)\n' "$cpu"
        else
            printf 'CPU : mesure indisponible\n'
        fi

        show_processes "$sort_mode" || printf 'Impossible de lire la liste des processus.\n'

        printf '\n[m] tri RAM [p] tri PID [n] tri nom [q] retour | actualisation ~2 s\n'

        if IFS= read -r -t 1 -n 1 key; then
            case $key in
                m) sort_mode=mem ;;
                p) sort_mode=pid ;;
                n) sort_mode=name ;;
                q|Q) return 0 ;;
            esac
        fi
    done
}

find_log_files() {
    local pattern=$1
    [[ -d $LOG_DIR && -r $LOG_DIR ]] || return 1
    find "$LOG_DIR" -maxdepth 2 -type f \( -iname "$pattern" \) -readable -print 2>/dev/null
}

analyze_logs() {
    local -a access_files=() auth_files=()

    mapfile -t access_files < <(find_log_files '*access*' || true)
    mapfile -t auth_files < <(find_log_files '*auth*' || true)

    printf '\n=== Analyse des logs (%s) ===\n' "$LOG_DIR"

    if ((${#access_files[@]})); then
        printf '\nTop 10 IP (logs d’accès) :\n'
        awk 'match($0,/^[0-9A-Fa-f:.]+/) {print substr($0,RSTART,RLENGTH)}' "${access_files[@]}" 2>/dev/null |
            sort | uniq -c | sort -nr | head -n 10

        printf '\nRequêtes HTTP 404 (10 premières) :\n'
        awk '$(NF-1) == 404 {print FILENAME ":" FNR ":" $0; n++; if(n==10) exit}' "${access_files[@]}" 2>/dev/null
    else
        printf 'Aucun fichier lisible de type *access* trouvé.\n'
    fi

    if ((${#auth_files[@]})); then
        printf '\nÉchecs d’authentification (10 dernières lignes correspondantes) :\n'
        grep -hEi 'failed password|authentication failure|failed login|invalid user|login failed' "${auth_files[@]}" 2>/dev/null | tail -n 10 || true
    else
        printf '\nAucun fichier lisible de type *auth* trouvé.\n'
    fi

    printf '\nNote : les journaux peuvent nécessiter des droits administrateur.\n'
    read -r -p 'Entrée pour revenir au menu...'
}

format_mode() {
    stat -c '%a' -- "$1" 2>/dev/null
}

audit() {
    local passwd_file=/etc/passwd umask_value mode path

    printf '\n=== Audit des permissions ===\n'

    if [[ -r $passwd_file ]]; then
        printf '\nComptes non verrouillés avec UID 0 (à vérifier) :\n'
        awk -F: '$3==0 {printf "utilisateur=%s UID=%s shell=%s\n",$1,$3,$7}' "$passwd_file"

        printf '\nComptes avec shell interactif (aperçu) :\n'
        awk -F: '$7 !~ /(nologin|false)$/ {printf "%-20s UID=%-6s GID=%-6s shell=%s\n",$1,$3,$4,$7; n++; if(n==10) exit}' "$passwd_file"
    else
        printf 'Impossible de lire %s.\n' "$passwd_file"
    fi

    printf '\nFichiers/dossiers accessibles en écriture par tous (racines usuelles) :\n'
    find /etc /usr/local -xdev -perm -0002 -print 2>/dev/null | head -n 20

    printf '\nFichiers SUID/SGID (aperçu, /usr et /bin) :\n'
    find /usr /bin -xdev -type f \( -perm -4000 -o -perm -2000 \) -print 2>/dev/null | head -n 20

    printf '\numask du processus sysdash : '
    umask_value=$(umask)
    printf '%s (octal)\n' "$umask_value"

    printf 'Exemple : umask 022 retire l’écriture groupe/autres; un fichier 666 devient 644 (666 & ~022).\n'
    printf 'Interprétation : écriture globale et SUID/SGID ne sont pas automatiquement des failles; examiner propriétaire, usage et contexte.\n'

    read -r -p 'Entrée pour revenir au menu...'
}

menu() {
    local choice

    while :; do
        printf '\n=== sysdash ===\n1) Moniteur 2) Analyse de logs 3) Audit 4) Quitter\n'

        if ! read -r -p 'Choix : ' choice; then
            break
        fi

        case $choice in
            1) monitor ;;
            2) analyze_logs ;;
            3) audit ;;
            4) printf 'Au revoir.\n'; break ;;
            *) printf 'Choix invalide. Entrez 1, 2, 3 ou 4.\n' >&2 ;;
        esac
    done
}

main() {
    if (($# == 1)) && [[ $1 == --help || $1 == -h ]]; then
        usage
        return 0
    fi

    if (($# != 0)); then
        printf 'Arguments invalides. Lancez bash %s --help.\n' "$PROGRAM" >&2
        return 2
    fi

    menu
}

main "$@"
