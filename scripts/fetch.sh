# Sourced by bootstrap-toolchain.sh and build-libseccomp.sh.

# fetch URL SHA256 FILE: FILE is what URL serves, if that has this sha256. The
# download gets its name only then, so a wrong or a broken one is never taken
# for the file later; a FILE that is there already is checked as well.
fetch() {
    if [ ! -e "$3" ]; then
        wget -q -O "$3.part" "$1" || { rm -f "$3.part"; echo "$1: no download" >&2; return 1; }
        if ! echo "$2  $3.part" | sha256sum -c --quiet - >&2; then
            rm -f "$3.part"
            echo "$1: not the file this script was written for (sha256 $2); nothing was installed from it" >&2
            return 1
        fi
        mv "$3.part" "$3"
    elif ! echo "$2  $3" | sha256sum -c --quiet - >&2; then
        echo "$3: not the file this script was written for (sha256 $2); remove it and run this again" >&2
        return 1
    fi
}
