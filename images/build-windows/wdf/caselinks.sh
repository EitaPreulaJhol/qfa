# Symlink every header name the KMDF headers #include under a different case
# (they were written for a case-insensitive filesystem).
set -e
for d in "$@"; do
  for inc in $(grep -ho '#include *[<"][^>"]*[>"]' "$d"/*.h | sed 's/#include *[<"]//; s/[>"]$//' | sort -u); do
    lower=$(echo "$inc" | tr 'A-Z' 'a-z')
    if [ ! -e "$d/$inc" ] && [ -e "$d/$lower" ]; then
      ln -s "$lower" "$d/$inc"
    fi
  done
done
