set -e
# Move WDF_REQUEST_TYPE's definition (wdfrequest.h) to where wdfdevice.h
# forward-declares it: wdfdevice.h defines an inline function taking it, which
# MSVC accepts with an incomplete enum and clang does not.
for d in "$@"; do
  perl -0777 -i -pe 'BEGIN { local $/; open F, "<", "'"$d"'/wdfrequest.h"; $r = <F>; close F; ($e) = $r =~ /(typedef enum _WDF_REQUEST_TYPE \{.*?\} WDF_REQUEST_TYPE;)/s; die "no enum" unless $e } s/typedef enum _WDF_REQUEST_TYPE WDF_REQUEST_TYPE;/$e/' "$d/wdfdevice.h"
  perl -0777 -i -pe 's/typedef enum _WDF_REQUEST_TYPE \{.*?\} WDF_REQUEST_TYPE;//s' "$d/wdfrequest.h"
done
