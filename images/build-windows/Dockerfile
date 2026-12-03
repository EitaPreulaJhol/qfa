# Cross-builds Windows kernel drivers on Linux: llvm-mingw (clang + lld,
# CodeView/PDB debug info that kd reads) and osslsigncode for test signing.
FROM mstorsjo/llvm-mingw:latest
RUN apt-get update \
 && apt-get install -y --no-install-recommends osslsigncode openssl make curl ca-certificates \
 && apt-get clean && rm -rf /var/lib/apt/lists/*

# KMDF: Microsoft's public KMDF headers (MIT, github.com/microsoft/
# Windows-Driver-Frameworks), adapted for clang on a case-sensitive
# filesystem, plus qfa's loader stub (the open replacement for the WDK's
# WdfDriverEntry.lib) and an import library for wdfldr.sys.
ARG WDF_COMMIT=b6191d9543441329154da32f7ab9bdd97228dd3c
COPY wdf/ /opt/wdf/
RUN cd /opt/wdf \
 && curl -sSLf "https://github.com/microsoft/Windows-Driver-Frameworks/archive/${WDF_COMMIT}.tar.gz" \
    | tar xz --strip-components=4 --wildcards '*/src/publicinc/wdf/kmdf' \
 && curl -sSLf -o LICENSE.wdf "https://raw.githubusercontent.com/microsoft/Windows-Driver-Frameworks/${WDF_COMMIT}/LICENSE" \
 && bash caselinks.sh kmdf/* && bash patch.sh kmdf/* \
 && x86_64-w64-mingw32-dlltool -m i386:x86-64 -d wdfldr.def -l libwdfldr.a \
 && ls kmdf
