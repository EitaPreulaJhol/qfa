# Builds Windows kernel drivers, in C and C++, with Microsoft's own headers and
# libraries: the WDK and the SDK (NuGet) and Visual C++'s standard library
# headers (xwin), compiled with clang-cl and lld-link.
#
# Microsoft's files come under its licenses, which whoever builds this image
# must accept: the WDK's (LICENSE.txt in its package), the SDK's
# (https://aka.ms/WinSDKLicenseURL) and Visual Studio's
# (https://visualstudio.microsoft.com/license-terms/). The image is for your
# own use: do not push it to a registry.
FROM mstorsjo/llvm-mingw:latest AS files
ARG ACCEPT_MICROSOFT_LICENSES=no
RUN [ "$ACCEPT_MICROSOFT_LICENSES" = yes ] || { echo "Read the licenses named in images/build-windows-wdk/Dockerfile, then: make wdk-image ACCEPT_MICROSOFT_LICENSES=yes"; exit 1; }
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates unzip python3-minimal
WORKDIR /get
COPY SHA256SUMS ./
ARG WDK_VERSION=10.0.26100.6584
ARG XWIN_VERSION=0.10.0
RUN for p in microsoft.windows.wdk.x64 microsoft.windows.sdk.cpp; do \
      curl -sSLf -o $p.nupkg https://api.nuget.org/v3-flatcontainer/$p/$WDK_VERSION/$p.$WDK_VERSION.nupkg || exit 1; done \
 && curl -sSLf -o xwin-$(uname -m).tar.gz https://github.com/Jake-Shadle/xwin/releases/download/$XWIN_VERSION/xwin-$XWIN_VERSION-$(uname -m)-unknown-linux-musl.tar.gz \
 && sha256sum -c --ignore-missing SHA256SUMS \
 && unzip -q microsoft.windows.wdk.x64.nupkg -d wdk && unzip -q microsoft.windows.sdk.cpp.nupkg -d sdk \
 && tar xzf xwin-$(uname -m).tar.gz --strip-components=1
RUN ./xwin --accept-license --arch x86_64 --variant desktop -L warn splat --output /get/vc
# Under /opt/wdk without versions in the paths, libraries in lower case.
RUN O=/opt/wdk && mkdir -p $O/include $O/lib/kmdf && cd wdk/c \
 && mv Include/10.0.*/km $O/include/km && mv Include/10.0.*/shared $O/include/shared-wdk && mv Include/wdf/kmdf $O/include/kmdf \
 && mv Lib/10.0.*/km/x64 $O/lib/km && mv Lib/wdf/kmdf/x64/* $O/lib/kmdf/ && cp ../LICENSE.txt $O/LICENSE-WDK.txt \
 && cd ../../sdk && mv c/Include/10.0.*/shared $O/include/shared && mv c/Include/10.0.*/ucrt $O/include/ucrt \
 && mv /get/vc/crt/include $O/include/vc \
 && find $O/lib -depth -name '*[A-Z]*' | while read -r f; do mv "$f" "$(dirname "$f")/$(basename "$f" | tr A-Z a-z)"; done
# Some versions declare it first as ": int" in C++, which cl.exe lets the
# definition leave out.
RUN for f in $(grep -l '^enum _WDF_REQUEST_TYPE : int;' /opt/wdk/include/kmdf/*/wdfdevice.h); do \
      sed -i 's/^typedef enum _WDF_REQUEST_TYPE {/typedef enum _WDF_REQUEST_TYPE\n#ifdef __cplusplus\n    : int\n#endif\n{/' "$(dirname "$f")/wdfrequest.h" || exit 1; done
COPY caseoverlay.py ./
RUN python3 caseoverlay.py /opt/wdk/include > /opt/wdk/overlay.yaml

FROM mstorsjo/llvm-mingw:latest
RUN apt-get update \
 && apt-get install -y --no-install-recommends osslsigncode openssl \
 && apt-get clean && rm -rf /var/lib/apt/lists/*
COPY --from=files /opt/wdk /opt/wdk
