#!/bin/sh
# Waits until qfa-server answers on its MCP endpoint (it recovers VMs and
# republishes symbols before listening).
url=${QFA_URL:-http://127.0.0.1:7700/mcp}
i=0
while [ "$i" -lt 120 ]; do
	if curl -s -o /dev/null "$url"; then
		exit 0
	fi
	i=$((i + 1))
	sleep 0.5
done
echo "qfa-server did not come up within 60s; see: docker logs qfa-qfa-server-1" >&2
exit 1
