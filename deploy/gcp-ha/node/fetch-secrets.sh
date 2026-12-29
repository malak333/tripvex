#!/bin/sh
# Copy the server's secrets from Secret Manager to /etc/tripvex/secrets (root
# only), as listed in /etc/tripvex/secrets.list ("<file>:<secret>"). Run at
# every boot. When Secret Manager does not answer, the copies from the last
# time are used: a server that is needed because a region is gone must not
# wait for a service that may be gone with it.
set -eu
umask 077
install -d -m 0700 -o root -g root /etc/tripvex/secrets
cd /etc/tripvex/secrets
missing=0 silent=0
while IFS=: read -r file secret; do
  rc=1
  if [ "$silent" = 0 ]; then rc=0; timeout 25 gcloud secrets versions access latest --secret "$secret" --quiet > .new 2>.error </dev/null || rc=$?; fi
  [ "$rc" != 124 ] || silent=1      # no answer at all: do not wait for the others too
  if [ "$rc" = 0 ] && [ -s .new ]; then
    mv .new "$file"
  elif [ -s "$file" ]; then
    echo "secret $secret: $(head -c 200 .error | tr '\n' ' '); using the copy from $(date -r "$file" -u +%FT%TZ)" >&2
  else
    echo "secret $secret: $(head -c 200 .error | tr '\n' ' '), and there is no earlier copy" >&2; missing=1
  fi
done < /etc/tripvex/secrets.list
rm -f /etc/tripvex/secrets/.new /etc/tripvex/secrets/.error
exit "$missing"
