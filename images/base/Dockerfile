FROM python:3.12-slim-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends procps psmisc iproute2 curl file less vim-tiny cron \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/bash admin \
 && useradd -m -s /bin/bash app \
 && useradd -m -s /bin/bash ctf
CMD ["sleep", "infinity"]
