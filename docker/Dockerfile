# Analyst workstation for the ICS CTF pack: tshark + Python + the flag checker.
# Contains only the player-facing challenges, not the solutions.
FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && echo "wireshark-common wireshark-common/install-setuid boolean false" | debconf-set-selections \
 && apt-get install -y --no-install-recommends tshark python3 less vim-tiny file xxd \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/bash analyst

WORKDIR /ctf
COPY tools/ctf.py tools/pcaplib.py tools/protocols.py /ctf/tools/
COPY challenges/ /ctf/challenges/
RUN chown -R analyst:analyst /ctf

USER analyst
EXPOSE 8080
# Default: serve the flag checker. `docker compose run --rm workstation bash` for a shell.
CMD ["python3", "/ctf/tools/ctf.py", "serve", "--host", "0.0.0.0", "--port", "8080"]
