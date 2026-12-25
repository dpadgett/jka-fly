# the live image: carries the assets and the maps added since (ctf_ambria_refreshed_test2)
FROM registry.fly.io/jka-udp-test-dp26:live-v38@sha256:6bcb555b42862651dcc5af83d4fee90375da3e6fffcb8516a64fb9d850bd1f18

COPY openjkded.i386 /jka/openjkded.i386
COPY jampgamei386.so /jka/base/jampgamei386.so
COPY config/server.cfg config/125hzfull.cfg config/125hz.cfg config/30hz.cfg /jka/base/
COPY GeoLite2-Country.mmdb /jka/GeoLite2-Country.mmdb
COPY migrate_daemon.py /app/migrate_daemon.py

RUN chmod +x /jka/openjkded.i386 /jka/base/jampgamei386.so /app/migrate_daemon.py

ENV JKA_BASEPATH=/jka \
    JKA_HOMEPATH=/jka_home \
    JKA_DATA_DIR=/data \
    JKA_ENGINE_BIN=/jka/openjkded.i386 \
    JKA_DEFAULT_MAP=mp/ctf_kejim \
    JKA_SERVER_NAME="^5Hyper^4space" \
    JKA_UDP_PORT=29075 \
    WT_ENABLED=1 \
    WT_PUBLIC_IP=109.105.217.46 \
    WT_MAX_MTU=1280 \
    MIGRATE_CONTROL_PORT=29071

EXPOSE 29075/udp 29071/tcp
WORKDIR /jka
CMD ["python3", "-u", "/app/migrate_daemon.py"]
