FROM debian:12

ENV DEBIAN_FRONTEND=noninteractive
WORKDIR /opt/registre

COPY . .
RUN chmod +x install.sh entrypoint.sh && ./install.sh

ENTRYPOINT ["/opt/registre/entrypoint.sh"]
CMD ["examples/rules.json", "examples/watchlists.json", "-o", "-"]
