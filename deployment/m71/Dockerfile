
FROM python:3.13-slim

RUN useradd --create-home --uid 10001 cowrie

WORKDIR /opt/lsi/source

COPY pyproject.toml ./
COPY src ./src
COPY config ./config

RUN python -m pip install --no-cache-dir cowrie==3.1.8 .

COPY deployment/m71/sitecustomize.py /opt/lsi/bootstrap/sitecustomize.py

# Allow the non-root Cowrie user to read the Python source,
# persona configuration, and bootstrap module.
RUN chmod -R a+rX /opt/lsi

RUN mkdir -p /home/cowrie/demo && \
    chown -R cowrie:cowrie /home/cowrie

USER cowrie
WORKDIR /home/cowrie/demo
RUN cowrie init

USER root
COPY deployment/m71/cowrie.cfg /home/cowrie/demo/etc/cowrie.cfg
RUN chown cowrie:cowrie /home/cowrie/demo/etc/cowrie.cfg && \
    chmod 644 /home/cowrie/demo/etc/cowrie.cfg

USER cowrie
WORKDIR /home/cowrie/demo

ENV PYTHONPATH=/opt/lsi/bootstrap:/opt/lsi/source/src
ENV LSI_PERSONA_PATH=/opt/lsi/source/config/lsi_demo_persona.json
ENV PYTHONUNBUFFERED=1

EXPOSE 2222

CMD ["twistd", "-n", "--pidfile=", "--logger", "cowrie.python.logfile.stdoutLogger", "cowrie"]

