FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /receiver

RUN groupadd --system receiver && useradd --system --gid receiver --create-home receiver \
    && mkdir -p /data && chown -R receiver:receiver /data

COPY --chown=receiver:receiver receiver.py control.py /receiver/

USER receiver

EXPOSE 8011

CMD ["python", "/receiver/receiver.py"]
