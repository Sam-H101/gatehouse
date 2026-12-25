# The Python client of scripts/clients-check.sh. The build context is this folder.
FROM python:3.14.9-slim-trixie@sha256:35caba83af2fe6da9a5d922f9b0156f21d1246a48278c58a08bd253303ba42e8
WORKDIR /client
COPY requirements.txt ./
RUN pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore --only-binary :all: --require-hashes -r requirements.txt
COPY client.py ./
USER 10001:10001
CMD ["python", "client.py"]
