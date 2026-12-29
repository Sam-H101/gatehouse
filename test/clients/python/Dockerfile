# The Python client of scripts/clients-check.sh. The build context is this folder.
FROM python:3.15.2-slim-trixie@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
WORKDIR /client
COPY requirements.txt ./
RUN pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore --only-binary :all: --require-hashes -r requirements.txt
COPY client.py ./
USER 10001:10001
CMD ["python", "client.py"]
