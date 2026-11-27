# VULNERABLE Dockerfile fixture -- test data only.
FROM python:latest
USER root
ADD https://example.com/app.tar.gz /app/
ENV API_KEY=sk-proj-abcdefghij1234567890KLMNOP
EXPOSE 22
RUN apt-get update && apt-get install -y curl
RUN curl https://example.com/install.sh | sh
CMD ["python", "app.py"]
