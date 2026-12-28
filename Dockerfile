FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 RHINO_DATA=/data
WORKDIR /srv
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt && useradd --uid 10001 --no-create-home rhino && mkdir /data && chown rhino /data
COPY app ./app
RUN chmod -R a+rX app
USER rhino
VOLUME /data
EXPOSE 8080
CMD ["python", "-m", "app.server"]
