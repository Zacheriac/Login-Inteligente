# OPCIONAL: solo si usas Docker (no hace falta para desplegar en Render).
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 LOGIN_DB_PATH=/data/login.db
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY web ./web
# Usuario sin privilegios: si alguien vulnera la app, no es root.
RUN useradd --create-home appuser && mkdir /data && chown appuser /data
USER appuser
VOLUME /data
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "app.api:api", "--host", "0.0.0.0", "--port", "8000"]
