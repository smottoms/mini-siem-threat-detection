FROM python:3.11

WORKDIR /app

COPY . .

RUN pip install requests python-dateutil

CMD ["python", "detector.py"]