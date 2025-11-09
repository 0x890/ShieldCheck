FROM python:3.11-slim

LABEL org.opencontainers.image.title="ShieldCheck"
LABEL org.opencontainers.image.description="Security Compliance Scanner for CI/CD Integration"
LABEL org.opencontainers.image.source="https://github.com/yourusername/shieldcheck"

# Install system dependencies
RUN apt-get update && apt-get install -y \
    nmap \
    net-tools \
    iputils-ping \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Upgrade pip and setuptools to fix security vulnerabilities
RUN pip install --no-cache-dir --upgrade pip setuptools

# Copy requirements and install
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY . .

# Create templates directory
RUN mkdir -p templates

EXPOSE 5000

CMD ["python", "app.py"]