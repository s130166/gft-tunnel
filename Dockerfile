# GFT Tunnel —— 部署到 PaaS（Koyeb / Render / Fly 等）
#
# 说明：平台在边缘终结 TLS，本进程只监听明文 HTTP，
#       应用层 AEAD（ChaCha20-Poly1305）仍然生效，所以内容依旧加密。
FROM python:3.12-slim

WORKDIR /app

# 先装依赖，利用层缓存
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 只拷服务端需要的文件，别把证书/客户端配置打进去
COPY core/ ./core/
COPY server.py .

# 平台通过 PORT 环境变量指定端口；plain 表示靠平台做 TLS
ENV GFT_PLAIN=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

EXPOSE 8000

# PSK 用环境变量传入（GFT_PSK），不要写进镜像
CMD ["python", "-u", "server.py", "--plain"]
