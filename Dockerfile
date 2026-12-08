# GFT Tunnel —— PaaS 部署镜像（单文件版）
#
# 说明：平台在边缘终结 TLS，本进程只监听明文 HTTP。
#       应用层 ChaCha20-Poly1305 仍然生效，所以内容依旧加密。
FROM python:3.12-slim

WORKDIR /app

# 先装依赖，利用层缓存
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 单文件服务端（协议 + WebSocket + 服务端主体已内联）
COPY gft_server.py .

# 平台通过 PORT 环境变量指定端口；plain 表示靠平台做 TLS
ENV GFT_PLAIN=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

EXPOSE 8000

# PSK 用环境变量传入（GFT_PSK），绝不写进镜像
CMD ["python", "-u", "gft_server.py", "--plain"]
