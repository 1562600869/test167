# 消息摘要与数字签名验证服务

基于Go标准库实现的密码学服务，提供密钥管理、数字签名、哈希计算和证书解析功能。

## 启动服务

```bash
go run main.go
```

服务将在 `http://localhost:8080` 启动。

## 接口说明

### 1. 密钥管理

#### 1.1 生成RSA密钥对

**POST /keys/rsa**

生成RSA密钥对，私钥使用AES-256-GCM加密存储。

**请求参数：**
```json
{
  "bits": 2048
}
```
- `bits`: 密钥长度，支持 2048 或 4096，默认 2048

**响应示例：**
```json
{
  "key_id": "abc123...",
  "public_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
  "private_key": "-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----"
}
```

**curl 示例：**
```bash
curl -X POST http://localhost:8080/keys/rsa \
  -H "Content-Type: application/json" \
  -d '{"bits": 2048}'
```

#### 1.2 生成ECDSA密钥对

**POST /keys/ecdsa**

生成ECDSA密钥对。

**请求参数：**
```json
{
  "curve": "P-256"
}
```
- `curve`: 曲线类型，支持 P-256 或 P-384，默认 P-256

**响应示例：**
```json
{
  "key_id": "def456...",
  "public_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
  "private_key": "-----BEGIN EC PRIVATE KEY-----\n...\n-----END EC PRIVATE KEY-----"
}
```

**curl 示例：**
```bash
curl -X POST http://localhost:8080/keys/ecdsa \
  -H "Content-Type: application/json" \
  -d '{"curve": "P-256"}'
```

#### 1.3 列出所有密钥

**GET /keys**

列出所有已生成的密钥（只返回公钥和key_id）。

**响应示例：**
```json
[
  {
    "key_id": "abc123...",
    "type": "RSA",
    "public_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
  }
]
```

**curl 示例：**
```bash
curl http://localhost:8080/keys
```

### 2. 签名操作

#### 2.1 签名

**POST /sign**

使用指定key_id对消息进行签名。

**请求参数：**
```json
{
  "key_id": "abc123...",
  "message": "Hello, World!"
}
```
- `key_id`: 密钥ID
- `message`: 待签名的消息

**响应示例：**
```json
{
  "signature": "base64_encoded_signature..."
}
```

**curl 示例：**
```bash
curl -X POST http://localhost:8080/sign \
  -H "Content-Type: application/json" \
  -d '{"key_id": "abc123...", "message": "Hello, World!"}'
```

#### 2.2 验证签名

**POST /verify**

验证签名。支持使用系统已注册的密钥或外部公钥进行验证。

**请求参数：**
```json
{
  "message": "Hello, World!",
  "signature": "base64_encoded_signature...",
  "public_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
  "key_id": "abc123..."
}
```
- `message`: 原始消息
- `signature`: base64编码的签名
- `public_key`: PEM格式的公钥（可选，若提供key_id则忽略此参数）
- `key_id`: 系统中已注册的密钥ID（可选，若提供则使用对应公钥进行验证）

**响应示例（使用外部公钥）：**
```json
{
  "valid": true,
  "note": "使用外部公钥"
}
```

**响应示例（使用系统内密钥）：**
```json
{
  "valid": true
}
```

**curl 示例（使用外部公钥）：**
```bash
curl -X POST http://localhost:8080/verify \
  -H "Content-Type: application/json" \
  -d '{
    "message": "Hello, World!",
    "signature": "base64_encoded_signature...",
    "public_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
  }'
```

**curl 示例（使用系统内密钥）：**
```bash
curl -X POST http://localhost:8080/verify \
  -H "Content-Type: application/json" \
  -d '{
    "message": "Hello, World!",
    "signature": "base64_encoded_signature...",
    "key_id": "abc123..."
  }'
```

### 3. 哈希计算

**POST /hash**

计算消息的哈希值。

**请求参数：**
```json
{
  "algorithm": "SHA-256",
  "message": "Hello, World!"
}
```
- `algorithm`: 哈希算法，支持 SHA-256、SHA-384、SHA-512，默认 SHA-256
- `message`: 待计算哈希的消息

**响应示例：**
```json
{
  "hex": "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e",
  "base64": "pZGm1Av0IEBKARczz7exkNYsZb8LzaMrV7J32a2fFG4="
}
```

**curl 示例：**
```bash
curl -X POST http://localhost:8080/hash \
  -H "Content-Type: application/json" \
  -d '{"algorithm": "SHA-256", "message": "Hello, World!"}'
```

### 4. 证书解析

**POST /cert/parse**

解析PEM格式的X.509证书。

**请求参数：**
```json
{
  "cert_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"
}
```
- `cert_pem`: PEM格式的证书内容

**响应示例：**
```json
{
  "subject": {
    "common_name": "example.com",
    "organization": "Example Org",
    "organizational_unit": "",
    "locality": "",
    "province": "",
    "country": ""
  },
  "issuer": {
    "common_name": "Example CA",
    "organization": "Example CA Org",
    "organizational_unit": "",
    "locality": "",
    "province": "",
    "country": ""
  },
  "not_before": "2024-01-01T00:00:00Z",
  "not_after": "2025-01-01T00:00:00Z",
  "serial_number": "1234567890",
  "signature_algorithm": "SHA256-RSA",
  "public_key": {
    "type": "RSA",
    "bits": 2048,
    "key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
  }
}
```

**curl 示例：**
```bash
curl -X POST http://localhost:8080/cert/parse \
  -H "Content-Type: application/json" \
  -d '{"cert_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"}'
```

## 注意事项

1. 私钥在服务端使用AES-256-GCM加密存储
2. RSA签名使用PSS填充方案
3. 哈希计算默认使用SHA-256
4. 服务重启后，已生成的密钥会丢失（内存存储）
