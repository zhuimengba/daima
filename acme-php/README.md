# ACME PHP Client

ACME (Automated Certificate Management Environment) PHP客户端，用于自动化SSL证书申请、验证、颁发和续期。

## 功能特性

- 完整支持 RFC 8555 ACME 协议
- 支持 Let's Encrypt 和其他 ACME 兼容证书颁发机构
- HTTP-01 和 DNS-01 挑战验证
- 自动化证书申请和续期
- 账户管理
- 证书存储和管理
- CLI 命令行工具

## 项目结构

```
acme-php/
├── composer.json              # Composer 依赖配置
├── src/
│   ├── AcmeClient.php         # ACME 协议客户端核心
│   ├── Crypto.php             # 加密工具（密钥生成、签名）
│   ├── HttpClient.php         # HTTP 客户端
│   ├── Challenge.php          # 挑战验证抽象
│   ├── Order.php              # 订单管理
│   ├── Certificate.php        # 证书管理
│   ├── ChallengeHandler/
│   │   ├── Http01Handler.php       # HTTP-01 处理器抽象
│   │   ├── FileSystemHttp01Handler.php  # 文件系统 HTTP-01 实现
│   │   ├── Dns01Handler.php        # DNS-01 处理器抽象
│   │   └── CloudflareDns01Handler.php   # Cloudflare DNS-01 实现
│   └── Storage/
│       └── FileStorage.php     # 文件存储实现
├── bin/
│   └── acme.php               # CLI 入口点
└── config/
    └── config.php             # 配置文件
```

## 安装

### 环境要求

- PHP >= 7.4
- OpenSSL 扩展
- JSON 扩展
- cURL 扩展

### 安装步骤

1. 使用 Composer 安装：

```bash
composer install
```

2. 创建数据目录：

```bash
mkdir -p /var/lib/acme/data
mkdir -p /var/www/challenges
chown -R www-data:www-data /var/lib/acme/data
chown -R www-data:www-data /var/www/challenges
```

3. 设置 web 服务器：

确保 web 服务器能访问 `.well-known/acme-challenge/` 路径：

```nginx
location /.well-known/acme-challenge/ {
    alias /var/www/challenges/.well-known/acme-challenge/;
    try_files $uri =404;
}
```

## 使用方法

### 注册 ACME 账户

```bash
./bin/acme.php register admin@example.com
```

### 申请证书

```bash
# 单域名
./bin/acme.php issue example.com

# 多域名（主域名 + SAN）
./bin/acme.php issue example.com www.example.com mail.example.com
```

### 查看证书状态

```bash
# 检查证书详情
./bin/acme.php check example.com

# 列出所有证书
./bin/acme.php list
```

### 续期证书

```bash
./bin/acme.php renew example.com
```

### 吊销证书

```bash
./bin/acme.php revoke example.com
```

### 查看账户状态

```bash
./bin/acme.php status
```

## API 用法

### 基本使用

```php
use Acme\AcmeClient;
use Acme\Crypto;
use Acme\Storage\FileStorage;
use Acme\ChallengeHandler\FileSystemHttp01Handler;

$client = new AcmeClient();
$client->generateNewKey();

$response = $client->createAccount(['mailto:admin@example.com']);

if ($response['status'] === 201) {
    $accountKid = $client->getAccountKid();
    $privateKey = $client->getPrivateKey();
}
```

### 申请证书

```php
$order = $client->createOrder(['example.com', 'www.example.com']);

// 处理挑战验证
$webRoot = '/var/www/challenges';
$handler = new FileSystemHttp01Handler($webRoot);

foreach ($order['authorizations'] as $authzUrl) {
    $authz = $client->getAuthorization($authzUrl);

    // 设置挑战
    $challenge = $authz['challenges'][0]; // http-01
    $token = $challenge['token'];
    $jwk = Crypto::getJwk($client->getKey());
    $keyAuth = $token . '.' . Crypto::getThumbprint($jwk);

    $handler->setup($token, $keyAuth);

    // 通知 ACME 服务器
    $client->challengeReady($challenge['url']);

    // 等待验证...
}

// 生成 CSR 并完成订单
$csr = AcmeClient::generateCsrPem(['example.com', 'www.example.com'], $privateKey);
$client->finalizeOrder($order['finalize'], AcmeClient::encodeCsr($csr));

// 下载证书
$cert = $client->downloadCertificate($order['certificate']);
```

## 挑战验证方式

### HTTP-01

通过在 web 服务器的 `.well-known/acme-challenge/` 目录下放置验证文件来验证域名所有权。

```php
use Acme\ChallengeHandler\FileSystemHttp01Handler;

$handler = new FileSystemHttp01Handler('/var/www/challenges');
$handler->setup($token, $keyAuthorization);
```

### DNS-01

通过在 DNS TXT 记录中添加验证信息来验证域名所有权。

```php
use Acme\ChallengeHandler\CloudflareDns01Handler;

$handler = new CloudflareDns01Handler('example.com', 'your-cloudflare-api-token');
$handler->setup($token, $keyAuthorization);
```

## 配置

配置文件位于 `config/config.php`：

```php
return [
    'acme' => [
        'directory_url' => 'https://acme-v02.api.letsencrypt.org/directory',
        'timeout' => 30.0,
        'key_size' => 256,
    ],

    'storage' => [
        'base_path' => '/var/lib/acme/data',
    ],

    'challenges' => [
        'http01' => [
            'web_root' => '/var/www/challenges',
        ],
    ],

    'certificate' => [
        'renewal_threshold_days' => 30,
    ],
];
```

## 证书存储

证书保存在 `/var/lib/acme/data/certificates/` 目录下：

```
certificates/
└── example.com/
    ├── cert.pem         # 证书
    ├── privkey.pem      # 私钥
    ├── chain.pem        # 中间证书链
    ├── fullchain.pem    # 完整证书链（cert + chain）
    └── metadata.json    # 证书元数据
```

## 自动续期

可以使用 cron 设置自动续期：

```bash
# 每天检查证书并在需要时续期
0 0 * * * /usr/bin/php /path/to/acme-php/bin/acme.php renew example.com >> /var/log/acme-renewal.log 2>&1
```

## 注意事项

1. **安全提示**：确保私钥文件权限为 0600，仅限所有者访问
2. **挑战文件**：HTTP-01 挑战需要在 web 服务器上可访问
3. **速率限制**：Let's Encrypt 有请求频率限制，测试时可使用 staging API
4. **证书有效期**：Let's Encrypt 证书有效期为 90 天

## 使用 Staging API

如需使用 Let's Encrypt 的测试环境（staging API），修改配置：

```php
$client = new AcmeClient(AcmeClient::LETSENCRYPT_STAGING_API);
```

## 许可证

MIT License
