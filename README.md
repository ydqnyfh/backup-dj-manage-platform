# 统一备份管理系统（TYBF）

基于 Django 4.2 + Vue 3 的统一备份管理平台，对接鼎甲（Dbackup）备份平台与 ITSM（K-UniOps）系统，提供备份策略、存储资源、备份工单、告警中心、磁带资源、ITSM 信息等模块。

> **安全说明**：本仓库已对明文密码、密钥、Django SECRET_KEY 做脱敏处理，全部改为从环境变量读取。真实凭据不得提交到仓库。部署前请参照 `.env.example` 注入环境变量。

## 技术栈

- 后端：Python 3.9 / Django 4.2 / MySQL 8.0
- 前端：Vue 3（单页应用，模板分隔符 `[[ ]]`，逻辑内联于 `templates/home.html`）
- 部署：Docker Compose（应用 `tybf-app` + 数据库 `tybf-db`）

## 目录结构

| 路径 | 说明 |
| --- | --- |
| `TYBF/` | 项目配置与**唯一生效**的接口层（views.py / urls.py） |
| `backup/` | 数据模型（models.py）、鼎甲对接（platform.py）、ITSM 对接（itsm.py / sm4.py）、巡检、邮件等 |
| `templates/home.html` | 前端单页应用 |
| `static/js/vue.global.prod.js` | Vue 3 运行时（本地依赖） |
| `sync_policies.py` | 定时同步：鼎甲作业 / 执行记录 / 备份集 / 告警 |
| `sync_itsm.py` | 定时同步：ITSM CMDB 应用系统与备份属性数据集 |
| `seed_platform.py` | 初始化鼎甲平台配置（密码由 DBK_PASSWORD 注入） |

## 快速开始

1. 安装依赖：`pip install -r requirements.txt`
2. 复制 `.env.example` 为 `.env` 并填入真实值，导出为环境变量。
3. 数据库迁移：`python manage.py migrate`
4. 启动：`python manage.py runserver 0.0.0.0:8000`

生产环境建议使用仓库所属的 Docker Compose 配置部署。

## 环境变量

详见 `.env.example`。核心变量：

- `DJANGO_SECRET_KEY` — Django 密钥（必填）
- `DB_HOST` / `DB_PORT` / `DB_NAME` / `DB_USER` / `DB_PASSWORD` — 数据库
- `DBK_BASE` / `DBK_USER` / `DBK_PASSWORD` — 鼎甲平台
- `ITSM_ENCRYPT_KEY` — ITSM 加密密钥

## 注意事项

- 鼎甲会话绑定登录来源 IP，免登录跳转采用「后端返回密文签名 → 浏览器发起登录」的接力方案。
- 只读账号由中间件按 HTTP 方法全局拦截，新增写接口无需额外改造。
- 同步任务中的「应用系统」字段为本系统登记字段，不写入同步 UPDATE 列表，避免被覆盖。
