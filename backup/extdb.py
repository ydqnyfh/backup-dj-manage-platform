# -*- coding: utf-8 -*-
"""外部数据库实例对接：配置读取与连通性测试。

与 mailer.py 同构：get_config() 返回含明文密码的完整配置（仅服务端内部使用），
接口层序列化时不回传密码。
"""
DEFAULT_PORTS = {"mysql": 3306, "postgresql": 5432, "sqlserver": 1433, "oracle": 1521}

DB_TYPE_LABEL = {"mysql": "MySQL", "postgresql": "PostgreSQL",
                 "sqlserver": "SQL Server", "oracle": "Oracle"}

# 各数据库类型需要的 Python 驱动（容器内未安装时测试会给出明确提示）
DB_TYPE_DRIVER = {"mysql": "pymysql", "postgresql": "psycopg2",
                  "sqlserver": "pymssql", "oracle": "oracledb"}


def get_config():
    """读取外部数据库配置（全局单条，无记录时返回默认值）。"""
    from backup.models import ExternalDatabase

    obj = ExternalDatabase.objects.first()
    if not obj:
        return {"obj": None, "db_type": "mysql", "host": "", "port": 3306,
                "database": "", "username": "", "password": "", "timeout": 10,
                "enabled": False, "remark": ""}
    return {
        "obj": obj,
        "db_type": obj.db_type or "mysql",
        "host": obj.host or "",
        "port": int(obj.port or 3306),
        "database": obj.database or "",
        "username": obj.username or "",
        "password": obj.get_password() if obj.password_enc else "",
        "timeout": int(obj.timeout or 10),
        "enabled": bool(obj.enabled),
        "remark": obj.remark or "",
    }


def merge(cfg, payload):
    """用请求参数覆盖已保存配置，得到「待测试 / 待保存」的有效配置。"""
    merged = dict(cfg)
    if payload.get("db_type") is not None:
        dt = (payload.get("db_type") or "mysql").lower()
        merged["db_type"] = dt if dt in DB_TYPE_LABEL else "mysql"
    if payload.get("host") is not None:
        merged["host"] = (payload.get("host") or "").strip()
    if payload.get("port") is not None:
        try:
            merged["port"] = int(payload.get("port") or 0) or DEFAULT_PORTS[merged["db_type"]]
        except (TypeError, ValueError):
            merged["port"] = DEFAULT_PORTS[merged["db_type"]]
    if payload.get("database") is not None:
        merged["database"] = (payload.get("database") or "").strip()
    if payload.get("username") is not None:
        merged["username"] = (payload.get("username") or "").strip()
    if payload.get("password"):
        merged["password"] = payload.get("password")
    if payload.get("timeout") is not None:
        try:
            merged["timeout"] = max(1, min(int(payload.get("timeout") or 10), 120))
        except (TypeError, ValueError):
            merged["timeout"] = 10
    if payload.get("enabled") is not None:
        merged["enabled"] = bool(payload.get("enabled"))
    if payload.get("remark") is not None:
        merged["remark"] = (payload.get("remark") or "").strip()
    return merged


def _driver_available(mod):
    import importlib.util
    try:
        return importlib.util.find_spec(mod) is not None
    except (ImportError, ValueError):
        return False


def test_connection(cfg):
    """按配置实际连接外部数据库，返回 (ok, msg)。"""
    db_type = (cfg.get("db_type") or "mysql").lower()
    host = (cfg.get("host") or "").strip()
    if not host:
        return False, "请先填写主机地址"

    driver = DB_TYPE_DRIVER.get(db_type)
    if not _driver_available(driver):
        return False, "容器内未安装 {} 驱动（{}），暂无法测试 {} 连接；配置可先保存".format(
            DB_TYPE_LABEL.get(db_type, db_type), driver,
            DB_TYPE_LABEL.get(db_type, db_type))

    timeout = int(cfg.get("timeout") or 10)
    database = cfg.get("database") or ""
    try:
        if db_type == "mysql":
            import pymysql
            conn = pymysql.connect(
                host=host, port=int(cfg.get("port") or 3306),
                user=cfg.get("username") or "", password=cfg.get("password") or "",
                database=database or None, connect_timeout=timeout)
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT VERSION()")
                    ver = cur.fetchone()[0]
            finally:
                conn.close()
            return True, "连接成功，MySQL 版本 {}".format(ver)

        if db_type == "postgresql":
            import psycopg2
            conn = psycopg2.connect(
                host=host, port=int(cfg.get("port") or 5432),
                user=cfg.get("username") or "", password=cfg.get("password") or "",
                dbname=database or None, connect_timeout=timeout)
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT version()")
                    row = cur.fetchone()
                    ver = (row[0] or "").split()[1] if row else ""
            finally:
                conn.close()
            return True, "连接成功，PostgreSQL {}".format(ver or "")

        if db_type == "sqlserver":
            import pymssql
            conn = pymssql.connect(
                server=host, port=str(cfg.get("port") or 1433),
                user=cfg.get("username") or "", password=cfg.get("password") or "",
                database=database, login_timeout=timeout)
            conn.close()
            return True, "连接成功，SQL Server {}".format(host)

        if db_type == "oracle":
            import oracledb
            conn = oracledb.connect(
                user=cfg.get("username") or "", password=cfg.get("password") or "",
                dsn="{host}:{port}/{db}".format(host=host, port=cfg.get("port") or 1521,
                                                db=database))
            conn.close()
            return True, "连接成功，Oracle {}".format(host)
    except Exception as exc:  # noqa: BLE001 - 连接错误信息直接透出给用户
        return False, "连接失败：{}".format(exc)
    return False, "暂不支持的数据库类型：{}".format(db_type)
