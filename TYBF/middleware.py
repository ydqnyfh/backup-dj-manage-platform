"""只读用户的全局写保护中间件。

只读账号只能查看平台数据：所有非安全方法（POST / PUT / PATCH / DELETE）
一律被拦截，无需逐个视图改造。登录、登出属会话操作（不是平台数据变更），放行。
"""

from django.http import HttpResponseForbidden, JsonResponse

from .permissions import is_readonly

SAFE_METHODS = ("GET", "HEAD", "OPTIONS", "TRACE")
ALLOW_PATHS = ("/accounts/login/", "/accounts/logout/")
READONLY_MSG = "只读账号仅可查看，不能修改平台数据；如需变更请联系管理员"

# 子路径部署前缀：经鼎甲 nginx 的 /tybf/ 同源反代访问时由该头告知
SCRIPT_NAME_HEADER = "HTTP_X_SCRIPT_NAME"
SCRIPT_NAME_VALUE = "/tybf"


class ScriptNameMiddleware:
    """支持以 /tybf 子路径部署（鼎甲 nginx 同源反代）。

    nginx `location /tybf/` 反代到本服务并带上 X-Script-Name 头；
    这里把该前缀从 PATH_INFO 剥离、写回 SCRIPT_NAME，
    使 request.path / get_full_path() 带 /tybf，登录重定向的
    ?next= 与 CSRF Referer 校验都能保留前缀。
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        prefix = request.META.get(SCRIPT_NAME_HEADER, "")
        if prefix == SCRIPT_NAME_VALUE:
            path = request.path_info or ""
            if path == SCRIPT_NAME_VALUE:
                request.path_info = "/"
            elif path.startswith(SCRIPT_NAME_VALUE + "/"):
                request.path_info = path[len(SCRIPT_NAME_VALUE):]
            request.META["SCRIPT_NAME"] = SCRIPT_NAME_VALUE
        response = self.get_response(request)
        # 子路径访问产生的站内重定向统一补回 /tybf 前缀（登录/登出等）
        if request.META.get("SCRIPT_NAME") == SCRIPT_NAME_VALUE:
            loc = response.get("Location", "")
            if loc.startswith("/") and not loc.startswith(SCRIPT_NAME_VALUE + "/") \
                    and not loc.startswith("/d2"):
                response["Location"] = SCRIPT_NAME_VALUE + loc
        return response


class ReadOnlyGuardMiddleware:
    """拦截只读用户的写请求。"""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        method = (request.method or "").upper()
        path = request.path or ""
        if method not in SAFE_METHODS and path not in ALLOW_PATHS:
            user = getattr(request, "user", None)
            if user is not None and is_readonly(user):
                if path.startswith("/api/"):
                    return JsonResponse({"code": 1, "msg": READONLY_MSG}, status=403)
                return HttpResponseForbidden(READONLY_MSG)
        return self.get_response(request)
