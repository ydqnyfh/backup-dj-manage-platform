"""只读用户（read-only）判定与设置。

只读用户 = 归入 Django Group ``readonly`` 的普通账号：
可以查看平台所有数据，但不能修改任何平台数据（由 ReadOnlyGuardMiddleware 全局拦截写请求）。
复用 Django 内置的 Group，无需额外建表/迁移；超级管理员永远不视为只读。
"""

READONLY_GROUP = "readonly"


def readonly_group():
    """取（或创建）只读用户组。"""
    from django.contrib.auth.models import Group

    grp, _ = Group.objects.get_or_create(name=READONLY_GROUP)
    return grp


def is_readonly(user):
    """判断账号是否只读用户（未登录 / 超级管理员一律返回 False）。"""
    if user is None or not getattr(user, "is_authenticated", False):
        return False
    if getattr(user, "is_superuser", False):
        return False
    return user.groups.filter(name=READONLY_GROUP).exists()


def readonly_user_ids():
    """当前全部只读用户 id 集合（清单页一次性取，避免逐行查库）。"""
    try:
        return set(readonly_group().user_set.values_list("id", flat=True))
    except Exception:
        return set()


def set_readonly(user, flag):
    """设置/取消只读标记，返回设置后的状态。"""
    grp = readonly_group()
    if flag:
        user.groups.add(grp)
    else:
        user.groups.remove(grp)
    return bool(flag)
